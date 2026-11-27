"""Native headless Radmin 3 File Transfer engine.

Implements clean-room reverse-engineered File Transfer RPC methods:
- Method 0x21 (33): Directory listing and volume discovery
- Method 5: Chunked file download
- Method 6: Chunked file upload
- Method 0x22 (34): File deletion
- Method 0x20 (32): Directory creation
"""

import hmac
import math
import secrets
import socket
import struct
from dataclasses import dataclass
from typing import List, Optional

from radmin_auth_probe import identity_request
from radmin_files import decode_path, encode_path
from radmin_records import RecordChannel
from radmin_rpc import RpcStream, stream_init_request
from radmin_srp import RADMIN_MODULUS, client_secrets
from radmin_wire import (
    decode_frame,
    decode_tlv_fields,
    decode_tlv_message,
    encode_frame,
    encode_tlv_message,
    read_frame,
    read_sized_message,
    read_tlv_message,
)

CHUNK_SIZE = 50000  # Native Radmin Viewer transfer chunk (0xC350 = 50 KB)


@dataclass
class RemoteFileInfo:
    name: str
    is_dir: bool
    size: int
    attributes: int
    modify_time: int
    create_time: int


class RadminFileEngine:
    def __init__(self, host: str, port: int = 4899, timeout: float = 10.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock: Optional[socket.socket] = None
        self.channel: Optional[RecordChannel] = None
        self.rpc: Optional[RpcStream] = None

    def connect_and_auth(self, username: str, password: str) -> None:
        """Connects, performs SRP-6a authentication, and initializes encrypted RPC channel."""
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)

        # 1. Startup exchange
        self.sock.sendall(encode_frame(b"\x27\x02\x00\x00\x00"))
        decode_frame(read_frame(self.sock, timeout=self.timeout, limit=4096))

        # 2. SRP-6a Handshake
        self.sock.sendall(identity_request(username))
        fields = dict(decode_tlv_message(read_tlv_message(self.sock, timeout=self.timeout, limit=16384)))
        salt = fields[0x50]

        private = secrets.randbits(256)
        public = pow(5, private, RADMIN_MODULUS)
        public_bytes = public.to_bytes((public.bit_length() + 7) // 8, "big")
        self.sock.sendall(encode_tlv_message(((0x10, b"\x00\x00\x00\x03"), (0x60, public_bytes))))

        fields = dict(decode_tlv_message(read_tlv_message(self.sock, timeout=self.timeout, limit=16384)))
        public_b = int.from_bytes(fields[0x60], "big")

        session = client_secrets(RADMIN_MODULUS, 5, salt, username, password, private, public_b, "6a")
        self.sock.sendall(encode_tlv_message(((0x10, b"\x00\x00\x00\x05"), (0x70, session.client_proof))))

        fields = dict(decode_tlv_message(read_tlv_message(self.sock, timeout=self.timeout, limit=16384)))
        server_proof = fields.get(0x70)
        if not (server_proof and hmac.compare_digest(server_proof, session.server_proof)):
            raise PermissionError("SRP-6a server proof verification failed")

        # 3. IV Exchange (0x2E)
        self.sock.sendall(b"\x00\x00\x00\x01\x2e")
        iv_resp = read_sized_message(self.sock, timeout=self.timeout, limit=256)
        iv_pair = iv_resp[5:37]
        self.channel = RecordChannel(session.key, iv_pair)

        # 4. Mode 4 (File Transfer)
        self.sock.sendall(self.channel.encode(b"\x1a\x00\x00\x00\x04"))
        ack = self.channel.read(self.sock, timeout=self.timeout)
        if ack != b"\x1a":
            raise RuntimeError(f"Server rejected Mode 4: {ack.hex()}")

        # 5. Shared Stream Init (0x35)
        self.sock.sendall(self.channel.encode(stream_init_request()))
        stream_ack = self.channel.read(self.sock, timeout=self.timeout)
        if not stream_ack.startswith(b"\x35"):
            raise RuntimeError(f"Server rejected stream init: {stream_ack.hex()}")

        self.rpc = RpcStream()

    def list_dir(self, path: str = "") -> List[RemoteFileInfo]:
        """Lists drives (if path is empty) or directory contents."""
        self._ensure_connected()
        req_path = path
        if req_path and not req_path.endswith("*"):
            if not req_path.endswith("\\"):
                req_path += "\\"
            req_path += "*"

        req = [(0x10, struct.pack(">I", 0x21)), (0x50, encode_path(req_path))]
        self.sock.sendall(self.channel.encode(self.rpc.encode(req)))
        raw = self.channel.read(self.sock, timeout=self.timeout)
        decoded = self.rpc.decode(raw)

        entries = []
        for tag, val in decoded:
            if tag == 0xB0:
                sub = dict(decode_tlv_fields(val))
                name = decode_path(sub.get(0x50, b""))
                c0 = sub.get(0xC0)
                if c0 and len(c0) >= 29:
                    size = struct.unpack_from(">Q", c0, 0)[0]
                    mod_time = struct.unpack_from("<Q", c0, 8)[0]
                    create_time = struct.unpack_from("<Q", c0, 16)[0]
                    attr = struct.unpack_from("<I", c0, 24)[0]
                    is_dir = bool(attr & 0x10)
                else:
                    size, mod_time, create_time, attr, is_dir = 0, 0, 0, 0, True
                entries.append(
                    RemoteFileInfo(
                        name=name,
                        is_dir=is_dir,
                        size=size,
                        attributes=attr,
                        modify_time=mod_time,
                        create_time=create_time,
                    )
                )
        return entries

    def read_file(self, remote_path: str) -> bytes:
        """Downloads complete file contents using chunked Method 5 requests."""
        self._ensure_connected()
        offset = 0
        file_bytes = bytearray()

        while True:
            req = [
                (0x10, struct.pack(">I", 5)),
                (0x30, struct.pack(">I", CHUNK_SIZE)),
                (0x20, struct.pack(">Q", offset)),
                (0x50, encode_path(remote_path)),
            ]
            self.sock.sendall(self.channel.encode(self.rpc.encode(req)))
            raw = self.channel.read(self.sock, timeout=self.timeout)

            # Check if server returned raw error frame
            if raw.startswith(b"\xf0\x00\x00\x04"):
                err_code = int.from_bytes(raw[4:8], "big")
                if err_code == 100:
                    raise FileNotFoundError(f"Remote file not found: {remote_path}")
                raise RuntimeError(f"Remote error reading file: {err_code}")

            decoded = self.rpc.decode(raw)
            chunk_data = b""
            for tag, val in decoded:
                if tag == 0x40:
                    chunk_data = val
                elif tag == 0xF0:
                    err_code = int.from_bytes(val, "big")
                    raise RuntimeError(f"Read error: {err_code}")

            if not chunk_data:
                break

            file_bytes.extend(chunk_data)
            offset += len(chunk_data)

            # If chunk is smaller than requested, we reached EOF
            if len(chunk_data) < CHUNK_SIZE:
                break

        return bytes(file_bytes)

    def write_file(self, remote_path: str, data: bytes) -> None:
        """Uploads file contents using chunked Method 6 requests."""
        self._ensure_connected()
        offset = 0
        total_len = len(data)

        if total_len == 0:
            # Upload empty file
            req = [
                (0x10, struct.pack(">I", 6)),
                (0x20, struct.pack(">Q", 0)),
                (0x50, encode_path(remote_path)),
                (0x40, b""),
            ]
            self.sock.sendall(self.channel.encode(self.rpc.encode(req)))
            raw = self.channel.read(self.sock, timeout=self.timeout)
            if not raw.startswith(b"\xf8\x00\x00\x04\x00\x00\x00\x00"):
                raise RuntimeError(f"Server write error: {raw.hex()}")
            return

        while offset < total_len:
            chunk = data[offset : offset + CHUNK_SIZE]
            req = [
                (0x10, struct.pack(">I", 6)),
                (0x20, struct.pack(">Q", offset)),
                (0x50, encode_path(remote_path)),
                (0x40, chunk),
            ]
            self.sock.sendall(self.channel.encode(self.rpc.encode(req)))
            raw = self.channel.read(self.sock, timeout=self.timeout)
            if not raw.startswith(b"\xf8\x00\x00\x04\x00\x00\x00\x00"):
                raise RuntimeError(f"Server write chunk failed at offset {offset}: {raw.hex()}")
            offset += len(chunk)

    def delete_file(self, remote_path: str) -> None:
        """Deletes remote file using Method 0x22."""
        self._ensure_connected()
        req = [(0x10, struct.pack(">I", 0x22)), (0x50, encode_path(remote_path))]
        self.sock.sendall(self.channel.encode(self.rpc.encode(req)))
        raw = self.channel.read(self.sock, timeout=self.timeout)
        if not raw.startswith(b"\xf8\x00\x00\x04\x00\x00\x00\x00"):
            raise RuntimeError(f"Server delete error: {raw.hex()}")

    def create_dir(self, remote_path: str) -> None:
        """Creates remote directory using Method 0x20."""
        self._ensure_connected()
        req = [(0x10, struct.pack(">I", 0x20)), (0x50, encode_path(remote_path))]
        self.sock.sendall(self.channel.encode(self.rpc.encode(req)))
        raw = self.channel.read(self.sock, timeout=self.timeout)
        if not raw.startswith(b"\xf8\x00\x00\x04\x00\x00\x00\x00"):
            raise RuntimeError(f"Server create dir error: {raw.hex()}")

    def _ensure_connected(self) -> None:
        if not (self.sock and self.channel and self.rpc):
            raise ConnectionError("Not connected or authenticated")

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None
        self.channel = None
        self.rpc = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


if __name__ == '__main__':
    import argparse
    import os
    from pathlib import Path
    parser = argparse.ArgumentParser(description='Headless Radmin 3 File Transfer CLI')
    parser.add_argument('--host', default=os.getenv('RADMIN_HOST'), required=not os.getenv('RADMIN_HOST'), help='Target Radmin IP/hostname')
    parser.add_argument('--port', type=int, default=4899, help='Target port')
    parser.add_argument('--user', default=os.getenv('RADMIN_USER', ''), help='Radmin username')
    parser.add_argument('--password', default=os.getenv('RADMIN_PASS', ''), help='Radmin password')
    subparsers = parser.add_subparsers(dest='cmd', required=True)

    p_list = subparsers.add_parser('list', help='List directory or drives')
    p_list.add_argument('path', nargs='?', default='', help='Path to list (e.g. C:\\ or blank for drives)')

    p_down = subparsers.add_parser('download', help='Download remote file')
    p_down.add_argument('remote_path', help='Remote path')
    p_down.add_argument('local_path', nargs='?', help='Local path')

    p_up = subparsers.add_parser('upload', help='Upload local file to remote')
    p_up.add_argument('local_path', help='Local path')
    p_up.add_argument('remote_path', help='Remote path')

    p_del = subparsers.add_parser('delete', help='Delete remote file')
    p_del.add_argument('remote_path', help='Remote path to delete')

    p_mkdir = subparsers.add_parser('mkdir', help='Create remote directory')
    p_mkdir.add_argument('remote_path', help='Remote directory to create')

    args = parser.parse_args()
    engine = RadminFileEngine(args.host, args.port)
    try:
        engine.connect_and_auth(args.user, args.password)
        if args.cmd == 'list':
            entries = engine.list_dir(args.path)
            for e in entries:
                t = 'DIR ' if e.is_dir else 'FILE'
                print(f'[{t}] {e.name:<30} {e.size:>10} bytes')
        elif args.cmd == 'download':
            data = engine.read_file(args.remote_path)
            out_path = args.local_path or Path(args.remote_path).name
            with open(out_path, 'wb') as f:
                f.write(data)
            print(f'Downloaded {len(data)} bytes to {out_path}')
        elif args.cmd == 'upload':
            with open(args.local_path, 'rb') as f:
                data = f.read()
            engine.write_file(args.remote_path, data)
            print(f'Uploaded {len(data)} bytes from {args.local_path} to {args.remote_path}')
        elif args.cmd == 'delete':
            engine.delete_file(args.remote_path)
            print(f'Deleted {args.remote_path}')
        elif args.cmd == 'mkdir':
            engine.create_dir(args.remote_path)
            print(f'Created directory {args.remote_path}')
    finally:
        engine.close()
