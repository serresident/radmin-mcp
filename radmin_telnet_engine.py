"""Pure Python headless Radmin 3 Telnet (Mode 2) engine.

Zero dependency on Radmin.exe, Win32 GUI, or ReadProcessMemory.
Implements the reverse-engineered encrypted Mode 2 wire protocol:
1. SRP-6a authentication + 0x2E IV exchange -> RecordChannel (AES-256-CBC)
2. Mode 2 request: 1a 00 00 00 02 -> ACK: 1a
3. Telnet handshake: 15 -> 11, then 12 -> 12
4. Stream I/O:
   - Poll: send 0x14 -> receive 0x14 [+ CP866 stdout bytes]
   - Input: send 0x14 + CP866 bytes (e.g. command + '\\r\\n')
"""

import hmac
import math
import re
import secrets
import socket
import time
from typing import Optional

from radmin_auth_probe import identity_request
from radmin_records import RecordChannel
from radmin_srp import RADMIN_MODULUS, client_secrets
from radmin_wire import (
    decode_frame,
    decode_tlv_message,
    encode_frame,
    encode_tlv_message,
    read_frame,
    read_sized_message,
    read_tlv_message,
)

PROMPT_RE = re.compile(r"(?:^|\n)[A-Za-z]:\\[^\r\n>]*>\s*$")


class RadminTelnetEngine:
    def __init__(self, host: str = "", port: int = 4899, timeout: float = 10.0, encoding: str = "cp866"):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.encoding = encoding
        self.sock: Optional[socket.socket] = None
        self.channel: Optional[RecordChannel] = None
        self.banner: str = ""

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def is_alive(self) -> bool:
        return self.sock is not None and self.channel is not None

    def connect(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        username: str = "",
        password: str = "",
        timeout: Optional[float] = None,
    ) -> bool:
        try:
            return self._connect(host, port, username, password, timeout)
        except Exception:
            self.close()
            raise

    def _connect(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        username: str = "",
        password: str = "",
        timeout: Optional[float] = None,
    ) -> bool:
        """Connects, authenticates via SRP-6a, enters Mode 2, and reads initial shell prompt."""
        if host is not None:
            self.host = host
        if port is not None:
            self.port = port
        if timeout is not None:
            self.timeout = timeout

        self.close()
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
            self.close()
            raise PermissionError("SRP-6a server proof verification failed")

        # 3. IV Exchange (0x2E)
        self.sock.sendall(b"\x00\x00\x00\x01\x2e")
        iv_resp = read_sized_message(self.sock, timeout=self.timeout, limit=256)
        iv_pair = iv_resp[5:37]
        self.channel = RecordChannel(session.key, iv_pair)

        # 4. Mode 2 (Telnet)
        self.sock.sendall(self.channel.encode(b"\x1a\x00\x00\x00\x02"))
        ack = self.channel.read(self.sock, timeout=self.timeout)
        if ack != b"\x1a":
            self.close()
            raise RuntimeError(f"Server rejected Mode 2 (Telnet): {ack.hex()}")

        # 5. Telnet subprotocol handshake: 15 -> 11, 12 -> 12
        self.sock.sendall(self.channel.encode(b"\x15"))
        r1 = self.channel.read(self.sock, timeout=self.timeout)
        if r1 != b"\x11":
            self.close()
            raise RuntimeError(f"Unexpected Telnet step 1 response: {r1.hex()}")

        self.sock.sendall(self.channel.encode(b"\x12"))
        r2 = self.channel.read(self.sock, timeout=self.timeout)
        if r2 != b"\x12":
            self.close()
            raise RuntimeError(f"Unexpected Telnet step 2 response: {r2.hex()}")

        # 6. Drain initial cmd.exe banner until prompt appears
        self.banner = self._poll_until_prompt(timeout=min(self.timeout, 5.0))
        return True

    def _exchange(self, payload: bytes, timeout: Optional[float] = None) -> bytes:
        """Sends one encrypted record and reads all immediately available 0x14 output."""
        if not self.sock or not self.channel:
            raise RuntimeError("Telnet session is not connected")
        timeout = min(self.timeout, timeout) if timeout is not None else self.timeout
        self.sock.settimeout(timeout)
        self.sock.sendall(self.channel.encode(payload))
        resp = self.channel.read(self.sock, timeout=timeout)
        if not resp or resp[0] != 0x14:
            raise RuntimeError(f"Unexpected Telnet stream record: {resp.hex() if resp else 'empty'}")
        return resp[1:]

    def _poll_until_prompt(self, timeout: float = 10.0, initial_payload: bytes = b"\x14") -> str:
        chunks = bytearray()
        deadline = time.monotonic() + timeout
        first = True

        while time.monotonic() < deadline:
            data = self._exchange(initial_payload if first else b"\x14", deadline - time.monotonic())
            first = False
            if data:
                chunks.extend(data)
                text = chunks.decode(self.encoding, errors="replace")
                if PROMPT_RE.search(text):
                    return text
            else:
                time.sleep(0.05)

        raise TimeoutError("Timed out waiting for the remote shell prompt")

    def execute(self, command: str, timeout: float = 15.0) -> str:
        """Executes a command in the remote cmd.exe session and returns cleaned stdout."""
        output, _ = self.execute_with_status(command, timeout)
        return output

    def execute_with_status(self, command: str, timeout: float = 15.0) -> tuple[str, Optional[int]]:
        """Return output and 0 for success, or None for a confirmed nonzero exit."""
        if not self.is_alive():
            raise RuntimeError("Radmin Telnet session is not connected.")
        if not isinstance(command, str) or not command.strip() or "\r" in command or "\n" in command:
            raise ValueError("Command must be a non-empty single line")
        if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or not 0 < timeout <= 300:
            raise ValueError("Command timeout must be between 0 and 300 seconds")

        marker = "RADMIN_DONE_" + secrets.token_hex(16)
        marker_command = f"if errorlevel 1 (echo {marker}:NONZERO) else if errorlevel 0 (echo {marker}:ZERO) else (echo {marker}:NONZERO)"
        payload = b"\x14" + (command + "\r\n" + marker_command + "\r\n").encode(self.encoding)
        marker_re = re.compile(r"(?:^|\n)" + re.escape(marker) + r":(ZERO|NONZERO)\r?\n")
        deadline = time.monotonic() + timeout
        chunks = bytearray()
        first = True
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Command completion was not confirmed; its outcome is unknown")
                data = self._exchange(payload if first else b"\x14", remaining)
                first = False
                chunks.extend(data)
                if len(chunks) > 1024 * 1024:
                    raise RuntimeError("Command output exceeded the 1 MiB limit; outcome is unknown")
                text = chunks.decode(self.encoding, errors="replace")
                match = marker_re.search(text)
                if match and PROMPT_RE.search(text[match.end():]):
                    output = text[:match.start()]
                    if output.lower().startswith(command.lower()):
                        output = output[len(command):]
                    # cmd.exe may echo the second input line before printing its result.
                    output = re.sub(r"(?:^|\r?\n)(?:[A-Za-z]:\\[^\r\n>]*>)?" + re.escape(marker_command) + r"\r?$", "", output)
                    code = 0 if match.group(1) == "ZERO" else None
                    return output.strip("\r\n"), code
                if not data:
                    time.sleep(min(0.05, max(0, deadline - time.monotonic())))
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        self.channel = None


if __name__ == "__main__":
    import os
    host = os.getenv("RADMIN_HOST", "127.0.0.1")
    port = int(os.getenv("RADMIN_PORT", "4899"))
    user = os.getenv("RADMIN_USER", "")
    password = os.getenv("RADMIN_PASS", "")
    with RadminTelnetEngine(host, port) as engine:
        print(f"Connecting to {host}:{port} (pure Python Mode 2)...")
        engine.connect(host, port, user, password)
        print("Connected! Banner:", repr(engine.banner))
        for cmd in ("hostname", "whoami", "ver"):
            print(f"\n--- {cmd} ---")
            print(engine.execute(cmd))
