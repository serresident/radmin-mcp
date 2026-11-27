"""Capture initial flights from a reference Viewer against a fake local server.

By default the listener sends nothing and accepts one loopback connection only.
Optional public-hello replay contacts the real local server for discovery only.
Optional dummy login fills a NEW test process with a public placeholder password;
that client's authentication bytes are NEVER forwarded to the real server.
The reference Viewer may display a failed-connection notification afterward.
TCP chunks/idle boundaries are observations, NOT application frame boundaries.
"""

import argparse
import ctypes
import hmac
import json
import math
import os
import secrets
import socket
import struct
import subprocess
import threading
import time
from ctypes import wintypes as w
from pathlib import Path

from radmin_manager import DEFAULT_VIEWER, connection_command
from radmin_auth_probe import challenge_summary, query_local_challenge
from radmin_protocol import HELLO
from radmin_messages import parse_mode_request
from radmin_srp import lab_server_secrets
from radmin_rpc import RpcStream, parse_stream_init_request, rpc_summary
from radmin_files import directory_request, parse_directory_request
from radmin_wire import decode_frame, decode_tlv_message, encode_tlv_message, read_frame


DUMMY_PASSWORD = "PUBLIC-PROTOCOL-LAB-PLACEHOLDER"


def observe_after_stream_init(peer, channel, initial, timeout):
    """Minimal accepted lab reply, never sent to or forwarded from the real server."""
    parse_stream_init_request(initial)
    # The native wrapper (0x71630) accepts 0x35 plus a nonempty body; its initial
    # caller does not inspect that body. This is a lab acknowledgement, not a
    # claim about the real server's canonical response payload.
    peer.sendall(channel.encode(b"\x35\x00"))
    request = channel.read(peer, timeout=timeout)
    fields = RpcStream().decode(request)
    result = {"compressed_message_bytes": len(request), "raw_values_omitted": True, **rpc_summary(fields)}
    if result.get("method_number") == 0x21:
        path = parse_directory_request(fields)
        result.update({"directory_request_confirmed": True, "empty_path": path == "", "path_characters": len(path)})
        if fields == directory_request() and len(request) <= 64:
            # Whitelist only this fixed public request: no identity, salt, key,
            # proof, or user-selected path can be included in the fixture.
            result["public_empty_path_fixture_hex"] = request.hex(" ")
    return result


def submit_dummy_login(pid, stop, status):
    """A bounded research-only UI action, never used by the intended manager."""
    if os.name != "nt":
        status["error"] = "Reference UI automation requires Windows"
        return
    user = ctypes.WinDLL("user32", use_last_error=True)
    callback_type = ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    user.EnumWindows.argtypes = [callback_type, w.LPARAM]
    user.EnumChildWindows.argtypes = [w.HWND, callback_type, w.LPARAM]
    user.GetWindowThreadProcessId.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
    user.GetWindowTextW.argtypes = [w.HWND, w.LPWSTR, ctypes.c_int]
    user.GetClassNameW.argtypes = [w.HWND, w.LPWSTR, ctypes.c_int]
    user.GetWindowLongW.argtypes = [w.HWND, ctypes.c_int]
    user.GetDlgCtrlID.argtypes = [w.HWND]
    user.GetDlgCtrlID.restype = ctypes.c_int
    user.PostMessageW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM]
    user.PostMessageW.restype = w.BOOL
    user.SendMessageTimeoutW.argtypes = [w.HWND, w.UINT, w.WPARAM, w.LPARAM,
                                       w.UINT, w.UINT, ctypes.POINTER(ctypes.c_size_t)]
    user.SendMessageTimeoutW.restype = ctypes.c_ssize_t
    while not stop.is_set():
        roots = []

        @callback_type
        def window(hwnd, _):
            owner = w.DWORD()
            user.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
            if owner.value == pid:
                title = ctypes.create_unicode_buffer(512)
                name = ctypes.create_unicode_buffer(256)
                user.GetWindowTextW(hwnd, title, len(title))
                user.GetClassNameW(hwnd, name, len(name))
                if name.value == "#32770" and "Radmin" in title.value and "127.0.0.1" in title.value:
                    roots.append(hwnd)
            return True

        user.EnumWindows(window, 0)
        for root in roots:
            edits = []
            defaults = []

            @callback_type
            def child(hwnd, _):
                name = ctypes.create_unicode_buffer(256)
                user.GetClassNameW(hwnd, name, len(name))
                if name.value == "Edit":
                    edits.append((hwnd, bool(user.GetWindowLongW(hwnd, -16) & 0x20)))
                elif name.value == "Button" and (user.GetWindowLongW(hwnd, -16) & 0xF) == 1:
                    defaults.append((hwnd, user.GetDlgCtrlID(hwnd)))
                return True

            user.EnumChildWindows(root, child, 0)
            normal = [h for h, password in edits if not password]
            passwords = [h for h, password in edits if password]
            if len(normal) != 1 or len(passwords) != 1 or len(defaults) != 1:
                continue
            button, command_id = defaults[0]
            for control, text in ((normal[0], "ess"), (passwords[0], DUMMY_PASSWORD)):
                value = ctypes.create_unicode_buffer(text)
                result = ctypes.c_size_t()
                ok = user.SendMessageTimeoutW(control, 0x000C, 0, ctypes.addressof(value),
                                              3, 300, ctypes.byref(result))
                if not ok or not result.value:
                    status["error"] = "Could not set a test-only input field"
                    return
            if not stop.is_set():
                status["submitted"] = bool(user.PostMessageW(root, 0x0111, command_id, button))
                status["submit_control_id"] = command_id
            return
        stop.wait(0.05)


def capture_first_flight(peer, timeout=3.0, idle=0.25, limit=512):
    if not math.isfinite(timeout) or not 0 < timeout <= 15:
        raise ValueError("Timeout must be finite and between 0 and 15 seconds")
    if not math.isfinite(idle) or not 0 < idle <= timeout:
        raise ValueError("Idle timeout must be positive and no greater than timeout")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 4096:
        raise ValueError("Capture limit must be between 1 and 4096 bytes")
    data = bytearray()
    chunks = []
    deadline = time.monotonic() + timeout
    end = "limit"
    while len(data) < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            end = "timeout"
            break
        peer.settimeout(min(idle, remaining) if data else remaining)
        try:
            chunk = peer.recv(limit - len(data))
        except socket.timeout:
            end = "idle" if data else "timeout"
            break
        if not chunk:
            end = "eof"
            break
        data.extend(chunk)
        chunks.append(len(chunk))
    return {"bytes": len(data), "hex": bytes(data).hex(" "), "recv_chunk_sizes": chunks,
            "end": end, "frame_boundaries_known": False}


def capture_viewer(viewer=DEFAULT_VIEWER, timeout=5.0, reply_local_hello=False, dummy_login=False,
                   mode="file", replay_start_ack=False, replay_challenge=False, check_srp=None,
                   reply_proof=False, reply_ivs=False, accept_mode=False, ack_stream_init=False):
    if not math.isfinite(timeout) or not 0 < timeout <= 15:
        raise ValueError("Timeout must be finite and between 0 and 15 seconds")
    if dummy_login and not reply_local_hello:
        raise ValueError("Dummy login requires public-hello replay")
    if replay_start_ack and not dummy_login:
        raise ValueError("Start-ack replay requires the isolated dummy-login test")
    if replay_challenge and not replay_start_ack:
        raise ValueError("Public-challenge replay requires start-ack replay")
    if check_srp is not None and (not replay_challenge or check_srp not in ("6", "6a")):
        raise ValueError("SRP lab checking requires a public challenge and variant 6 or 6a")
    if reply_proof and check_srp is None:
        raise ValueError("Server-proof reply requires the isolated SRP check")
    if reply_ivs and not reply_proof:
        raise ValueError("IV reply requires verified dummy SRP completion")
    if accept_mode and not reply_ivs:
        raise ValueError("Mode acknowledgement requires the isolated encrypted channel")
    if ack_stream_init and not accept_mode:
        raise ValueError("Stream-init experiment requires the isolated mode acknowledgement")
    if mode not in ("file", "view"):
        raise ValueError("Only file or view reference modes are supported")
    stop = threading.Event()
    login_status = {}
    login_thread = None
    auth_flight = None
    start_ack = None
    after_ack = None
    public_challenge = None
    after_challenge = None
    proof_check = None
    post_srp = None
    encrypted_flight = None
    post_mode = None
    post_stream_init = None
    # Validate executable before opening the listener.
    connection_command(viewer, "127.0.0.1", 4899)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(timeout)
        port = listener.getsockname()[1]
        command = connection_command(viewer, "127.0.0.1", port)
        if mode == "view":
            command[-1] = "/noinput"
        reference = subprocess.Popen(command, shell=False, cwd=str(Path(viewer).parent),
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        try:
            peer, address = listener.accept()
            with peer:
                if address[0] != "127.0.0.1":
                    raise ValueError("Refusing a non-loopback peer")
                capture = capture_first_flight(peer, timeout=timeout)
                response = None
                following = None
                if reply_local_hello:
                    if bytes.fromhex(capture["hex"]) != HELLO:
                        raise ValueError("Reference sent an unexpected first flight; refusing to relay")
                    with socket.create_connection(("127.0.0.1", 4899), timeout=timeout) as backend:
                        backend.sendall(HELLO)
                        response = read_frame(backend, timeout=timeout, limit=4096)
                    decode_frame(response, limit=4096)
                    if dummy_login:
                        login_thread = threading.Thread(target=submit_dummy_login,
                                                        args=(reference.pid, stop, login_status), daemon=True)
                        login_thread.start()
                    peer.sendall(response)
                    following = capture_first_flight(peer, timeout=timeout, limit=4096)
            if dummy_login:
                # Discovery and authentication can use different connections.
                # This second connection is captured locally, never relayed.
                second, address = listener.accept()
                with second:
                    if address[0] != "127.0.0.1":
                        raise ValueError("Refusing a non-loopback peer")
                    auth_flight = capture_first_flight(second, timeout=timeout, limit=4096)
                    if replay_start_ack:
                        observed = bytes.fromhex("0100000005000002272702000000")
                        if bytes.fromhex(auth_flight["hex"]) != observed:
                            raise ValueError("Unexpected startup request; refusing to continue")
                        with socket.create_connection(("127.0.0.1", 4899), timeout=timeout) as backend:
                            backend.sendall(observed)
                            start_ack = read_frame(backend, timeout=timeout, limit=4096)
                        if decode_frame(start_ack) != b"\x27" + bytes(4):
                            raise ValueError("Unexpected local startup acknowledgement")
                        second.sendall(start_ack)
                        after_ack = capture_first_flight(second, timeout=timeout, limit=4096)
                        if replay_challenge:
                            identity = decode_tlv_message(bytes.fromhex(after_ack["hex"]))
                            expected = [(0x10, b"\x00\x00\x00\x01"), (0x20, "ess".encode("utf-16be"))]
                            if identity != expected:
                                raise ValueError("Unexpected reference identity message; refusing to continue")
                            fields = query_local_challenge("ess", timeout=timeout)
                            public_challenge = challenge_summary(fields)
                            second.sendall(encode_tlv_message(fields))
                            flight = capture_first_flight(second, timeout=timeout, limit=4096)
                            # Never print unclassified crypto values from this phase.
                            after_challenge = {"bytes": flight["bytes"], "end": flight["end"],
                                               "raw_values_omitted": True}
                            if flight["bytes"]:
                                decoded = decode_tlv_message(bytes.fromhex(flight["hex"]))
                                after_challenge.update(challenge_summary(decoded))
                                if check_srp:
                                    client = dict(decoded)
                                    if (len(client) != len(decoded) or set(client) != {0x10, 0x60}
                                            or client[0x10] != b"\x00\x00\x00\x03" or len(client[0x60]) != 256):
                                        raise ValueError("Unexpected reference public-value message")
                                    params = dict(fields)
                                    private_b = secrets.randbits(256) or 1
                                    public_b, expected = lab_server_secrets(
                                        int.from_bytes(params[0x30], "big"), int.from_bytes(params[0x40], "big"),
                                        params[0x50], "ess", DUMMY_PASSWORD, int.from_bytes(client[0x60], "big"),
                                        private_b, check_srp)
                                    second.sendall(encode_tlv_message(((0x10, b"\x00\x00\x00\x04"),
                                                                     (0x60, public_b.to_bytes(256, "big")))))
                                    proof_flight = capture_first_flight(second, timeout=timeout, limit=4096)
                                    proof_fields = decode_tlv_message(bytes.fromhex(proof_flight["hex"]))
                                    proof_check = {"variant_hypothesis": check_srp,
                                                   **challenge_summary(proof_fields), "raw_values_omitted": True,
                                                   "matching_client_proof_tags": [hex(tag) for tag, value in proof_fields
                                                        if len(value) == 20 and hmac.compare_digest(value, expected.client_proof)]}
                                    if reply_proof:
                                        values = dict(proof_fields)
                                        if (set(values) != {0x10, 0x70} or values[0x10] != b"\x00\x00\x00\x05"
                                                or not hmac.compare_digest(values[0x70], expected.client_proof)):
                                            raise ValueError("Dummy client proof did not verify; refusing to authenticate")
                                        second.sendall(encode_tlv_message(((0x10, b"\x00\x00\x00\x06"),
                                                                         (0x70, expected.server_proof))))
                                        flight = capture_first_flight(second, timeout=timeout, limit=4096)
                                        raw = bytes.fromhex(flight["hex"])
                                        post_srp = {"bytes": len(raw), "end": flight["end"],
                                                    "prefix_hex": raw[:9].hex(" "),
                                                    "recv_chunk_sizes": flight["recv_chunk_sizes"],
                                                    "raw_payload_omitted": True}
                                        if reply_ivs:
                                            if raw != b"\x00\x00\x00\x01\x2e":
                                                raise ValueError("Unexpected post-SRP request; refusing IV setup")
                                            iv_pair = secrets.token_bytes(32)
                                            second.sendall(struct.pack(">I", 33) + b"\x2e" + iv_pair)
                                            encrypted_capture = capture_first_flight(second, timeout=timeout, limit=4096)
                                            cipher = bytes.fromhex(encrypted_capture["hex"])
                                            encrypted_flight = {"bytes": len(cipher), "end": encrypted_capture["end"],
                                                                "prefix_hex": cipher[:9].hex(" "),
                                                                "raw_payload_omitted": True}
                                            if (len(cipher) >= 20 and len(cipher[4:]) % 16 == 0
                                                    and struct.unpack_from(">I", cipher)[0] == len(cipher) - 4):
                                                from radmin_records import RecordChannel
                                                # Reverse IV roles for the dummy server.
                                                channel = RecordChannel(expected.key, iv_pair[16:] + iv_pair[:16])
                                                plain = channel.decode(cipher)
                                                encrypted_flight.update({"cbc_aligned": True,
                                                                         "clear_length_prefix": True,
                                                                         "legacy_checksum_verified": True,
                                                                         "payload_bytes": len(plain),
                                                                         "decrypted_prefix_hex": plain[:5].hex(" ")})
                                                if accept_mode:
                                                    if parse_mode_request(plain) != mode:
                                                        raise ValueError("Reference requested an unexpected mode")
                                                    # Native success branch at RVA 0x4da0c.
                                                    # This acknowledges only the fake server session.
                                                    second.sendall(channel.encode(b"\x1a"))
                                                    request = channel.read(second, timeout=timeout)
                                                    post_mode = {"payload_bytes": len(request),
                                                                 "command_byte": hex(request[0]) if request else None,
                                                                 "prefix_hex": request[:5].hex(" "),
                                                                 "legacy_checksum_verified": True,
                                                                 "raw_payload_omitted": True}
                                                    if len(request) == 9 and request[:5] == b"\x35\x10\x00\x00\x04":
                                                        post_mode["field_0x10_u32_be"] = int.from_bytes(request[5:], "big")
                                                    if ack_stream_init:
                                                        post_stream_init = observe_after_stream_init(second, channel, request, timeout)
        except OSError as error:
            raise OSError(f"{error}; test PID={reference.pid}; dummy UI status={json.dumps(login_status)}") from None
        finally:
            stop.set()
            if login_thread:
                login_thread.join(1)
            # The Viewer can forward requests to an existing process. Never
            # terminate it: that could close unrelated sessions.
            reference.poll()
    return {"mode": "loopback initial-exchange research", "listen_port": port,
            "reference_connection_mode": mode,
            "reference_process_id": reference.pid, "real_server_contacted": reply_local_hello,
            "discovery_reply_bytes": len(response) if response else 0, "real_credentials_supplied": False,
            "capture": capture, "replayed_public_server_hello_hex": response.hex(" ") if response else None,
            "following_client_flight": following, "dummy_login": login_status,
            "real_password_used": False, "auth_data_forwarded_to_real_server": False,
            "second_connection_first_flight": auth_flight,
            "replayed_start_ack_hex": start_ack.hex(" ") if start_ack else None,
            "after_start_ack_client_flight": after_ack,
            "replayed_challenge_summary": public_challenge,
            "after_challenge_client_flight": after_challenge, "dummy_srp_proof_check": proof_check,
            "post_srp_client_flight": post_srp, "encrypted_client_flight": encrypted_flight,
            "post_mode_client_message": post_mode, "post_stream_init_client_message": post_stream_init}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--viewer", type=Path, default=DEFAULT_VIEWER)
    parser.add_argument("--timeout", type=float, default=5)
    parser.add_argument("--reply-local-hello", action="store_true",
                        help="Fetch one public hello from local port 4899 and relay it; no authentication")
    parser.add_argument("--dummy-login", action="store_true",
                        help="Enter a public placeholder in this NEW fake-server test process only")
    parser.add_argument("--mode", choices=("file", "view"), default="file")
    parser.add_argument("--replay-start-ack", action="store_true",
                        help="Replay only the observed public 0x27 startup acknowledgement")
    parser.add_argument("--replay-challenge", action="store_true",
                        help="Replay the local account's public SRP parameters to the dummy client")
    parser.add_argument("--check-srp", choices=("6", "6a"),
                        help="Check a dummy client's proof against locally calculated SRP arithmetic; never relay it")
    parser.add_argument("--reply-proof", action="store_true",
                        help="Complete SRP only on the dummy server and observe the next client flight")
    parser.add_argument("--reply-ivs", action="store_true",
                        help="Send fresh IVs only on the dummy server and inspect the next encrypted flight")
    parser.add_argument("--accept-mode", action="store_true",
                        help="Acknowledge only the dummy connection mode and observe the next request")
    parser.add_argument("--ack-stream-init", action="store_true",
                        help="Send a minimum source-accepted 0x35 lab reply and decode the next compressed request")
    args = parser.parse_args()
    try:
        result = capture_viewer(args.viewer, args.timeout, args.reply_local_hello, args.dummy_login,
                                args.mode, args.replay_start_ack, args.replay_challenge, args.check_srp,
                                args.reply_proof, args.reply_ivs, args.accept_mode, args.ack_stream_init)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, ensure_ascii=True, indent=2))
