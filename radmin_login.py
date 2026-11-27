"""One local SRP login diagnostic, with peer-proof validation and no file commands.

The CLI accepts NO password argument/environment variable. Windows CredUI obtains
it in a local, nonpersistent dialog. Only a redacted success/error result is
printed; keys, exponents, proofs, salts, and passwords are not output or saved.
This verifies SRP only, NOT the post-login encrypted/file-transfer protocol.
"""

import argparse
import ctypes
import hmac
import json
import math
import os
import secrets
import socket
from ctypes import wintypes as w

from radmin_auth_probe import begin_authentication, identity_request, query_local_challenge
from radmin_srp import RADMIN_MODULUS, client_secrets
from radmin_wire import decode_tlv_message, encode_tlv_message, read_tlv_message


class AuthenticationError(ValueError):
    pass


def parameters(fields):
    values = dict(fields)
    if len(values) != len(fields) or set(values) != {0x10, 0x30, 0x40, 0x50}:
        raise AuthenticationError("Unsupported or ambiguous parameter response")
    if values[0x10] != b"\x00\x00\x00\x02":
        raise AuthenticationError("The server did not provide SRP parameters")
    if values[0x30] != RADMIN_MODULUS.to_bytes(256, "big") or values[0x40] != b"\x05":
        raise AuthenticationError("The server group does not match the pinned public Radmin group")
    if len(values[0x50]) != 32:
        raise AuthenticationError("Unsupported salt length")
    return values[0x50]


def authenticate_local(username, password, timeout=3.0):
    if not math.isfinite(timeout) or not 0 < timeout <= 30:
        raise ValueError("Timeout must be finite and between 0 and 30 seconds")
    request = identity_request(username)
    if not isinstance(password, str) or not password:
        raise ValueError("A nonempty password string is required")
    with socket.create_connection(("127.0.0.1", 4899), timeout=timeout) as peer:
        salt = parameters(begin_authentication(peer, request, timeout))
        private = secrets.randbits(256)
        while not private:
            private = secrets.randbits(256)
        public = pow(5, private, RADMIN_MODULUS)
        public_bytes = public.to_bytes((public.bit_length() + 7) // 8, "big")
        peer.sendall(encode_tlv_message(((0x10, b"\x00\x00\x00\x03"), (0x60, public_bytes))))
        fields = decode_tlv_message(read_tlv_message(peer, timeout=timeout, limit=16384))
        values = dict(fields)
        if (len(fields) != len(values) or set(values) != {0x10, 0x60}
                or values[0x10] != b"\x00\x00\x00\x04" or not 1 <= len(values[0x60]) <= 256):
            raise AuthenticationError("Unsupported server-public response")
        public_b = int.from_bytes(values[0x60], "big")
        session = client_secrets(RADMIN_MODULUS, 5, salt, username, password, private, public_b, "6a")
        peer.sendall(encode_tlv_message(((0x10, b"\x00\x00\x00\x05"), (0x70, session.client_proof))))
        fields = decode_tlv_message(read_tlv_message(peer, timeout=timeout, limit=16384))
        values = dict(fields)
        if (len(fields) != len(values) or set(values) != {0x10, 0x70}
                or values[0x10] != b"\x00\x00\x00\x06" or len(values[0x70]) != 20):
            code = values.get(0x10, b"")
            public_code = int.from_bytes(code, "big") if len(code) == 4 else None
            shape = [(hex(tag), len(value)) for tag, value in fields]
            raise AuthenticationError(f"Authentication rejected or unsupported proof response; code={public_code}, fields={shape}")
        if not hmac.compare_digest(values[0x70], session.server_proof):
            raise AuthenticationError("Server proof verification failed; session is not trusted")
    return {"target": "127.0.0.1:4899", "srp_authenticated": True, "server_proof_verified": True,
            "file_transfer_ready": False, "file_commands_sent": 0,
            "note": "SRP diagnostic only; socket closed before post-login protocol operations"}


def credential_ui(username):
    if os.name != "nt":
        raise OSError("The protected credential dialog requires Windows")
    class Info(ctypes.Structure):
        _fields_ = [("size", w.DWORD), ("parent", w.HWND), ("message", w.LPCWSTR),
                    ("caption", w.LPCWSTR), ("banner", w.HBITMAP)]
    prompt = ctypes.WinDLL("credui", use_last_error=True).CredUIPromptForCredentialsW
    prompt.argtypes = [ctypes.POINTER(Info), w.LPCWSTR, ctypes.c_void_p, w.DWORD,
                       w.LPWSTR, w.ULONG, w.LPWSTR, w.ULONG, ctypes.POINTER(w.BOOL), w.DWORD]
    prompt.restype = w.DWORD
    info = Info(ctypes.sizeof(Info), None,
                "Local Radmin protocol test: 127.0.0.1:4899. Password is not saved.",
                "Radmin Protocol Test", None)
    user = ctypes.create_unicode_buffer(username, 514)
    password = ctypes.create_unicode_buffer(257)
    save = w.BOOL(False)
    try:
        # GENERIC_CREDENTIALS | ALWAYS_SHOW_UI | DO_NOT_PERSIST |
        # EXCLUDE_CERTIFICATES | KEEP_USERNAME. No save-password checkbox.
        result = prompt(ctypes.byref(info), "Radmin protocol research (loopback only)", None, 0,
                        user, len(user), password, len(password), ctypes.byref(save),
                        0x40000 | 0x80 | 0x2 | 0x8 | 0x100000)
        if result == 1223:
            raise AuthenticationError("Credential input cancelled; no login was attempted")
        if result:
            raise OSError("Protected credential input failed")
        if user.value != username:
            raise AuthenticationError("The test username cannot be changed in the credential dialog")
        return password.value
    finally:
        # Native buffers are erased. Python strings/hash state cannot be
        # guaranteed erased; they are not persisted or returned in diagnostics.
        ctypes.memset(ctypes.addressof(password), 0, ctypes.sizeof(password))
        ctypes.memset(ctypes.addressof(user), 0, ctypes.sizeof(user))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--username", required=True)
    parser.add_argument("--credential-ui", action="store_true", required=True)
    args = parser.parse_args()
    try:
        # Validate public parameters before asking for a password. Do not keep
        # a server connection waiting while the user interacts with the dialog.
        parameters(query_local_challenge(args.username))
        print("Protected local credential input opened. One login attempt only.", flush=True)
        password = credential_ui(args.username)
        try:
            result = authenticate_local(args.username, password)
        finally:
            password = None
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, indent=2))
