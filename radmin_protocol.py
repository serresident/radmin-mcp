"""Initial Radmin protocol research, NOT an authenticated/file-transfer client.

hello/decode/scan are offline. probe-local sends one known service-identification
request to 127.0.0.1 only, with no credentials, authentication, or file commands.
Fingerprints identify prefixes, not packet boundaries or negotiated encryption.

Sources:
https://svn.nmap.org/nmap/nmap-service-probes (Radmin probe)
https://www.secureideas.com/blog/how-to-create-custom-probes-for-nmap-service/version-detection
https://www.synacktiv.com/en/publications/cracking-radmin-server-3-passwords.html
"""

import argparse
import hashlib
import json
import math
import socket
import struct
import time
from collections import Counter
from pathlib import Path

from inspect_radmin import inspect


HELLO = bytes.fromhex("01 00 00 00 01 00 00 00 08 08")
FINGERPRINTS = (
    ("010000002500000212080200000a", "3.x", "Radmin Security", "authentication advertised"),
    ("010000002571000212080200710a", "3.x", "Windows Security", "authentication advertised"),
    ("010000002559000212080200590a", "3.3", None, "version fingerprint only"),
    ("010000002504000212080200040a", "3.0", None, "version fingerprint only"),
    ("0100000025090001100801000908", "2.x", "Windows Security", "authentication advertised"),
    ("01000000250a0001100801000a08", "2.x", "Radmin Security", "authentication advertised"),
    ("01000000090000104f2f100000040000001c", "3.x", None, "source IP blocked"),
)

# Known constants are search anchors, not proof that a particular function,
# cipher mode, key schedule, or handshake uses them in this installation.
CRYPTO_ANCHORS = {
    "AES S-box prefix (32 bytes)": bytes.fromhex(
        "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"),
    "SHA-1 initial state, little endian": struct.pack(
        "<5I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0),
    "SHA-1 initial state, big endian": struct.pack(
        ">5I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0),
}
for _constant in (0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6):
    CRYPTO_ANCHORS[f"SHA-1 round constant {_constant:08x}, little endian"] = struct.pack("<I", _constant)

API_NAMES = (
    "socket", "connect", "send", "recv", "WSASend", "WSARecv", "WSAStartup", "closesocket",
    "GetProcAddress", "LoadLibraryA", "LoadLibraryW", "CryptGenRandom", "CryptEncrypt", "CryptDecrypt",
    "BCryptEncrypt", "BCryptDecrypt", "InitializeSecurityContextA", "InitializeSecurityContextW",
    "AcquireCredentialsHandleA", "AcquireCredentialsHandleW", "EncryptMessage", "DecryptMessage",
)


def classify_hello(data):
    for prefix_hex, version, authentication, note in FINGERPRINTS:
        prefix = bytes.fromhex(prefix_hex)
        if data.startswith(prefix):
            return {"status": "matched", "product": "Famatech Radmin", "version_hint": version,
                    "authentication_hint": authentication, "note": note, "matched_prefix_bytes": len(prefix)}
    if any(bytes.fromhex(prefix).startswith(data) for prefix, *_ in FINGERPRINTS):
        return {"status": "incomplete", "note": "Not enough bytes to match a known response prefix"}
    # The generic Nmap softmatch also covers unlisted response subtypes.
    # In particular, the installed local server returned subtype byte 0x08.
    generic = {0: 1, 1: 0, 2: 0, 3: 0, 4: 0x25, 6: 0, 9: 8, 11: 0}
    if all(data[index] == value for index, value in generic.items() if index < len(data)):
        if len(data) < 14:
            return {"status": "incomplete", "note": "Possible generic Radmin prefix; more bytes required"}
        return {"status": "family_match", "product": "Famatech Radmin", "version_hint": None,
                "authentication_hint": None, "note": "Generic prefix only; subtype/authentication unknown"}
    return {"status": "unknown", "note": "No known prefix; do not infer packet layout or authentication"}


def probe_local(port=4899, timeout=3.0):
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("Port must be an integer from 1 to 65535")
    if not math.isfinite(timeout) or not 0 < timeout <= 30:
        raise ValueError("Timeout must be finite and between 0 and 30 seconds")
    data = bytearray()
    end = "limit"
    deadline = time.monotonic() + timeout
    # Deliberately fixed numeric loopback: no DNS, external targets, or scanning.
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as peer:
        peer.sendall(HELLO)
        while len(data) < 256:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                end = "timeout"
                break
            peer.settimeout(remaining)
            try:
                chunk = peer.recv(256 - len(data))
            except socket.timeout:
                end = "timeout"
                break
            if not chunk:
                end = "eof"
                break
            data.extend(chunk)
            status = classify_hello(data)["status"]
            if status != "incomplete":
                end = "known_prefix" if status in ("matched", "family_match") else "unknown_prefix"
                break
    return {"target": f"127.0.0.1:{port}", "request_hex": HELLO.hex(" "),
            "received_bytes": len(data), "response_prefix_hex": bytes(data[:32]).hex(" "),
            "received_hex": bytes(data).hex(" "),
            "receive_end": end, "classification": classify_hello(bytes(data)),
            "authenticated": False, "file_transfer_implemented": False,
            "note": "Prefix identification only; receive chunks are not application frames"}


def scan_binary(path):
    """Locate candidate crypto/network anchors on disk; never read process memory."""
    path = Path(path)
    data = path.read_bytes()
    pe = inspect(path)

    def locations(pattern):
        result = []
        offset = 0
        while len(result) < 64:
            offset = data.find(pattern, offset)
            if offset < 0:
                break
            section = next((s for s in pe["sections"]
                            if s["raw_offset"] <= offset < s["raw_offset"] + s["raw_size"]), None)
            item = {"file_offset": hex(offset), "section": section["name"] if section else None}
            if section:
                rva = section["rva"] + offset - section["raw_offset"]
                item.update({"rva": hex(rva), "preferred_va": hex(pe["image_base"] + rva)})
            result.append(item)
            offset += 1
        return result

    sections = []
    for section in pe["sections"]:
        content = data[section["raw_offset"]:section["raw_offset"] + section["raw_size"]]
        histogram = Counter(content)
        entropy = -sum((n / len(content)) * math.log2(n / len(content)) for n in histogram.values()) if content else 0
        sections.append({**section, "entropy_bits_per_byte": round(entropy, 3)})
    return {"path": str(path.resolve()), "sha256": hashlib.sha256(data).hexdigest(),
            "machine": pe["machine"], "preferred_image_base": hex(pe["image_base"]),
            "entry_rva": hex(pe["entry_rva"]), "sections": sections, "imports": pe["imports"],
            "crypto_candidates": {name: locations(pattern) for name, pattern in CRYPTO_ANCHORS.items()},
            "api_string_candidates": {name: locations(name.encode("ascii") + b"\0") for name in API_NAMES},
            "interpretation": "Anchors only. Missing anchors do not exclude an algorithm; ASLR changes runtime VAs."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("hello", help="Print identification request, offline")
    decode = commands.add_parser("decode", help="Classify an existing response prefix, offline")
    decode.add_argument("hex_bytes")
    probe = commands.add_parser("probe-local", help="Send one unauthenticated hello to 127.0.0.1 only")
    probe.add_argument("--port", type=int, default=4899)
    probe.add_argument("--timeout", type=float, default=3)
    scan = commands.add_parser("scan", help="Scan an installed PE file offline")
    scan.add_argument("path")
    args = parser.parse_args()
    try:
        if args.command == "hello":
            result = {"request_hex": HELLO.hex(" "), "length": len(HELLO), "network_access": False}
        elif args.command == "decode":
            result = classify_hello(bytes.fromhex(args.hex_bytes))
        elif args.command == "scan":
            result = scan_binary(args.path)
        else:
            result = probe_local(args.port, args.timeout)
    except (OSError, ValueError, struct.error) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(result, ensure_ascii=True, indent=2))


if __name__ == "__main__":
    main()
