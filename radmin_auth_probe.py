"""Query a local Radmin authentication challenge, without a password or proof.

Only 127.0.0.1:4899 is contacted. No password argument, registry access, account
enumeration, file commands, or successful-login claims. Challenge values remain
in memory; CLI output shows TLV types and lengths, not raw account parameters.
"""

import argparse
import json
import math
import secrets
import socket
import struct

from radmin_wire import decode_frame, decode_tlv_message, encode_frame, encode_tlv_message, read_frame, read_tlv_message


def identity_request(username):
    if not isinstance(username, str) or not username or len(username) > 128:
        raise ValueError("Specify a nonempty test username of at most 128 characters")
    identity = username.encode("utf-16be")
    return encode_tlv_message(((0x10, struct.pack(">I", 1)), (0x20, identity)))


def begin_authentication(peer, request, timeout=3.0):
    peer.sendall(encode_frame(b"\x27\x02\x00\x00\x00"))
    ack = decode_frame(read_frame(peer, timeout=timeout, limit=4096))
    if ack != b"\x27" + bytes(4):
        raise ValueError("The server did not acknowledge the observed startup request")
    peer.sendall(request)
    return decode_tlv_message(read_tlv_message(peer, timeout=timeout, limit=16384))


def query_local_challenge(username, timeout=3.0, include_public_value=False):
    if not math.isfinite(timeout) or not 0 < timeout <= 30:
        raise ValueError("Timeout must be finite and between 0 and 30 seconds")
    request = identity_request(username)
    with socket.create_connection(("127.0.0.1", 4899), timeout=timeout) as peer:
        fields = begin_authentication(peer, request, timeout)
        if include_public_value:
            values = dict(fields)
            if len(values) != len(fields) or set(values) != {0x10, 0x30, 0x40, 0x50}:
                raise ValueError("Unexpected parameter message; refusing public-value exchange")
            if values[0x10] != struct.pack(">I", 2) or len(values[0x30]) != 256 or len(values[0x50]) != 32:
                raise ValueError("Unsupported parameter sizes or message code")
            modulus = int.from_bytes(values[0x30], "big")
            generator = int.from_bytes(values[0x40], "big")
            if modulus.bit_length() != 2048 or modulus % 2 != 1 or generator != 5:
                raise ValueError("Unsupported public group parameters")
            private = secrets.randbits(256)
            while not private:
                private = secrets.randbits(256)
            public = pow(generator, private, modulus).to_bytes(256, "big")
            peer.sendall(encode_tlv_message(((0x10, struct.pack(">I", 3)), (0x60, public))))
            fields = decode_tlv_message(read_tlv_message(peer, timeout=timeout, limit=16384))
            # This probe deliberately stops here. No password, shared key, or
            # client proof is computed or sent; private exponent is not returned.
    return fields


def challenge_summary(fields):
    summary = {"fields": [{"tag": hex(tag), "length": len(value)} for tag, value in fields]}
    values = dict(fields)
    if len(values) != len(fields):
        raise ValueError("Ambiguous duplicate challenge fields")
    if 0x10 in values and len(values[0x10]) == 4:
        summary["code_field_be"] = int.from_bytes(values[0x10], "big")
    if 0x30 in values:
        summary["modulus_bits_candidate"] = int.from_bytes(values[0x30], "big").bit_length()
    if 0x40 in values and len(values[0x40]) <= 4:
        summary["generator_candidate"] = int.from_bytes(values[0x40], "big")
    if summary.get("code_field_be") in (3, 4) and 0x60 in values:
        role = "client" if summary["code_field_be"] == 3 else "server"
        summary[f"{role}_public_bits_candidate"] = int.from_bytes(values[0x60], "big").bit_length()
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--username", required=True)
    parser.add_argument("--public-exchange", action="store_true",
                        help="Also send a fresh password-independent SRP public value; stop before any proof")
    args = parser.parse_args()
    try:
        fields = query_local_challenge(args.username, include_public_value=args.public_exchange)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps({"target": "127.0.0.1:4899", "authenticated": False,
                      "password_or_proof_sent": False,
                      **challenge_summary(fields)}, indent=2))
