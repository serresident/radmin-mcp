"""Observed length-prefixed CBC records and legacy integrity trailer.

This checksum is NOT a MAC. It sums LE uint64 words (zero-padded last word),
hashes the 8-byte LE sum with MD4, then adds digest halves bytewise modulo 256.
Native padding is payload, 0xCC filler, 8 checksum bytes, one padding-count byte.
Evidence: Viewer RVAs 0x4e450, 0x4e580, 0x4eca0, 0x9f640.
No compression, file command semantics, or application authorization is inferred.
"""

import hmac
import struct

from radmin_crypto import CbcChannel
from radmin_md4 import md4
from radmin_wire import DEFAULT_LIMIT, FrameError, read_sized_message


def record_checksum(data):
    if not isinstance(data, bytes):
        raise TypeError("Checksum input must be bytes")
    aligned = data + bytes((-len(data)) % 8)
    total = sum(word for word, in struct.iter_unpack("<Q", aligned)) & 0xFFFFFFFFFFFFFFFF
    digest = md4(total.to_bytes(8, "little"))
    return bytes((digest[i] + digest[i + 8]) & 255 for i in range(8))


def pad_payload(payload, limit=DEFAULT_LIMIT):
    if not isinstance(limit, int) or isinstance(limit, bool) or not 16 <= limit <= DEFAULT_LIMIT:
        raise ValueError("Record limit must be from 16 to 1048576 bytes")
    if not isinstance(payload, bytes) or not payload:
        raise FrameError("Record payload must be nonempty bytes")
    length = ((len(payload) + 24) // 16) * 16
    if length > limit:
        raise FrameError("Encrypted payload exceeds the record limit")
    prefix = payload + b"\xCC" * (length - 9 - len(payload))
    return prefix + record_checksum(prefix) + bytes([length - len(payload)])


def unpad_payload(plaintext):
    if not isinstance(plaintext, bytes) or not plaintext or len(plaintext) % 16:
        raise FrameError("Invalid decrypted record alignment")
    padding = plaintext[-1]
    if not 9 <= padding <= 24 or padding >= len(plaintext):
        raise FrameError("Invalid record padding length")
    if not hmac.compare_digest(plaintext[-9:-1], record_checksum(plaintext[:-9])):
        raise FrameError("Record checksum verification failed")
    # The native receiver verifies the checksum, not the 0xCC filler itself.
    return plaintext[:-padding]


class RecordChannel:
    def __init__(self, srp_key, iv_pair, limit=DEFAULT_LIMIT):
        if not isinstance(limit, int) or isinstance(limit, bool) or not 16 <= limit <= DEFAULT_LIMIT:
            raise ValueError("Record limit must be from 16 to 1048576 bytes")
        self._cipher = CbcChannel(srp_key, iv_pair)
        self._limit = limit
        self._failed = False

    def _check(self):
        if self._failed:
            raise FrameError("Channel is unusable after a receive failure; reconnect")

    def encode(self, payload):
        self._check()
        plain = pad_payload(payload, self._limit)
        cipher = self._cipher.encrypt(plain)
        return struct.pack(">I", len(cipher)) + cipher

    def decode(self, record):
        self._check()
        try:
            if not isinstance(record, bytes) or len(record) < 20:
                raise FrameError("Incomplete encrypted record")
            length = struct.unpack_from(">I", record)[0]
            if length > self._limit or length != len(record) - 4 or length % 16:
                raise FrameError("Invalid encrypted record length")
            return unpad_payload(self._cipher.decrypt(record[4:]))
        except (ValueError, TypeError):
            self._failed = True
            raise

    def read(self, peer, timeout=3.0):
        self._check()
        try:
            return self.decode(read_sized_message(peer, timeout, self._limit))
        except (OSError, ValueError, TypeError):
            self._failed = True
            raise
