"""Confirmed read-only directory request; no file mutation commands.

Method 0x21 uses a path in field 0x50. The native string writer at RVA 0x30400
copies a NUL-terminated WCHAR string, replaces its last code unit with 1, and
swaps to UTF-16BE. An empty input therefore produces the observed bytes 00 01.
The native reference confirmed the initial empty-path enumeration request.
Directory-result entries and subsequent file-transfer operations are not parsed.
"""

import struct

from radmin_wire import FrameError


DIRECTORY_METHOD = 0x21


def encode_path(path):
    if not isinstance(path, str):
        raise TypeError("Path must be a string")
    if any(ord(character) < 32 for character in path):
        raise ValueError("Path contains an unsupported control character")
    try:
        return path.encode("utf-16be") + b"\x00\x01"
    except UnicodeError:
        raise ValueError("Path contains unsupported Unicode") from None


def decode_path(value):
    if not isinstance(value, bytes) or len(value) < 2 or len(value) % 2 or not value.endswith(b"\x00\x01"):
        raise FrameError("Invalid path string or missing terminal code unit")
    try:
        path = value[:-2].decode("utf-16be")
    except UnicodeError:
        raise FrameError("Invalid path encoding") from None
    if any(ord(character) < 32 for character in path):
        raise FrameError("Unexpected control character in path")
    return path


def directory_request(path=""):
    return [(0x10, struct.pack(">I", DIRECTORY_METHOD)), (0x50, encode_path(path))]


def parse_directory_request(fields):
    values = dict(fields)
    if (len(values) != len(fields) or set(values) != {0x10, 0x50}
            or values[0x10] != struct.pack(">I", DIRECTORY_METHOD)):
        raise FrameError("Unsupported or ambiguous directory request")
    return decode_path(values[0x50])
