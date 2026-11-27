"""RFC 1320 MD4 for the observed legacy record checksum, not for security use."""

import struct


def md4(data):
    if not isinstance(data, bytes):
        raise TypeError("MD4 input must be bytes")
    padded = data + b"\x80"
    padded += bytes((56 - len(padded) % 64) % 64)
    padded += struct.pack("<Q", len(data) * 8)
    state = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    order = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)
    for start in range(0, len(padded), 64):
        words = struct.unpack_from("<16I", padded, start)
        a, b, c, d = state
        for step in range(48):
            if step < 16:
                function = (b & c) | (~b & d)
                index, constant = step, 0
                shift = (3, 7, 11, 19)[step % 4]
            elif step < 32:
                offset = step - 16
                function = (b & c) | (b & d) | (c & d)
                index, constant = (offset % 4) * 4 + offset // 4, 0x5A827999
                shift = (3, 5, 9, 13)[offset % 4]
            else:
                offset = step - 32
                function = b ^ c ^ d
                index, constant = order[offset], 0x6ED9EBA1
                shift = (3, 9, 11, 15)[offset % 4]
            value = (a + function + words[index] + constant) & 0xFFFFFFFF
            rotated = ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF
            a, b, c, d = d, rotated, b, c
        state = tuple((old + new) & 0xFFFFFFFF for old, new in zip(state, (a, b, c, d)))
    return struct.pack("<4I", *state)
