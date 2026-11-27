"""Observed marker-1 Radmin frame envelope; payload meanings remain separate.

Observed layout: marker byte 1, uint32 BE payload length, uint32 BE checksum,
then payload. The candidate checksum sums uint32 LE payload words modulo 2**32,
with a final partial word zero-padded. No other markers are implemented.

TLV fields use a BE uint32 header: top 5 bits are the tag, low 27 bits the
length. The API names tags by their encoded high byte (0x10, 0x18, etc.).
Evidence: native writer at RVA 0x93e40, mask 0x07000000, limit 0x07ffffff.
"""

import math
import socket
import struct
import time


HEADER = struct.Struct(">BII")
DEFAULT_LIMIT = 1024 * 1024


class FrameError(ValueError):
    pass


def checksum(payload):
    padded = payload + bytes((-len(payload)) % 4)
    return sum(word for word, in struct.iter_unpack("<I", padded)) & 0xFFFFFFFF


def encode_frame(payload):
    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")
    if len(payload) > DEFAULT_LIMIT:
        raise FrameError("Payload exceeds supported frame limit")
    return HEADER.pack(1, len(payload), checksum(payload)) + payload


def parse_header(header, limit=DEFAULT_LIMIT):
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= DEFAULT_LIMIT:
        raise ValueError("Frame limit must be from 1 to 1048576 bytes")
    if len(header) != HEADER.size:
        raise FrameError("A frame header must contain exactly 9 bytes")
    marker, length, expected = HEADER.unpack(header)
    if marker != 1:
        raise FrameError("Unsupported frame marker")
    if length > limit:
        raise FrameError("Declared payload length exceeds the frame limit")
    return length, expected


def decode_frame(data, limit=DEFAULT_LIMIT):
    length, expected = parse_header(data[:HEADER.size], limit)
    if len(data) != HEADER.size + length:
        raise FrameError("Input does not contain exactly one complete frame")
    payload = data[HEADER.size:]
    if checksum(payload) != expected:
        raise FrameError("Frame checksum mismatch")
    return payload


def _read_exact(peer, count, deadline):
    data = bytearray()
    while len(data) < count:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise socket.timeout("Packet read deadline exceeded")
        peer.settimeout(remaining)
        chunk = peer.recv(count - len(data))
        if not chunk:
            raise FrameError("Peer closed before the complete packet was received")
        data.extend(chunk)
    return bytes(data)


def read_frame(peer, timeout=3.0, limit=DEFAULT_LIMIT):
    if not math.isfinite(timeout) or not 0 < timeout <= 30:
        raise ValueError("Timeout must be finite and between 0 and 30 seconds")
    # Validate the bound before reading any bytes from the peer.
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= DEFAULT_LIMIT:
        raise ValueError("Frame limit must be from 1 to 1048576 bytes")
    deadline = time.monotonic() + timeout
    header = _read_exact(peer, HEADER.size, deadline)
    length, _ = parse_header(header, limit)
    data = header + _read_exact(peer, length, deadline)
    decode_frame(data, limit)
    return data


def encode_tlv_fields(fields):
    body = bytearray()
    for count, (tag, value) in enumerate(fields, 1):
        if count > 128:
            raise FrameError("Too many TLV fields")
        if not isinstance(tag, int) or isinstance(tag, bool) or not 0 <= tag <= 0xF8 or tag & 7:
            raise ValueError("TLV tag must be an encoded high byte with its low three bits clear")
        if not isinstance(value, bytes):
            raise TypeError("TLV value must be bytes")
        if len(body) + 4 + len(value) > DEFAULT_LIMIT:
            raise FrameError("TLV message exceeds supported size")
        body.extend(struct.pack(">I", (tag << 24) | len(value)))
        body.extend(value)
    return bytes(body)


def encode_tlv_message(fields):
    body = encode_tlv_fields(fields)
    return struct.pack(">I", len(body)) + body


def decode_tlv_fields(data, limit=DEFAULT_LIMIT):
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= DEFAULT_LIMIT:
        raise ValueError("TLV limit must be from 1 to 1048576 bytes")
    if len(data) > limit:
        raise FrameError("TLV body exceeds the limit")
    fields = []
    position = 0
    while position < len(data):
        if len(fields) >= 128 or len(data) - position < 4:
            raise FrameError("Too many TLV fields or an incomplete field header")
        header = struct.unpack_from(">I", data, position)[0]
        tag = (header >> 24) & 0xF8
        size = header & 0x07FFFFFF
        position += 4
        if size > len(data) - position:
            raise FrameError("TLV field extends beyond its message")
        fields.append((tag, data[position:position + size]))
        position += size
    return fields


def decode_tlv_message(data, limit=DEFAULT_LIMIT):
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= DEFAULT_LIMIT:
        raise ValueError("TLV limit must be from 1 to 1048576 bytes")
    if len(data) < 4:
        raise FrameError("TLV message is missing its length prefix")
    length = struct.unpack_from(">I", data)[0]
    if length > limit or length != len(data) - 4:
        raise FrameError("TLV message length is invalid or exceeds the limit")
    return decode_tlv_fields(data[4:], limit)


def read_sized_message(peer, timeout=3.0, limit=DEFAULT_LIMIT):
    if not math.isfinite(timeout) or not 0 < timeout <= 30:
        raise ValueError("Timeout must be finite and between 0 and 30 seconds")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= DEFAULT_LIMIT:
        raise ValueError("Message limit must be from 1 to 1048576 bytes")
    deadline = time.monotonic() + timeout
    header = _read_exact(peer, 4, deadline)
    length = struct.unpack(">I", header)[0]
    if length > limit:
        raise FrameError("Declared message length exceeds the limit")
    return header + _read_exact(peer, length, deadline)


def read_tlv_message(peer, timeout=3.0, limit=DEFAULT_LIMIT):
    message = read_sized_message(peer, timeout, limit)
    decode_tlv_message(message, limit)
    return message
