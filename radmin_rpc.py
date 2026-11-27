"""Observed shared-stream initialization and bounded compressed TLV messages.

0x35 is a common wrapper, not itself a file operation. Request 0 contains one
integer TLV. Subsequent messages use a BE uncompressed length and persistent raw
DEFLATE with Z_SYNC_FLUSH. Evidence: RVAs 0x62110, 0x810d0, 0x9eef0, 0x9f130.
No RPC method names or file-write operations are inferred by this codec.
"""

import struct
import zlib

from radmin_wire import DEFAULT_LIMIT, FrameError, decode_tlv_fields, encode_tlv_fields


def stream_init_request():
    return b"\x35" + encode_tlv_fields(((0x10, bytes(4)),))


def parse_stream_init_request(payload):
    if not isinstance(payload, bytes) or payload != stream_init_request():
        raise FrameError("Unexpected shared-stream initialization request")


def rpc_summary(fields):
    result = {"fields": [{"tag": hex(tag), "length": len(value)} for tag, value in fields]}
    method = [value for tag, value in fields if tag == 0x10]
    if len(method) == 1 and len(method[0]) == 4:
        result["method_number"] = int.from_bytes(method[0], "big")
    for tag, value in fields:
        if tag == 0x50 and len(value) <= 4:
            result["short_field_0x50_hex"] = value.hex(" ")
    return result


class RpcStream:
    def __init__(self, limit=DEFAULT_LIMIT):
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= DEFAULT_LIMIT:
            raise ValueError("RPC limit must be from 1 to 1048576 bytes")
        self._limit = limit
        self._deflate = zlib.compressobj(level=1, wbits=-15)
        self._inflate = zlib.decompressobj(wbits=-15)
        self._failed = False

    def _check(self):
        if self._failed:
            raise FrameError("RPC stream is unusable after a codec failure; reconnect")

    def encode(self, fields):
        self._check()
        body = encode_tlv_fields(fields)
        if not body or len(body) > self._limit:
            raise FrameError("RPC body is empty or exceeds the limit")
        compressed = self._deflate.compress(body) + self._deflate.flush(zlib.Z_SYNC_FLUSH)
        if len(compressed) + 4 > self._limit:
            self._failed = True
            raise FrameError("Compressed RPC message exceeds the limit")
        return struct.pack(">I", len(body)) + compressed

    def decode(self, message):
        self._check()
        try:
            if not isinstance(message, bytes) or not 4 < len(message) <= self._limit:
                raise FrameError("Invalid compressed RPC message size")
            length = struct.unpack_from(">I", message)[0]
            if not 0 < length <= self._limit:
                raise FrameError("Declared RPC output exceeds the limit")
            if not message.endswith(b"\x00\x00\xff\xff"):
                raise FrameError("Missing RPC sync-flush boundary")
            body = self._inflate.decompress(message[4:], length + 1)
            if (len(body) != length or self._inflate.unconsumed_tail or self._inflate.unused_data
                    or self._inflate.eof):
                raise FrameError("RPC output length or stream boundary is invalid")
            return decode_tlv_fields(body, self._limit)
        except (ValueError, TypeError, zlib.error):
            self._failed = True
            raise FrameError("Invalid compressed RPC stream; reconnect") from None
