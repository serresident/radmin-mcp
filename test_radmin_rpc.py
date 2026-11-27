import struct
import unittest
import zlib

from radmin_rpc import RpcStream, parse_stream_init_request, rpc_summary, stream_init_request
from radmin_wire import FrameError, encode_tlv_fields


class RpcTests(unittest.TestCase):
    def test_observed_stream_request(self):
        payload = bytes.fromhex("351000000400000000")
        self.assertEqual(stream_init_request(), payload)
        parse_stream_init_request(payload)
        for malformed in (b"", payload[:-1], payload + b"extra", payload[:-1] + b"\x01"):
            with self.assertRaises(FrameError):
                parse_stream_init_request(malformed)

    def test_decode_independent_raw_deflate_fixture(self):
        fields = [(0x10, struct.pack(">I", 33)), (0x50, b"\x00\x00")]
        body = encode_tlv_fields(fields)
        compressor = zlib.compressobj(level=1, wbits=-15)
        fixture = struct.pack(">I", len(body)) + compressor.compress(body) + compressor.flush(zlib.Z_SYNC_FLUSH)
        self.assertEqual(RpcStream().decode(fixture), fields)

    def test_native_viewer_empty_path_fixture(self):
        # Captured only after whitelisting the fixed, public empty-path request.
        fixture = bytes.fromhex("0000000e12606060616060500c606060626004000000ffff")
        expected = [(0x10, struct.pack(">I", 33)), (0x50, b"\x00\x01")]
        self.assertEqual(RpcStream().decode(fixture), expected)

    def test_persistent_dictionary_and_bidirectional_contexts(self):
        sender, receiver = RpcStream(), RpcStream()
        fields = [(0x10, struct.pack(">I", 33)), (0x50, b"repeat/" * 2000)]
        first, second = sender.encode(fields), sender.encode(fields)
        self.assertEqual(receiver.decode(first), fields)
        self.assertEqual(receiver.decode(second), fields)
        self.assertEqual(sender.decode(receiver.encode([(0xB0, b"reply")])), [(0xB0, b"reply")])
        with self.assertRaises(FrameError):
            RpcStream().decode(second)

    def test_compression_bomb_is_bounded_and_poisons_stream(self):
        compressor = zlib.compressobj(wbits=-15)
        compressed = compressor.compress(b"x" * 100000) + compressor.flush(zlib.Z_SYNC_FLUSH)
        stream = RpcStream(limit=4096)
        with self.assertRaises(FrameError):
            stream.decode(struct.pack(">I", 1) + compressed)
        with self.assertRaisesRegex(FrameError, "unusable"):
            stream.encode([(0x10, bytes(4))])

    def test_invalid_headers_and_missing_flush_are_rejected(self):
        valid = RpcStream().encode([(0x10, bytes(4))])
        for packet in (b"", struct.pack(">I", 0xFFFFFFFF) + b"x", valid[:-1],
                       struct.pack(">I", 1000) + valid[4:]):
            with self.subTest(length=len(packet)), self.assertRaises(FrameError):
                RpcStream().decode(packet)

    def test_summary_does_not_log_path_or_opaque_values(self):
        fields = [(0x10, struct.pack(">I", 33)), (0x50, b"private-test-path")]
        result = rpc_summary(fields)
        self.assertEqual(result["method_number"], 33)
        self.assertNotIn("private-test-path", str(result))


if __name__ == "__main__":
    unittest.main()
