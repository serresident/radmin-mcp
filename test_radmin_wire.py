import struct
import unittest

from radmin_protocol import HELLO
from radmin_wire import (FrameError, checksum, decode_frame, decode_tlv_fields, decode_tlv_message, encode_frame,
                         encode_tlv_fields, encode_tlv_message, parse_header, read_frame, read_tlv_message)


class Peer:
    def __init__(self, data, step=4096):
        self.data = data
        self.step = step
        self.requests = []

    def settimeout(self, timeout):
        pass

    def recv(self, count):
        self.requests.append(count)
        size = min(count, self.step)
        result, self.data = self.data[:size], self.data[size:]
        return result


class WireTests(unittest.TestCase):
    def test_reference_client_hello(self):
        self.assertEqual(encode_frame(b"\x08"), HELLO)
        self.assertEqual(decode_frame(HELLO), b"\x08")

    def test_observed_server_hello(self):
        response = bytes.fromhex("010000002508000212080200080a") + bytes(32)
        payload = decode_frame(response)
        self.assertEqual(len(payload), 37)
        self.assertEqual(checksum(payload), 0x08000212)
        self.assertEqual(encode_frame(payload), response)

    def test_observed_reference_second_connection_request(self):
        request = bytes.fromhex("0100000005000002272702000000")
        payload = decode_frame(request)
        self.assertEqual(payload, b"\x27\x02\x00\x00\x00")
        self.assertEqual(encode_frame(payload), request)

    def test_partial_words_and_overflow(self):
        self.assertEqual(checksum(b"\x01\x02\x03"), 0x00030201)
        self.assertEqual(checksum(b"\xff" * 4 + b"\x01"), 0)
        self.assertEqual(checksum(b""), 0)

    def test_bad_checksum_and_wrong_size(self):
        for data in (HELLO[:-1], HELLO + b"extra", HELLO[:-1] + b"\x09"):
            with self.subTest(data=data), self.assertRaises(FrameError):
                decode_frame(data)

    def test_unknown_markers_and_excessive_lengths(self):
        for header in (struct.pack(">BII", 2, 1, 8), struct.pack(">BII", 1, 0xFFFFFFFF, 0)):
            with self.assertRaises(FrameError):
                parse_header(header)

    def test_fragmented_and_coalesced_frames(self):
        peer = Peer(HELLO + encode_frame(b"abcde"), step=2)
        self.assertEqual(read_frame(peer), HELLO)
        self.assertEqual(decode_frame(read_frame(peer)), b"abcde")
        self.assertEqual(peer.data, b"")

    def test_refuses_length_before_reading_payload(self):
        peer = Peer(struct.pack(">BII", 1, 9000, 0) + b"unused")
        with self.assertRaises(FrameError):
            read_frame(peer, limit=4096)
        self.assertEqual(peer.requests, [9])

    def test_truncated_stream_and_invalid_timeouts(self):
        with self.assertRaises(FrameError):
            read_frame(Peer(HELLO[:-1]))
        for timeout in (0, -1, 31, float("inf"), float("nan")):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                read_frame(Peer(HELLO), timeout=timeout)

    def test_observed_identity_message_preserves_native_header(self):
        message = bytes.fromhex("00000012100000040000000120000006006500730073")
        fields = [(0x10, b"\x00\x00\x00\x01"), (0x20, "ess".encode("utf-16be"))]
        self.assertEqual(decode_tlv_message(message), fields)
        self.assertEqual(encode_tlv_message(fields), message)

    def test_fragmented_and_coalesced_tlv_messages(self):
        first = encode_tlv_message([(0xA8, b"hello")])
        second = encode_tlv_message([(0x20, b"world")])
        peer = Peer(first + second, step=1)
        self.assertEqual(read_tlv_message(peer), first)
        self.assertEqual(read_tlv_message(peer), second)

    def test_malformed_and_duplicate_tlv_fields(self):
        for message in (b"", b"\x00\x00\x00\x01x", bytes.fromhex("000000041000ffff")):
            with self.subTest(message=message), self.assertRaises(FrameError):
                decode_tlv_message(message)
        fields = [(0x10, b"a"), (0x10, b"b")]
        self.assertEqual(decode_tlv_message(encode_tlv_message(fields)), fields)

    def test_tlv_rejects_oversized_before_reading_body(self):
        peer = Peer(struct.pack(">I", 20000) + b"unused")
        with self.assertRaises(FrameError):
            read_tlv_message(peer, limit=4096)
        self.assertEqual(peer.requests, [4])

    def test_encoder_and_decoder_share_field_count_limit(self):
        self.assertEqual(len(decode_tlv_message(encode_tlv_message([(0x10, b"")] * 128))), 128)
        with self.assertRaises(FrameError):
            encode_tlv_message([(0x10, b"")] * 129)

    def test_native_27_bit_length_does_not_become_part_of_the_tag(self):
        value = b"x" * 65536
        encoded = encode_tlv_fields([(0x18, value)])
        self.assertEqual(encoded[:4], bytes.fromhex("18010000"))
        self.assertEqual(decode_tlv_fields(encoded), [(0x18, value)])

    def test_only_five_tag_bits_are_allowed(self):
        for tag in (1, 0x11, 0x1234, 256, -1, True):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                encode_tlv_fields([(tag, b"data")])
        fields = [(0, b"a"), (0xF8, b"b")]
        self.assertEqual(decode_tlv_fields(encode_tlv_fields(fields)), fields)

    def test_large_declared_field_is_bounded_without_allocation(self):
        with self.assertRaises(FrameError):
            decode_tlv_fields(bytes.fromhex("17ffffff"))


if __name__ == "__main__":
    unittest.main()
