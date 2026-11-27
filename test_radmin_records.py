import struct
import unittest

from radmin_records import RecordChannel, pad_payload, record_checksum, unpad_payload
from radmin_md4 import md4
from radmin_wire import FrameError


class Peer:
    def __init__(self, data):
        self.data = data

    def settimeout(self, value):
        pass

    def recv(self, count):
        size = min(count, 2)
        result, self.data = self.data[:size], self.data[size:]
        return result


class RecordTests(unittest.TestCase):
    def pair(self, limit=1024 * 1024):
        key = bytes(range(40))
        ivs = bytes(range(32))
        return RecordChannel(key, ivs, limit), RecordChannel(key, ivs[16:] + ivs[:16], limit)

    def test_checksum_definition_and_64_bit_carry(self):
        prefix = bytes.fromhex("1a00000004cccc")
        digest = md4(bytes.fromhex("1a00000004cccc00"))
        expected = bytes((digest[i] + digest[i + 8]) & 255 for i in range(8))
        self.assertEqual(record_checksum(prefix), expected)
        self.assertEqual(record_checksum(b"\xff" * 8 + b"\x01"), record_checksum(bytes(8)))

    def test_padding_boundaries(self):
        for length in (1, 5, 7, 8, 15, 16, 23, 24, 130):
            with self.subTest(length=length):
                payload = b"x" * length
                padded = pad_payload(payload)
                self.assertEqual(len(padded) % 16, 0)
                self.assertEqual(padded[-1], len(padded) - length)
                self.assertEqual(unpad_payload(padded), payload)
        self.assertEqual(pad_payload(b"12345")[5:7], b"\xcc\xcc")

    def test_receiver_does_not_require_literal_cc_filler(self):
        plain = bytearray(pad_payload(b"12345"))
        plain[5] = 0xAB
        plain[-9:-1] = record_checksum(bytes(plain[:-9]))
        self.assertEqual(unpad_payload(bytes(plain)), b"12345")

    def test_bidirectional_continuous_records(self):
        client, server = self.pair()
        for payload in (b"one", b"two" * 50, b"three"):
            self.assertEqual(server.decode(client.encode(payload)), payload)
            self.assertEqual(client.decode(server.encode(payload[::-1])), payload[::-1])

    def test_fragmented_and_coalesced_network_records(self):
        client, server = self.pair()
        peer = Peer(client.encode(b"one") + client.encode(b"two"))
        self.assertEqual(server.read(peer), b"one")
        self.assertEqual(server.read(peer), b"two")
        self.assertEqual(peer.data, b"")

    def test_bad_integrity_and_padding_are_rejected(self):
        for index, value in ((-1, 0), (-1, 25), (0, 0)):
            plain = bytearray(pad_payload(b"12345"))
            plain[index] = value
            with self.subTest(index=index, value=value), self.assertRaises(FrameError):
                unpad_payload(bytes(plain))

    def test_receive_error_permanently_invalidates_channel(self):
        client, server = self.pair()
        record = client.encode(b"one")
        damaged = record[:-1] + bytes([record[-1] ^ 1])
        with self.assertRaises(FrameError):
            server.decode(damaged)
        with self.assertRaisesRegex(FrameError, "unusable"):
            server.decode(record)

    def test_oversized_length_is_rejected_before_body_read(self):
        _, server = self.pair(limit=16)
        peer = Peer(struct.pack(">I", 32) + b"unused")
        with self.assertRaises(FrameError):
            server.read(peer)
        self.assertEqual(peer.data, b"unused")

    def test_limits_do_not_advance_sender_on_invalid_payload(self):
        client, server = self.pair(limit=16)
        with self.assertRaises(FrameError):
            client.encode(b"x" * 8)
        self.assertEqual(server.decode(client.encode(b"x" * 7)), b"x" * 7)

    def test_invalid_limits_are_rejected_consistently(self):
        for limit in (0, 15, 1048577, True, 1.5):
            with self.subTest(limit=limit):
                with self.assertRaises(ValueError):
                    pad_payload(b"one", limit)
                with self.assertRaises(ValueError):
                    RecordChannel(bytes(40), bytes(32), limit)


if __name__ == "__main__":
    unittest.main()
