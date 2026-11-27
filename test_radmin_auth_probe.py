import unittest
from unittest.mock import patch

from radmin_auth_probe import challenge_summary, query_local_challenge
from radmin_wire import encode_frame, encode_tlv_message


class Peer:
    def __init__(self, data):
        self.data = data
        self.sent = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, timeout):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, count):
        result, self.data = self.data[:count], self.data[count:]
        return result


class AuthProbeTests(unittest.TestCase):
    def test_query_sends_only_observed_setup_and_identity(self):
        expected = [(0x10, bytes(4)), (0x30, b"public test parameters")]
        peer = Peer(encode_frame(b"\x27" + bytes(4)) + encode_tlv_message(expected))
        with patch("radmin_auth_probe.socket.create_connection", return_value=peer) as connect:
            fields = query_local_challenge("ess")
        connect.assert_called_once_with(("127.0.0.1", 4899), timeout=3.0)
        self.assertEqual(fields, expected)
        self.assertEqual(peer.sent, [encode_frame(b"\x27\x02\x00\x00\x00"),
                                    encode_tlv_message([(0x10, b"\x00\x00\x00\x01"),
                                                        (0x20, "ess".encode("utf-16be"))])])
        self.assertTrue(peer.closed)

    def test_bad_start_ack_does_not_send_identity(self):
        peer = Peer(encode_frame(b"\x27\x01\x00\x00\x00"))
        with patch("radmin_auth_probe.socket.create_connection", return_value=peer):
            with self.assertRaises(ValueError):
                query_local_challenge("ess")
        self.assertEqual(len(peer.sent), 1)
        self.assertTrue(peer.closed)

    def test_invalid_identity_never_connects(self):
        with patch("radmin_auth_probe.socket.create_connection") as connect:
            for identity in (None, "", "x" * 129):
                with self.subTest(identity_type=type(identity).__name__), self.assertRaises(ValueError):
                    query_local_challenge(identity)
        connect.assert_not_called()

    def test_public_exchange_contains_no_password_or_proof(self):
        modulus = (1 << 2048) - 159
        parameters = [(0x10, b"\x00\x00\x00\x02"), (0x30, modulus.to_bytes(256, "big")),
                      (0x40, b"\x05"), (0x50, b"s" * 32)]
        public_reply = [(0x10, b"\x00\x00\x00\x04"), (0x70, (255).to_bytes(256, "big"))]
        peer = Peer(encode_frame(b"\x27" + bytes(4)) + encode_tlv_message(parameters)
                    + encode_tlv_message(public_reply))
        with patch("radmin_auth_probe.socket.create_connection", return_value=peer), \
                patch("radmin_auth_probe.secrets.randbits", return_value=3):
            result = query_local_challenge("ess", include_public_value=True)
        self.assertEqual(result, public_reply)
        self.assertEqual(peer.sent[-1], encode_tlv_message([(0x10, b"\x00\x00\x00\x03"),
                                                           (0x60, (125).to_bytes(256, "big"))]))
        self.assertEqual(len(peer.sent), 3)
        self.assertTrue(peer.closed)

    def test_invalid_timeout_never_connects(self):
        with patch("radmin_auth_probe.socket.create_connection") as connect:
            for timeout in (0, -1, 31, float("inf"), float("nan")):
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    query_local_challenge("ess", timeout=timeout)
        connect.assert_not_called()

    def test_summary_omits_raw_values_and_rejects_duplicate_tags(self):
        result = challenge_summary([(0x10, b"\x00\x00\x00\x02"), (0x50, b"s" * 32)])
        self.assertEqual(result["code_field_be"], 2)
        self.assertNotIn("s" * 32, str(result))
        with self.assertRaises(ValueError):
            challenge_summary([(0x10, b"a"), (0x10, b"b")])


if __name__ == "__main__":
    unittest.main()
