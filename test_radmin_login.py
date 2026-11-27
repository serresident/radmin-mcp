import hmac
import unittest
from unittest.mock import patch

from radmin_login import AuthenticationError, authenticate_local, parameters
from radmin_srp import RADMIN_MODULUS, lab_server_secrets
from radmin_wire import decode_tlv_message, encode_frame, encode_tlv_message


class Server:
    def __init__(self, wrong_proof=False, bad_group=False):
        self.stage = 0
        self.buffer = b""
        self.sent = []
        self.closed = False
        self.wrong_proof = wrong_proof
        self.bad_group = bad_group

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def settimeout(self, value):
        pass

    def recv(self, count):
        value, self.buffer = self.buffer[:count], self.buffer[count:]
        return value

    def sendall(self, data):
        self.sent.append(data)
        if self.stage == 0:
            self.buffer = encode_frame(b"\x27" + bytes(4))
        elif self.stage == 1:
            modulus = RADMIN_MODULUS + (2 if self.bad_group else 0)
            self.buffer = encode_tlv_message([(0x10, b"\x00\x00\x00\x02"),
                                              (0x30, modulus.to_bytes(256, "big")),
                                              (0x40, b"\x05"), (0x50, b"s" * 32)])
        elif self.stage == 2:
            fields = dict(decode_tlv_message(data))
            a_public = int.from_bytes(fields[0x60], "big")
            b_public, self.session = lab_server_secrets(RADMIN_MODULUS, 5, b"s" * 32,
                                                        "demo", "public-test", a_public, 7654321)
            self.buffer = encode_tlv_message([(0x10, b"\x00\x00\x00\x04"),
                                              (0x60, b_public.to_bytes(256, "big"))])
        elif self.stage == 3:
            fields = dict(decode_tlv_message(data))
            if not hmac.compare_digest(fields[0x70], self.session.client_proof):
                self.buffer = encode_tlv_message([(0x10, b"\x00\x00\x00\x07")])
            else:
                proof = self.session.server_proof
                if self.wrong_proof:
                    proof = bytes([proof[0] ^ 1]) + proof[1:]
                self.buffer = encode_tlv_message([(0x10, b"\x00\x00\x00\x06"), (0x70, proof)])
        else:
            raise AssertionError("No post-login or file commands may be sent")
        self.stage += 1


class LoginTests(unittest.TestCase):
    def test_success_requires_peer_proof_and_sends_no_file_commands(self):
        server = Server()
        with patch("radmin_login.socket.create_connection", return_value=server) as connect:
            result = authenticate_local("demo", "public-test")
        connect.assert_called_once_with(("127.0.0.1", 4899), timeout=3.0)
        self.assertTrue(result["server_proof_verified"])
        self.assertFalse(result["file_transfer_ready"])
        self.assertEqual(server.stage, 4)
        self.assertTrue(server.closed)
        self.assertNotIn("public-test", str(result))

    def test_forged_server_proof_is_not_a_success(self):
        server = Server(wrong_proof=True)
        with patch("radmin_login.socket.create_connection", return_value=server):
            with self.assertRaisesRegex(AuthenticationError, "Server proof verification failed"):
                authenticate_local("demo", "public-test")
        self.assertTrue(server.closed)

    def test_password_rejection_does_not_retry(self):
        server = Server()
        with patch("radmin_login.socket.create_connection", return_value=server) as connect:
            with self.assertRaises(AuthenticationError):
                authenticate_local("demo", "wrong-test")
        self.assertEqual(connect.call_count, 1)
        self.assertTrue(server.closed)

    def test_unpinned_group_never_receives_public_value_or_proof(self):
        server = Server(bad_group=True)
        with patch("radmin_login.socket.create_connection", return_value=server):
            with self.assertRaisesRegex(AuthenticationError, "pinned"):
                authenticate_local("demo", "public-test")
        self.assertEqual(server.stage, 2)
        self.assertTrue(server.closed)

    def test_duplicate_parameters_are_rejected(self):
        with self.assertRaises(AuthenticationError):
            parameters([(0x10, b"a"), (0x10, b"b")])


if __name__ == "__main__":
    unittest.main()
