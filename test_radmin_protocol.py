import os
import socket
import unittest
from unittest.mock import patch

from radmin_protocol import CRYPTO_ANCHORS, FINGERPRINTS, HELLO, classify_hello, probe_local
from radmin_loaded_scan import readable_code_or_constant, scan_loaded


class FakePeer:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.sent = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True

    def sendall(self, data):
        self.sent.append(data)

    def settimeout(self, timeout):
        self.timeout = timeout

    def recv(self, count):
        item = self.chunks.pop(0) if self.chunks else b""
        if isinstance(item, Exception):
            raise item
        if len(item) > count:
            self.chunks.insert(0, item[count:])
        return item[:count]


class ProtocolTests(unittest.TestCase):
    def test_known_identification_request(self):
        self.assertEqual(HELLO.hex(), "01000000010000000808")
        self.assertEqual(len(HELLO), 10)

    def test_known_prefixes_with_extra_data(self):
        for prefix, version, authentication, _ in FINGERPRINTS:
            with self.subTest(prefix=prefix):
                result = classify_hello(bytes.fromhex(prefix) + b"unparsed trailer")
                self.assertEqual(result["status"], "matched")
                self.assertEqual(result["version_hint"], version)
                self.assertEqual(result["authentication_hint"], authentication)

    def test_truncated_prefix_is_not_treated_as_known_version(self):
        prefix = bytes.fromhex(FINGERPRINTS[0][0])
        for length in range(len(prefix)):
            with self.subTest(length=length):
                self.assertEqual(classify_hello(prefix[:length])["status"], "incomplete")

    def test_unknown_data_not_guessed(self):
        self.assertEqual(classify_hello(b"HTTP/1.1 200 OK")["status"], "unknown")

    def test_observed_local_subtype_does_not_guess_authentication(self):
        prefix = bytes.fromhex("010000002508000212080200080a")
        result = classify_hello(prefix)
        self.assertEqual(result["status"], "family_match")
        self.assertIsNone(result["authentication_hint"])
        self.assertIsNone(result["version_hint"])
        self.assertEqual(classify_hello(prefix[:6])["status"], "incomplete")

    def test_observed_complete_response_still_not_a_known_packet_format(self):
        response = bytes.fromhex("010000002508000212080200080a") + bytes(32)
        self.assertEqual(len(response), 46)
        peer = FakePeer([response])
        with patch("radmin_protocol.socket.create_connection", return_value=peer):
            result = probe_local()
        self.assertEqual(result["received_bytes"], 46)
        self.assertEqual(bytes.fromhex(result["received_hex"]), response)
        self.assertEqual(result["classification"]["status"], "family_match")
        self.assertFalse(result["authenticated"])

    def test_split_tcp_response_and_no_authentication(self):
        prefix = bytes.fromhex(FINGERPRINTS[0][0])
        peer = FakePeer([prefix[:3], prefix[3:8], prefix[8:]])
        with patch("radmin_protocol.socket.create_connection", return_value=peer) as connect:
            result = probe_local()
        connect.assert_called_once_with(("127.0.0.1", 4899), timeout=3.0)
        self.assertEqual(peer.sent, [HELLO])
        self.assertTrue(peer.closed)
        self.assertEqual(result["classification"]["status"], "matched")
        self.assertFalse(result["authenticated"])
        self.assertFalse(result["file_transfer_implemented"])

    def test_partial_response_timeout_is_reported(self):
        peer = FakePeer([HELLO[:4], socket.timeout()])
        with patch("radmin_protocol.socket.create_connection", return_value=peer):
            result = probe_local(timeout=1)
        self.assertEqual(result["receive_end"], "timeout")
        self.assertEqual(result["classification"]["status"], "incomplete")

    def test_peer_close_without_response(self):
        with patch("radmin_protocol.socket.create_connection", return_value=FakePeer([])):
            result = probe_local()
        self.assertEqual(result["receive_end"], "eof")
        self.assertEqual(result["received_bytes"], 0)

    def test_ip_block_not_treated_as_authenticated(self):
        peer = FakePeer([bytes.fromhex(FINGERPRINTS[-1][0])])
        with patch("radmin_protocol.socket.create_connection", return_value=peer):
            result = probe_local()
        self.assertEqual(result["classification"]["note"], "source IP blocked")
        self.assertFalse(result["authenticated"])

    def test_invalid_settings_do_not_open_a_socket(self):
        with patch("radmin_protocol.socket.create_connection") as connect:
            for port in (0, 65536, -1, True, 1.5):
                with self.subTest(port=port), self.assertRaises(ValueError):
                    probe_local(port=port)
            for timeout in (0, -1, 31, float("inf"), float("nan")):
                with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                    probe_local(timeout=timeout)
        connect.assert_not_called()

    def test_crypto_anchor_sizes(self):
        self.assertEqual(len(CRYPTO_ANCHORS["AES S-box prefix (32 bytes)"]), 32)
        self.assertEqual(len(CRYPTO_ANCHORS["SHA-1 initial state, little endian"]), 20)

    def test_loaded_scan_never_accepts_writable_guard_or_uncommitted_pages(self):
        for protection in (2, 0x10, 0x20):
            self.assertTrue(readable_code_or_constant(0x1000, protection))
        for protection in (0, 1, 4, 8, 0x40, 0x80, 0x102, 0x120):
            self.assertFalse(readable_code_or_constant(0x1000, protection))
        self.assertFalse(readable_code_or_constant(0x2000, 0x20))

    @unittest.skipUnless(os.name == "nt", "Windows process API required")
    def test_loaded_scan_rejects_non_radmin_process(self):
        with self.assertRaisesRegex(ValueError, "Only an explicitly selected Radmin"):
            scan_loaded(os.getpid())


if __name__ == "__main__":
    unittest.main()
