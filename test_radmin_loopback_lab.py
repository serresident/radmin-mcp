import socket
import unittest
from unittest.mock import patch

from radmin_loopback_lab import capture_first_flight, capture_viewer, observe_after_stream_init
from radmin_files import directory_request
from radmin_rpc import RpcStream, stream_init_request


class Peer:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.timeouts = []

    def settimeout(self, timeout):
        self.timeouts.append(timeout)

    def recv(self, count):
        part = self.chunks.pop(0) if self.chunks else b""
        if isinstance(part, Exception):
            raise part
        if len(part) > count:
            self.chunks.insert(0, part[count:])
        return part[:count]


class LoopbackTests(unittest.TestCase):
    def test_stream_ack_experiment_requires_exact_initial_request(self):
        with patch("radmin_loopback_lab.socket.socket") as peer:
            channel = peer
            with self.assertRaises(ValueError):
                observe_after_stream_init(peer, channel, b"unknown request", 3)
            peer.sendall.assert_not_called()
            channel.read.assert_not_called()

    def test_stream_capture_redacts_nonempty_paths(self):
        with patch("radmin_loopback_lab.socket.socket") as peer:
            channel = peer
            channel.read.return_value = RpcStream().encode(directory_request("C:\\private-test"))
            result = observe_after_stream_init(peer, channel, stream_init_request(), 3)
        self.assertTrue(result["directory_request_confirmed"])
        self.assertFalse(result["empty_path"])
        self.assertNotIn("public_empty_path_fixture_hex", result)
        self.assertNotIn("private-test", str(result))

    def test_first_flight_accumulates_split_tcp_chunks(self):
        result = capture_first_flight(Peer([b"\x01\x00", b"\x02\x00", socket.timeout()]))
        self.assertEqual(result["hex"], "01 00 02 00")
        self.assertEqual(result["recv_chunk_sizes"], [2, 2])
        self.assertEqual(result["end"], "idle")
        self.assertFalse(result["frame_boundaries_known"])

    def test_capture_is_bounded(self):
        result = capture_first_flight(Peer([b"x" * 100]), limit=10)
        self.assertEqual(result["bytes"], 10)
        self.assertEqual(result["end"], "limit")

    def test_no_response_and_peer_close(self):
        self.assertEqual(capture_first_flight(Peer([socket.timeout()]))["end"], "timeout")
        self.assertEqual(capture_first_flight(Peer([]))["end"], "eof")

    def test_rejects_unbounded_or_invalid_parameters(self):
        for limit in (0, -1, 4097, True):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                capture_first_flight(Peer([]), limit=limit)
        for timeout in (0, -1, 16, float("inf"), float("nan")):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                capture_first_flight(Peer([]), timeout=timeout)
        for idle in (0, -1, 4, float("inf"), float("nan")):
            with self.subTest(idle=idle), self.assertRaises(ValueError):
                capture_first_flight(Peer([]), idle=idle)

    def test_advanced_stages_require_all_safety_prerequisites_before_launch(self):
        cases = ({"reply_proof": True}, {"reply_ivs": True}, {"accept_mode": True}, {"ack_stream_init": True},
                 {"check_srp": "6a"}, {"replay_challenge": True}, {"mode": "unknown"})
        with patch("radmin_loopback_lab.subprocess.Popen") as launch, \
                patch("radmin_loopback_lab.socket.socket") as listener:
            for options in cases:
                with self.subTest(options=options), self.assertRaises(ValueError):
                    capture_viewer(**options)
        launch.assert_not_called()
        listener.assert_not_called()


if __name__ == "__main__":
    unittest.main()
