import unittest

from radmin_messages import mode_request, parse_mode_request
from radmin_wire import FrameError


class ModeTests(unittest.TestCase):
    def test_native_reference_requests(self):
        for mode, frame in (("file", "1a00000004"), ("view", "1a00000006")):
            with self.subTest(mode=mode):
                expected = bytes.fromhex(frame)
                self.assertEqual(mode_request(mode), expected)
                self.assertEqual(parse_mode_request(expected), mode)

    def test_unknown_or_malformed_requests_are_not_guessed(self):
        for data in (b"", b"\x1a", b"\x1a" + bytes(4), bytes.fromhex("1b00000004")):
            with self.assertRaises(FrameError):
                parse_mode_request(data)
        with self.assertRaises(ValueError):
            mode_request("unknown")


if __name__ == "__main__":
    unittest.main()
