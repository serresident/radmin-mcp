import unittest

from radmin_files import decode_path, directory_request, encode_path, parse_directory_request
from radmin_rpc import RpcStream
from radmin_wire import FrameError, encode_tlv_fields


class DirectoryRequestTests(unittest.TestCase):
    def test_initial_native_request_is_reproduced_exactly(self):
        fields = directory_request()
        self.assertEqual(encode_tlv_fields(fields), bytes.fromhex("1000000400000021500000020001"))
        self.assertEqual(parse_directory_request(fields), "")

    def test_path_terminator_and_endianness_match_native_writer(self):
        self.assertEqual(encode_path("C:\\"), bytes.fromhex("0043003a005c0001"))
        for path in ("C:\\Mixed Case\\file", "D:\\folder\\\u0444\u0430\u0439\u043b", "C:\\\U0001f600"):
            with self.subTest(path=path):
                self.assertEqual(decode_path(encode_path(path)), path)
                self.assertEqual(parse_directory_request(directory_request(path)), path)

    def test_directory_requests_survive_persistent_rpc_compression(self):
        sender, receiver = RpcStream(), RpcStream()
        for path in ("", "C:\\", "C:\\Windows"):
            self.assertEqual(parse_directory_request(receiver.decode(sender.encode(directory_request(path)))), path)

    def test_invalid_paths_do_not_appear_in_errors(self):
        for path in ("private\x00name", "private\x01name", "private\nname", "private\ud800name"):
            with self.assertRaises(ValueError) as result:
                encode_path(path)
            self.assertNotIn("private", str(result.exception))
        for value in (b"", b"\x00", b"\x00\x00", b"\xd8\x00\x00\x01"):
            with self.assertRaises(FrameError):
                decode_path(value)

    def test_other_methods_and_duplicate_fields_are_rejected(self):
        valid = directory_request()
        for fields in (valid + [valid[1]], valid[:1], [(0x10, bytes(4)), valid[1]]):
            with self.assertRaises(FrameError):
                parse_directory_request(fields)


if __name__ == "__main__":
    unittest.main()
