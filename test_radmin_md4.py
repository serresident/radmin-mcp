import unittest

from radmin_md4 import md4


class Md4Tests(unittest.TestCase):
    def test_rfc1320_vectors_including_multiple_blocks(self):
        vectors = (
            (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
            (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
            (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
            (b"message digest", "d9130a8164549fe818874806e1c7014b"),
            (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
            (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043f8582f241db351ce627e153e7f0e4"),
            (b"1234567890" * 8, "e33b4ddc9c38f2199c3e7b164fcc0536"),
        )
        for data, expected in vectors:
            with self.subTest(length=len(data)):
                self.assertEqual(md4(data).hex(), expected)


if __name__ == "__main__":
    unittest.main()
