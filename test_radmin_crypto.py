import unittest

from radmin_crypto import CbcChannel


class CbcTests(unittest.TestCase):
    # Public NIST SP 800-38A F.2.5 AES-256-CBC vector.
    key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                              "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")
    ciphertext = bytes.fromhex("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
                               "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b")

    def channel(self):
        return CbcChannel(self.key + bytes(8), self.iv * 2)

    def test_nist_vector_and_continuous_state(self):
        channel = self.channel()
        result = channel.encrypt(self.plaintext[:16]) + channel.encrypt(self.plaintext[16:])
        self.assertEqual(result, self.ciphertext)
        self.assertEqual(channel.decrypt(self.ciphertext), self.plaintext)

    def test_directional_iv_order(self):
        client = CbcChannel(self.key + bytes(8), bytes(16) + self.iv)
        server = CbcChannel(self.key + bytes(8), self.iv + bytes(16))
        self.assertEqual(client.encrypt(self.plaintext), self.ciphertext)
        self.assertEqual(server.decrypt(self.ciphertext), self.plaintext)

    def test_invalid_input_does_not_advance_cipher_state(self):
        channel = self.channel()
        for data in (b"", b"short", "not bytes"):
            with self.assertRaises(ValueError):
                channel.encrypt(data)
        self.assertEqual(channel.encrypt(self.plaintext), self.ciphertext)

    def test_bad_key_or_iv_length(self):
        for key, pair in ((bytes(32), bytes(32)), (bytes(40), bytes(16)), ("secret", bytes(32))):
            with self.assertRaises(ValueError):
                CbcChannel(key, pair)


if __name__ == "__main__":
    unittest.main()
