"""Public research vectors only; no real account credentials belong in tests."""

import hashlib
import unittest

from radmin_auth import derive_password_exponent


class AuthPrimitiveTests(unittest.TestCase):
    def test_published_verifier_vector(self):
        modulus = int(
            "9847fc7e0f891dfd5d02f19d587d8f77aec0b980d4304b0113b406f23e2cec58cafca04a53e36fb68e0c3bff92cf335786b0dbe60dfe4178ef2fcd2a4dd09947ffd8df96fd0f9e2981a32da95503342eca9f08062cbdd4ac2d7cdf810db4db96db70102266261cd3f8bdd56a102fc6ceedbba5eae99e6127bdd952f7a0d18a79021c881ae63ec4b3590387f548598f2cb8f90dea36fc4f80c5473fdb6b0c6bdb0fdbaf4601f560dd149167ea125db8ad34fd0fd45350dec72cfb3b528ba2332d6091acea89dfd06c9c4d18f697245bd2ac9278b92bfe7dbafaa0c43b40a71f1930ebc4fd24c9e5a2e5a4ccf5d7f51544d70b2bca4af5b8d37b379fd7740a682f", 16)
        verifier = int(
            "1aea28ecfa04940964396bfdb2f3e2021c761982d198baabe7668fdf661be1b03653bd2a69241710f1cc492cf7f47a453ea6c0c7dfb25327e2c07ba9b5c68130eeff5b15c5df1d87f4a3d9675a6ff19430eab76fffb16855b58372d8d5cfbf422a67d304e5586017b89e52c9176664eb61fed2a4d43ca4d9fc33cd7e8ab015764e6a3894afadebf987db36e1b0487b83598602b49c91e26b51ccd89c719cf9644f89fae5a69f7b4dc73ac5e8b7ebf1e02e7c497359207f241431fc257c5c995699a4ccb626d015859a7027aafdf008044ec70521def1d59c43dde0644777dc51bb39175920a0f6040d9167f68569573b70390c729ad430d66e779ab81cb1a88a", 16)
        salt = bytes.fromhex("16257c8778bc06b36d358a2158eb2689f484d0a25742050c5badef0af3a6d283")
        exponent = derive_password_exponent("jonathan", "bonjour0", salt)
        self.assertEqual(pow(5, exponent, modulus), verifier)

    def test_one_byte_separator_without_bom_or_normalization(self):
        username, password, salt = "\u0422\u0435\u0441\u0442", "p\u00e4ss", bytes(range(32))
        encoded = username.encode("utf-16le") + b":" + password.encode("utf-16le")
        expected = int.from_bytes(hashlib.sha1(salt + hashlib.sha1(encoded).digest()).digest(), "big")
        self.assertEqual(derive_password_exponent(username, password, salt), expected)
        wrong = username.encode("utf-16le") + ":".encode("utf-16le") + password.encode("utf-16le")
        self.assertNotEqual(derive_password_exponent(username, password, salt),
                            int.from_bytes(hashlib.sha1(salt + hashlib.sha1(wrong).digest()).digest(), "big"))

    def test_salt_is_part_of_the_derivation(self):
        self.assertNotEqual(derive_password_exponent("demo", "test", b"a" * 32),
                            derive_password_exponent("demo", "test", b"b" * 32))

    def test_input_errors_do_not_include_credentials(self):
        for args in ((b"demo", "test", b"salt"), ("demo", b"test", b"salt"), ("demo", "test", "salt")):
            with self.subTest(types=tuple(type(arg).__name__ for arg in args)):
                with self.assertRaises(TypeError) as result:
                    derive_password_exponent(*args)
                self.assertNotIn("test", str(result.exception))
        with self.assertRaises(ValueError):
            derive_password_exponent("demo", "test", b"")

    def test_unicode_error_is_sanitized(self):
        with self.assertRaisesRegex(ValueError, "unsupported Unicode") as result:
            derive_password_exponent("demo", "public-prefix\ud800suffix", b"salt")
        self.assertNotIn("public-prefix", str(result.exception))


if __name__ == "__main__":
    unittest.main()
