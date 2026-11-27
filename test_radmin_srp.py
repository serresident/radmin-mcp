import hashlib
import unittest

from radmin_srp import client_secrets, expand_key, lab_server_secrets


class SrpMathTests(unittest.TestCase):
    # This synthetic odd group is for algebra tests, not a production security
    # recommendation. Independent published-password vectors test x elsewhere.
    modulus = (1 << 2048) - 159
    salt = bytes(range(32))

    def test_counter_key_expansion_not_sha_interleave(self):
        expected = hashlib.sha1(b"seed\0\0\0\0").digest() + hashlib.sha1(b"seed\0\0\0\1").digest()
        self.assertEqual(expand_key(b"seed"), expected)
        self.assertEqual(expand_key(b"seed", 27), expected[:27])

    def test_client_server_agree_for_both_research_variants(self):
        for variant in ("6", "6a"):
            with self.subTest(variant=variant):
                a = 1234567
                public_a = pow(5, a, self.modulus)
                public_b, server = lab_server_secrets(self.modulus, 5, self.salt, "demo", "public-test",
                                                      public_a, 7654321, variant)
                client = client_secrets(self.modulus, 5, self.salt, "demo", "public-test", a, public_b, variant)
                self.assertEqual(client.client_proof, server.client_proof)
                self.assertEqual(client.server_proof, server.server_proof)
                self.assertEqual(client.key, server.key)
                self.assertEqual(len(client.key), 40)
                self.assertEqual(len(client.client_proof), 20)

    def test_wrong_password_does_not_produce_the_same_proof(self):
        a = 1234567
        public_b, server = lab_server_secrets(self.modulus, 5, self.salt, "demo", "public-test",
                                              pow(5, a, self.modulus), 7654321)
        wrong = client_secrets(self.modulus, 5, self.salt, "demo", "wrong-test", a, public_b)
        self.assertNotEqual(wrong.client_proof, server.client_proof)
        self.assertNotIn(wrong.key.hex(), repr(wrong))

    def test_invalid_public_values_and_variants(self):
        for value in (0, -1, self.modulus, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                client_secrets(self.modulus, 5, self.salt, "demo", "public-test", 3, value)
        with self.assertRaises(ValueError):
            client_secrets(self.modulus, 5, self.salt, "demo", "public-test", 0, 3)
        with self.assertRaises(ValueError):
            client_secrets(self.modulus, 5, self.salt, "demo", "public-test", 3, 4, "unknown")

    def test_expansion_limits(self):
        for value in (0, -1, 1025, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                expand_key(b"seed", value)


if __name__ == "__main__":
    unittest.main()
