"""Tests for RSA cipher."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from ciphers.rsa import RSA, PublicKey, PrivateKey


class TestRSA(unittest.TestCase):
    """
    RSA tests use 256-bit primes (fast in pure Python) for test speed.
    In real usage, use at least 1024-bit primes.
    """

    @classmethod
    def setUpClass(cls):
        # Generate one keypair for all tests (expensive operation)
        cls.rsa = RSA(bits=256)
        cls.pub  = cls.rsa.public_key
        cls.priv = cls.rsa.private_key

    def test_keys_have_correct_types(self):
        self.assertIsInstance(self.pub,  PublicKey)
        self.assertIsInstance(self.priv, PrivateKey)

    def test_public_exponent_is_65537(self):
        self.assertEqual(self.pub.e, 65537)

    def test_modulus_consistency(self):
        self.assertEqual(self.pub.n, self.priv.n)

    def test_roundtrip_bytes(self):
        msg = b"Hello RSA"
        ct  = RSA.encrypt(msg, self.pub)
        pt  = RSA.decrypt(ct, self.priv)
        self.assertEqual(pt, msg)

    def test_roundtrip_text(self):
        msg = "RSA works!"
        ct  = RSA.encrypt_text(msg, self.pub)
        pt  = RSA.decrypt_text(ct, self.priv)
        self.assertEqual(pt, msg)

    def test_ciphertext_is_integer(self):
        ct = RSA.encrypt(b"test", self.pub)
        self.assertIsInstance(ct, int)

    def test_different_messages_different_ciphertext(self):
        ct1 = RSA.encrypt(b"msg1", self.pub)
        ct2 = RSA.encrypt(b"msg2", self.pub)
        self.assertNotEqual(ct1, ct2)

    def test_plaintext_too_large_raises(self):
        # Use a known small modulus to trigger the size check
        tiny_pub  = PublicKey(n=7, e=65537)  # n=7 is tiny
        with self.assertRaises(Exception):
            RSA.encrypt(b"This is way too long", tiny_pub)

    def test_multiple_roundtrips(self):
        messages = [b"Alpha", b"Beta", b"Gamma Delta"]
        for msg in messages:
            ct = RSA.encrypt(msg, self.pub)
            pt = RSA.decrypt(ct, self.priv)
            self.assertEqual(pt, msg)

    def test_key_size_property(self):
        self.assertGreater(self.rsa.key_size, 0)


if __name__ == "__main__":
    unittest.main()
