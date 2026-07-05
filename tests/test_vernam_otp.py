"""Tests for VernamOTP."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from ciphers.vernam_otp import VernamOTP


class TestVernamOTP(unittest.TestCase):

    def test_encrypt_decrypt_roundtrip(self):
        key = b"SECRET"
        msg = b"Hello, World!"
        ct  = VernamOTP.encrypt(msg, key)
        self.assertEqual(VernamOTP.decrypt(ct, key), msg)

    def test_xor_is_involution(self):
        # XOR with the same key twice gives back the original
        key = b"\xAB\xCD\xEF"
        msg = b"Test data"
        self.assertEqual(VernamOTP.encrypt(VernamOTP.encrypt(msg, key), key), msg)

    def test_ciphertext_length_equals_plaintext(self):
        msg = b"Exactly 20 bytes!!"
        key = b"KEY"
        ct  = VernamOTP.encrypt(msg, key)
        self.assertEqual(len(ct), len(msg))

    def test_repeating_key_vernam(self):
        key = b"A"  # XOR with 0x41
        msg = b"\x00\x00\x00"
        ct  = VernamOTP.encrypt(msg, key)
        self.assertEqual(ct, b"\x41\x41\x41")

    def test_generate_key_length(self):
        for length in [1, 16, 64, 256]:
            key = VernamOTP.generate_key(length)
            self.assertEqual(len(key), length)

    def test_generate_key_randomness(self):
        k1 = VernamOTP.generate_key(32)
        k2 = VernamOTP.generate_key(32)
        self.assertNotEqual(k1, k2)  # astronomically unlikely to collide

    def test_encrypt_otp_roundtrip(self):
        msg = b"One-Time Pad test message!"
        ct, key = VernamOTP.encrypt_otp(msg)
        self.assertEqual(VernamOTP.decrypt(ct, key), msg)

    def test_encrypt_otp_key_length(self):
        msg = b"twelve bytes"
        ct, key = VernamOTP.encrypt_otp(msg)
        self.assertEqual(len(key), len(msg))

    def test_empty_key_raises(self):
        with self.assertRaises(ValueError):
            VernamOTP.encrypt(b"Hello", b"")

    def test_empty_plaintext(self):
        ct = VernamOTP.encrypt(b"", b"KEY")
        self.assertEqual(ct, b"")

    def test_generate_key_zero_length_raises(self):
        with self.assertRaises(ValueError):
            VernamOTP.generate_key(0)


if __name__ == "__main__":
    unittest.main()
