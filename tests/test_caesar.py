"""Tests for CaesarCipher."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from ciphers.caesar import CaesarCipher


class TestCaesarCipher(unittest.TestCase):

    def test_encrypt_basic(self):
        self.assertEqual(CaesarCipher.encrypt("ABC", 3), "DEF")

    def test_decrypt_basic(self):
        self.assertEqual(CaesarCipher.decrypt("DEF", 3), "ABC")

    def test_roundtrip(self):
        for shift in [1, 7, 13, 25]:
            ct = CaesarCipher.encrypt("Hello, World!", shift)
            self.assertEqual(CaesarCipher.decrypt(ct, shift), "Hello, World!")

    def test_preserves_case(self):
        ct = CaesarCipher.encrypt("Hello", 3)
        self.assertEqual(ct, "Khoor")

    def test_preserves_non_alpha(self):
        ct = CaesarCipher.encrypt("Hi! 123", 1)
        self.assertIn("!", ct)
        self.assertIn("1", ct)

    def test_shift_wraps(self):
        self.assertEqual(CaesarCipher.encrypt("Z", 1), "A")
        self.assertEqual(CaesarCipher.encrypt("a", 1), "b")

    def test_shift_zero(self):
        self.assertEqual(CaesarCipher.encrypt("Hello", 0), "Hello")

    def test_shift_26_is_identity(self):
        self.assertEqual(CaesarCipher.encrypt("Hello", 26), "Hello")

    def test_brute_force_length(self):
        results = CaesarCipher.brute_force("KHOOR")
        self.assertEqual(len(results), 26)

    def test_brute_force_finds_plaintext(self):
        ct = CaesarCipher.encrypt("HELLO", 3)
        results = dict(CaesarCipher.brute_force(ct))
        self.assertEqual(results[3], "HELLO")

    def test_known_vector(self):
        # "THE QUICK BROWN FOX" shifted by 13 (ROT13)
        self.assertEqual(
            CaesarCipher.encrypt("THE QUICK BROWN FOX", 13),
            "GUR DHVPX OEBJA SBK"
        )


if __name__ == "__main__":
    unittest.main()
