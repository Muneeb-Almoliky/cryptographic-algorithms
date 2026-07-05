"""Tests for HillCipher."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from ciphers.hill import HillCipher


class TestHillCipher(unittest.TestCase):

    # 2×2 key matrix invertible mod 26
    KEY_2X2 = [[3, 3], [2, 5]]

    # 3×3 key matrix (classic example from literature)
    KEY_3X3 = [
        [6, 24, 1],
        [13, 16, 10],
        [20, 17, 15],
    ]

    def test_2x2_roundtrip(self):
        hc = HillCipher(self.KEY_2X2)
        messages = ["ACT", "HELLO", "CRYPTOGRAPHY"]
        for msg in messages:
            ct = hc.encrypt(msg)
            pt = hc.decrypt(ct)
            # Plaintext may have X padding; strip and compare
            expected = msg.upper().ljust(len(ct), "X")
            self.assertEqual(pt, expected)

    def test_3x3_roundtrip(self):
        hc = HillCipher(self.KEY_3X3)
        ct = hc.encrypt("ACT")
        pt = hc.decrypt(ct)
        self.assertTrue(pt.startswith("ACT"))

    def test_known_vector_3x3(self):
        # Hill cipher with KEY_3X3: "ACT" → "POH" (from Wikipedia example)
        hc = HillCipher(self.KEY_3X3)
        ct = hc.encrypt("ACT")
        self.assertEqual(ct, "POH")

    def test_ciphertext_uppercase(self):
        hc = HillCipher(self.KEY_2X2)
        ct = hc.encrypt("hello")
        self.assertTrue(ct.isupper())

    def test_non_invertible_key_raises(self):
        with self.assertRaises(ValueError):
            HillCipher([[2, 4], [6, 8]])  # det=2*8-4*6=-8, gcd(-8,26)=2 ≠ 1

    def test_non_square_key_raises(self):
        with self.assertRaises(ValueError):
            HillCipher([[1, 2, 3], [4, 5, 6]])

    def test_padding_with_x(self):
        hc = HillCipher(self.KEY_3X3)
        # "AB" → padded to "ABX" for 3×3 block
        ct = hc.encrypt("AB")
        self.assertEqual(len(ct), 3)


if __name__ == "__main__":
    unittest.main()
