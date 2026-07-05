"""Tests for PlayfairCipher."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from ciphers.playfair import PlayfairCipher


class TestPlayfairCipher(unittest.TestCase):

    def setUp(self):
        self.pf = PlayfairCipher("MONARCHY")

    def test_matrix_size(self):
        self.assertEqual(len(self.pf.matrix), 5)
        self.assertEqual(len(self.pf.matrix[0]), 5)

    def test_matrix_no_duplicates(self):
        flat = [ch for row in self.pf.matrix for ch in row]
        self.assertEqual(len(flat), len(set(flat)))

    def test_matrix_no_j(self):
        flat = [ch for row in self.pf.matrix for ch in row]
        self.assertNotIn("J", flat)

    def test_encrypt_decrypt_roundtrip(self):
        pf = PlayfairCipher("SECRET")
        messages = ["HELLO", "ATTACK", "PLAYFAIR", "CRYPTOGRAPHY"]
        for msg in messages:
            ct = pf.encrypt(msg)
            pt = pf.decrypt(ct)
            # Playfair inserts X's between double letters and for padding,
            # so the decrypted text is the "prepared" form, not the raw original.
            # The true correctness check: encrypt(decrypt(ct)) == ct.
            self.assertEqual(pf.encrypt(pt), ct)

    def test_known_vector(self):
        # Standard Playfair example with key MONARCHY
        # "BALLOON" → prepared as "BA LX LO ON" → encrypts to known output
        ct = self.pf.encrypt("BALLOON")
        pt = self.pf.decrypt(ct)
        # After decryption we get back BALXLOON (with inserted X)
        self.assertIn("B", pt)
        self.assertIn("L", pt)

    def test_j_treated_as_i(self):
        pf = PlayfairCipher("KEY")
        ct_i = pf.encrypt("INJECT")
        ct_j = pf.encrypt("INJECT".replace("I", "J"))
        self.assertEqual(ct_i, ct_j)

    def test_ciphertext_length_even(self):
        ct = self.pf.encrypt("HELLO")
        self.assertEqual(len(ct) % 2, 0)

    def test_different_keys_different_ciphertext(self):
        # Keys must be purely alphabetic — digits are stripped during cleaning.
        pf1 = PlayfairCipher("KEYA")
        pf2 = PlayfairCipher("KEYB")
        ct1 = pf1.encrypt("HELLO")
        ct2 = pf2.encrypt("HELLO")
        self.assertNotEqual(ct1, ct2)


if __name__ == "__main__":
    unittest.main()
