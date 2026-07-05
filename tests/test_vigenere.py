"""Tests for VigenereCipher."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from ciphers.vigenere import VigenereCipher


class TestVigenereCipher(unittest.TestCase):

    def test_known_vector(self):
        vc = VigenereCipher("LEMON")
        self.assertEqual(vc.encrypt("ATTACKATDAWN"), "LXFOPVEFRNHR")

    def test_decrypt_known_vector(self):
        vc = VigenereCipher("LEMON")
        self.assertEqual(vc.decrypt("LXFOPVEFRNHR"), "ATTACKATDAWN")

    def test_roundtrip(self):
        vc = VigenereCipher("KEY")
        msg = "HELLOWORLD"
        self.assertEqual(vc.decrypt(vc.encrypt(msg)), msg)

    def test_preserves_spaces(self):
        vc = VigenereCipher("KEY")
        ct = vc.encrypt("HELLO WORLD")
        self.assertEqual(ct[5], " ")

    def test_preserves_punctuation(self):
        vc = VigenereCipher("SECRET")
        ct = vc.encrypt("HELLO, WORLD!")
        self.assertIn(",", ct)
        self.assertIn("!", ct)

    def test_key_case_insensitive(self):
        vc_upper = VigenereCipher("KEY")
        vc_lower = VigenereCipher("key")
        msg = "HELLO"
        self.assertEqual(vc_upper.encrypt(msg), vc_lower.encrypt(msg))

    def test_empty_key_raises(self):
        with self.assertRaises(ValueError):
            VigenereCipher("")

    def test_non_alpha_key_raises(self):
        with self.assertRaises(ValueError):
            VigenereCipher("123")

    def test_long_key(self):
        vc = VigenereCipher("VERYLONGKEYINDEED")
        msg = "SHORTMSG"
        self.assertEqual(vc.decrypt(vc.encrypt(msg)), msg)

    def test_short_key_cycles(self):
        vc = VigenereCipher("A")   # shift of 0 — identity
        msg = "HELLO"
        self.assertEqual(vc.encrypt(msg), msg)


if __name__ == "__main__":
    unittest.main()
