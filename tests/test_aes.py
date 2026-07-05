"""Tests for AES cipher — verified against NIST FIPS 197 test vectors."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from ciphers.aes import AES


class TestAES(unittest.TestCase):

    # NIST FIPS 197 Appendix B test vector (AES-128)
    # Key:       2B7E151628AED2A6ABF7158809CF4F3C
    # Plaintext: 3243F6A8885A308D313198A2E0370734
    # Cipher:    3925841D02DC09FBDC118597196A0B32
    NIST_KEY = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
    NIST_PT  = bytes.fromhex("3243F6A8885A308D313198A2E0370734")
    NIST_CT  = bytes.fromhex("3925841D02DC09FBDC118597196A0B32")

    def test_nist_encrypt_block(self):
        aes = AES(self.NIST_KEY)
        ct  = aes.encrypt_block(self.NIST_PT)
        self.assertEqual(ct, self.NIST_CT)

    def test_nist_decrypt_block(self):
        aes = AES(self.NIST_KEY)
        pt  = aes.decrypt_block(self.NIST_CT)
        self.assertEqual(pt, self.NIST_PT)

    def test_roundtrip_block(self):
        key = b"This Is A Key123"   # 16 bytes
        aes = AES(key)
        block = b"ABCDEFGHIJKLMNOP"  # 16 bytes
        self.assertEqual(aes.decrypt_block(aes.encrypt_block(block)), block)

    def test_roundtrip_multiblock(self):
        key = b"0123456789ABCDEF"
        aes = AES(key)
        msg = b"Hello, AES! This is a multi-block test message."
        self.assertEqual(aes.decrypt(aes.encrypt(msg)), msg)

    def test_roundtrip_exact_block_size(self):
        key = b"0123456789ABCDEF"
        aes = AES(key)
        msg = b"A" * 16   # exactly 1 block
        self.assertEqual(aes.decrypt(aes.encrypt(msg)), msg)

    def test_roundtrip_empty(self):
        aes = AES(b"0123456789ABCDEF")
        self.assertEqual(aes.decrypt(aes.encrypt(b"")), b"")

    def test_wrong_key_length_raises(self):
        with self.assertRaises(ValueError):
            AES(b"shortkey")

    def test_wrong_block_length_raises(self):
        aes = AES(b"0123456789ABCDEF")
        with self.assertRaises(ValueError):
            aes.encrypt_block(b"tooshort")

    def test_ciphertext_length_multiple_of_16(self):
        aes = AES(b"0123456789ABCDEF")
        for length in [1, 15, 16, 17, 31, 32]:
            ct = aes.encrypt(bytes(length))
            self.assertEqual(len(ct) % 16, 0)

    def test_different_keys_different_ciphertext(self):
        aes1 = AES(b"0123456789ABCDEF")
        aes2 = AES(b"FEDCBA9876543210")
        msg  = b"Same plaintext!!"
        self.assertNotEqual(aes1.encrypt_block(msg), aes2.encrypt_block(msg))


if __name__ == "__main__":
    unittest.main()
