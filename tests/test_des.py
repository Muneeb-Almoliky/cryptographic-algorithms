"""Tests for DES cipher — verified against NIST test vectors."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from ciphers.des import DES


class TestDES(unittest.TestCase):

    # DES worked example from Stallings "Cryptography and Network Security"
    # Key: 133457799BBCDFF1  Plaintext: 0123456789ABCDEF → Ciphertext: 85E813540F0AB405
    NIST_KEY   = bytes.fromhex("133457799BBCDFF1")
    NIST_PT    = bytes.fromhex("0123456789ABCDEF")
    NIST_CT    = bytes.fromhex("85E813540F0AB405")

    def test_nist_encrypt_block(self):
        des = DES(self.NIST_KEY)
        ct  = des.encrypt_block(self.NIST_PT)
        self.assertEqual(ct, self.NIST_CT)

    def test_nist_decrypt_block(self):
        des = DES(self.NIST_KEY)
        pt  = des.decrypt_block(self.NIST_CT)
        self.assertEqual(pt, self.NIST_PT)

    def test_roundtrip_block(self):
        key = b"DESCRYPT"
        des = DES(key)
        block = b"ABCDEFGH"
        self.assertEqual(des.decrypt_block(des.encrypt_block(block)), block)

    def test_roundtrip_multiblock(self):
        key = b"TestKey!"
        des = DES(key)
        msg = b"Hello, World! This is a DES test."
        self.assertEqual(des.decrypt(des.encrypt(msg)), msg)

    def test_roundtrip_exact_block_size(self):
        key = b"8ByteKey"
        des = DES(key)
        msg = b"12345678"   # exactly 1 block
        self.assertEqual(des.decrypt(des.encrypt(msg)), msg)

    def test_roundtrip_empty(self):
        des = DES(b"KeyKey!!")
        self.assertEqual(des.decrypt(des.encrypt(b"")), b"")

    def test_wrong_key_length_raises(self):
        with self.assertRaises(ValueError):
            DES(b"short")

    def test_wrong_block_length_raises(self):
        des = DES(b"12345678")
        with self.assertRaises(ValueError):
            des.encrypt_block(b"short")

    def test_ciphertext_length_multiple_of_8(self):
        des = DES(b"12345678")
        for length in [1, 7, 8, 9, 15, 16]:
            ct = des.encrypt(bytes(length))
            self.assertEqual(len(ct) % 8, 0)


if __name__ == "__main__":
    unittest.main()
