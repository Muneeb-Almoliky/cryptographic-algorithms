import os


class VernamOTP:
    """
    Vernam cipher / One-Time Pad.
    Both modes use byte-wise XOR; the difference is how the key is provided.
    """

    @staticmethod
    def generate_key(length: int) -> bytes:
        if length <= 0:
            raise ValueError("Key length must be a positive integer.")
        return os.urandom(length)

    @staticmethod
    def encrypt(plaintext: bytes, key: bytes) -> bytes:
        if not key:
            raise ValueError("Key must not be empty.")
        key_len = len(key)
        return bytes(p ^ key[i % key_len] for i, p in enumerate(plaintext))

    @staticmethod
    def decrypt(ciphertext: bytes, key: bytes) -> bytes:
        if not key:
            raise ValueError("Key must not be empty.")
        key_len = len(key)
        return bytes(c ^ key[i % key_len] for i, c in enumerate(ciphertext))

    @classmethod
    def encrypt_otp(cls, plaintext: bytes) -> tuple[bytes, bytes]:
        """Generate a fresh random key and encrypt. Never reuse the returned key."""
        key = cls.generate_key(len(plaintext))
        ciphertext = cls.encrypt(plaintext, key)
        return ciphertext, key
