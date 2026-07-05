import math
from dataclasses import dataclass

from utils.math_utils import generate_prime, mod_inverse, gcd

# Standard public exponent (Fermat prime F4)
_E = 65537


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int


@dataclass(frozen=True)
class PrivateKey:
    n: int
    d: int


class RSA:
    """Textbook RSA. No padding — for educational use only."""

    def __init__(self, bits: int = 1024) -> None:
        p, q = self._generate_distinct_primes(bits)

        n   = p * q
        phi = (p - 1) * (q - 1)

        if gcd(_E, phi) != 1:
            raise RuntimeError("e is not coprime with φ(n); try regenerating keys.")

        d = mod_inverse(_E, phi)

        self.public_key  = PublicKey(n=n, e=_E)
        self.private_key = PrivateKey(n=n, d=d)

    @staticmethod
    def encrypt(plaintext: bytes, public_key: PublicKey) -> int:
        m = int.from_bytes(plaintext, byteorder="big")
        if m >= public_key.n:
            raise ValueError(
                "Plaintext integer is larger than modulus n. "
                "Use a larger key or shorter message."
            )
        return pow(m, public_key.e, public_key.n)

    @staticmethod
    def decrypt(ciphertext: int, private_key: PrivateKey) -> bytes:
        m = pow(ciphertext, private_key.d, private_key.n)
        byte_len = (private_key.n.bit_length() + 7) // 8
        return m.to_bytes(byte_len, byteorder="big").lstrip(b"\x00")

    @staticmethod
    def encrypt_text(plaintext: str, public_key: PublicKey) -> int:
        return RSA.encrypt(plaintext.encode("utf-8"), public_key)

    @staticmethod
    def decrypt_text(ciphertext: int, private_key: PrivateKey) -> str:
        return RSA.decrypt(ciphertext, private_key).decode("utf-8")

    @property
    def key_size(self) -> int:
        return self.public_key.n.bit_length()

    @staticmethod
    def _generate_distinct_primes(bits: int) -> tuple[int, int]:
        p = generate_prime(bits)
        while True:
            q = generate_prime(bits)
            if q != p:
                return p, q
