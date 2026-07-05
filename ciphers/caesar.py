_UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_LOWER = "abcdefghijklmnopqrstuvwxyz"


class CaesarCipher:

    @staticmethod
    def encrypt(plaintext: str, shift: int) -> str:
        return CaesarCipher._shift(plaintext, shift % 26)

    @staticmethod
    def decrypt(ciphertext: str, shift: int) -> str:
        return CaesarCipher._shift(ciphertext, (-shift) % 26)

    @staticmethod
    def brute_force(ciphertext: str) -> list[tuple[int, str]]:
        return [
            (shift, CaesarCipher.decrypt(ciphertext, shift))
            for shift in range(26)
        ]

    @staticmethod
    def _shift(text: str, shift: int) -> str:
        result = []
        for ch in text:
            if ch in _UPPER:
                result.append(_UPPER[(ord(ch) - ord('A') + shift) % 26])
            elif ch in _LOWER:
                result.append(_LOWER[(ord(ch) - ord('a') + shift) % 26])
            else:
                result.append(ch)
        return "".join(result)
