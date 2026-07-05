from utils.math_utils import matrix_multiply, matrix_mod_inverse

_MOD = 26


class HillCipher:

    def __init__(self, key_matrix: list[list[int]]) -> None:
        n = len(key_matrix)
        if any(len(row) != n for row in key_matrix):
            raise ValueError("Key matrix must be square (n×n).")

        self._n   = n
        self._key = [[v % _MOD for v in row] for row in key_matrix]
        self._key_inv = matrix_mod_inverse(self._key, _MOD)

    def encrypt(self, plaintext: str) -> str:
        nums = self._text_to_nums(self._pad(self._clean(plaintext)))
        return self._nums_to_text(self._apply_key(nums, self._key))

    def decrypt(self, ciphertext: str) -> str:
        nums = self._text_to_nums(self._clean(ciphertext))
        return self._nums_to_text(self._apply_key(nums, self._key_inv))

    @staticmethod
    def _clean(text: str) -> str:
        return "".join(ch for ch in text.upper() if ch.isalpha())

    def _pad(self, text: str) -> str:
        r = len(text) % self._n
        if r:
            text += "X" * (self._n - r)
        return text

    @staticmethod
    def _text_to_nums(text: str) -> list[int]:
        return [ord(ch) - ord('A') for ch in text]

    @staticmethod
    def _nums_to_text(nums: list[int]) -> str:
        return "".join(chr(n + ord('A')) for n in nums)

    def _apply_key(self, nums: list[int], key: list[list[int]]) -> list[int]:
        result = []
        for i in range(0, len(nums), self._n):
            block = [nums[i + j] for j in range(self._n)]
            transformed = [
                sum(key[r][c] * block[c] for c in range(self._n)) % _MOD
                for r in range(self._n)
            ]
            result.extend(transformed)
        return result
