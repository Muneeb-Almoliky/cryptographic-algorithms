class VigenereCipher:

    def __init__(self, key: str) -> None:
        cleaned = "".join(ch for ch in key.upper() if ch.isalpha())
        if not cleaned:
            raise ValueError("Key must contain at least one alphabetic character.")
        self._key = cleaned
        self._key_len = len(cleaned)

    def encrypt(self, plaintext: str) -> str:
        return self._transform(plaintext, mode=1)

    def decrypt(self, ciphertext: str) -> str:
        return self._transform(ciphertext, mode=-1)

    def _transform(self, text: str, mode: int) -> str:
        result = []
        key_idx = 0

        for ch in text:
            if ch.upper().isalpha():
                p = ord(ch.upper()) - ord('A')
                k = ord(self._key[key_idx % self._key_len]) - ord('A')
                c = (p + mode * k) % 26
                result.append(chr(c + ord('A')))
                key_idx += 1
            else:
                result.append(ch)

        return "".join(result)
