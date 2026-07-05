class PlayfairCipher:

    _ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # 25 letters, no J

    def __init__(self, key: str) -> None:
        self._matrix: list[list[str]] = self._build_matrix(key)
        self._pos: dict[str, tuple[int, int]] = self._index_matrix(self._matrix)

    def encrypt(self, plaintext: str) -> str:
        digraphs = self._prepare_text(plaintext)
        return "".join(self._encrypt_digraph(a, b) for a, b in digraphs)

    def decrypt(self, ciphertext: str) -> str:
        text = self._clean(ciphertext)
        if len(text) % 2 != 0:
            raise ValueError("Ciphertext length must be even.")
        digraphs = [(text[i], text[i + 1]) for i in range(0, len(text), 2)]
        return "".join(self._decrypt_digraph(a, b) for a, b in digraphs)

    @property
    def matrix(self) -> list[list[str]]:
        return [row[:] for row in self._matrix]

    @classmethod
    def _build_matrix(cls, key: str) -> list[list[str]]:
        seen: set[str] = set()
        order: list[str] = []

        for ch in (cls._clean(key) + cls._ALPHABET):
            if ch not in seen:
                seen.add(ch)
                order.append(ch)

        return [order[i * 5:(i + 1) * 5] for i in range(5)]

    @staticmethod
    def _index_matrix(matrix: list[list[str]]) -> dict[str, tuple[int, int]]:
        return {
            matrix[r][c]: (r, c)
            for r in range(5)
            for c in range(5)
        }

    @staticmethod
    def _clean(text: str) -> str:
        return "".join(
            "I" if ch == "J" else ch
            for ch in text.upper()
            if ch.isalpha()
        )

    @classmethod
    def _prepare_text(cls, plaintext: str) -> list[tuple[str, str]]:
        text = cls._clean(plaintext)
        digraphs: list[tuple[str, str]] = []
        i = 0
        while i < len(text):
            a = text[i]
            if i + 1 >= len(text):
                digraphs.append((a, "X"))
                i += 1
            elif text[i + 1] == a:
                digraphs.append((a, "X"))
                i += 1
            else:
                digraphs.append((a, text[i + 1]))
                i += 2
        return digraphs

    def _encrypt_digraph(self, a: str, b: str) -> str:
        r1, c1 = self._pos[a]
        r2, c2 = self._pos[b]

        if r1 == r2:
            return self._matrix[r1][(c1 + 1) % 5] + self._matrix[r2][(c2 + 1) % 5]
        elif c1 == c2:
            return self._matrix[(r1 + 1) % 5][c1] + self._matrix[(r2 + 1) % 5][c2]
        else:
            return self._matrix[r1][c2] + self._matrix[r2][c1]

    def _decrypt_digraph(self, a: str, b: str) -> str:
        r1, c1 = self._pos[a]
        r2, c2 = self._pos[b]

        if r1 == r2:
            return self._matrix[r1][(c1 - 1) % 5] + self._matrix[r2][(c2 - 1) % 5]
        elif c1 == c2:
            return self._matrix[(r1 - 1) % 5][c1] + self._matrix[(r2 - 1) % 5][c2]
        else:
            return self._matrix[r1][c2] + self._matrix[r2][c1]
