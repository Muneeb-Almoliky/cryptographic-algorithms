from utils.bit_utils import pkcs7_pad, pkcs7_unpad

_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]

_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

# Round constants — enough for AES-128/192/256
_RCON = [
    0x00,
    0x01, 0x02, 0x04, 0x08, 0x10,
    0x20, 0x40, 0x80, 0x1b, 0x36,
]


def _gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8), irreducible polynomial 0x11B."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return result


def _bytes_to_state(block: bytes) -> list[list[int]]:
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]


def _state_to_bytes(state: list[list[int]]) -> bytes:
    return bytes(state[r][c] for c in range(4) for r in range(4))


def _sub_bytes(state: list[list[int]]) -> list[list[int]]:
    return [[_SBOX[state[r][c]] for c in range(4)] for r in range(4)]


def _inv_sub_bytes(state: list[list[int]]) -> list[list[int]]:
    return [[_INV_SBOX[state[r][c]] for c in range(4)] for r in range(4)]


def _shift_rows(state: list[list[int]]) -> list[list[int]]:
    return [state[r][r:] + state[r][:r] for r in range(4)]


def _inv_shift_rows(state: list[list[int]]) -> list[list[int]]:
    return [state[r][-r:] + state[r][:-r] if r else state[r][:] for r in range(4)]


def _mix_columns(state: list[list[int]]) -> list[list[int]]:
    result = [[0] * 4 for _ in range(4)]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        result[0][c] = _gmul(2, col[0]) ^ _gmul(3, col[1]) ^ col[2]          ^ col[3]
        result[1][c] = col[0]           ^ _gmul(2, col[1]) ^ _gmul(3, col[2]) ^ col[3]
        result[2][c] = col[0]           ^ col[1]           ^ _gmul(2, col[2]) ^ _gmul(3, col[3])
        result[3][c] = _gmul(3, col[0]) ^ col[1]           ^ col[2]           ^ _gmul(2, col[3])
    return result


def _inv_mix_columns(state: list[list[int]]) -> list[list[int]]:
    result = [[0] * 4 for _ in range(4)]
    for c in range(4):
        col = [state[r][c] for r in range(4)]
        result[0][c] = _gmul(0x0e, col[0]) ^ _gmul(0x0b, col[1]) ^ _gmul(0x0d, col[2]) ^ _gmul(0x09, col[3])
        result[1][c] = _gmul(0x09, col[0]) ^ _gmul(0x0e, col[1]) ^ _gmul(0x0b, col[2]) ^ _gmul(0x0d, col[3])
        result[2][c] = _gmul(0x0d, col[0]) ^ _gmul(0x09, col[1]) ^ _gmul(0x0e, col[2]) ^ _gmul(0x0b, col[3])
        result[3][c] = _gmul(0x0b, col[0]) ^ _gmul(0x0d, col[1]) ^ _gmul(0x09, col[2]) ^ _gmul(0x0e, col[3])
    return result


def _add_round_key(state: list[list[int]], round_key: list[list[int]]) -> list[list[int]]:
    return [[state[r][c] ^ round_key[r][c] for c in range(4)] for r in range(4)]


# (Nk, Nr) per key length: 16→(4,10), 24→(6,12), 32→(8,14)
_AES_PARAMS = {16: (4, 10), 24: (6, 12), 32: (8, 14)}


def _key_expansion(key: bytes) -> tuple[list[list[list[int]]], int]:
    """Expand key into round keys. Returns (round_keys, Nr)."""
    key_len = len(key)
    nk, nr  = _AES_PARAMS[key_len]
    total   = 4 * (nr + 1)

    words: list[list[int]] = [list(key[i:i + 4]) for i in range(0, key_len, 4)]

    for i in range(nk, total):
        w = words[i - 1][:]
        if i % nk == 0:
            w = w[1:] + w[:1]          # RotWord
            w = [_SBOX[b] for b in w]  # SubWord
            w[0] ^= _RCON[i // nk]
        elif nk > 6 and i % nk == 4:  # AES-256 extra SubWord
            w = [_SBOX[b] for b in w]
        words.append([a ^ b for a, b in zip(words[i - nk], w)])

    round_keys = []
    for rk in range(nr + 1):
        state_key = [[0] * 4 for _ in range(4)]
        for c in range(4):
            for r in range(4):
                state_key[r][c] = words[rk * 4 + c][r]
        round_keys.append(state_key)
    return round_keys, nr


class AES:
    """AES-128/192/256 block cipher (FIPS 197), ECB mode with PKCS#7 padding."""

    _BLOCK = 16

    def __init__(self, key: bytes) -> None:
        if len(key) not in _AES_PARAMS:
            raise ValueError(
                f"AES key must be 16, 24, or 32 bytes (128/192/256-bit), got {len(key)}."
            )
        self._round_keys, self._ROUNDS = _key_expansion(key)

    def encrypt(self, plaintext: bytes) -> bytes:
        padded = pkcs7_pad(plaintext, self._BLOCK)
        return b"".join(
            self._encrypt_block(padded[i:i + self._BLOCK])
            for i in range(0, len(padded), self._BLOCK)
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        if len(ciphertext) % self._BLOCK != 0:
            raise ValueError("Ciphertext length must be a multiple of 16 bytes.")
        decrypted = b"".join(
            self._decrypt_block(ciphertext[i:i + self._BLOCK])
            for i in range(0, len(ciphertext), self._BLOCK)
        )
        return pkcs7_unpad(decrypted)

    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Block must be exactly 16 bytes.")
        return self._encrypt_block(block)

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("Block must be exactly 16 bytes.")
        return self._decrypt_block(block)

    def _encrypt_block(self, block: bytes) -> bytes:
        state = _bytes_to_state(block)
        state = _add_round_key(state, self._round_keys[0])

        for rnd in range(1, self._ROUNDS):
            state = _sub_bytes(state)
            state = _shift_rows(state)
            state = _mix_columns(state)
            state = _add_round_key(state, self._round_keys[rnd])

        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _add_round_key(state, self._round_keys[self._ROUNDS])

        return _state_to_bytes(state)

    def _decrypt_block(self, block: bytes) -> bytes:
        state = _bytes_to_state(block)
        state = _add_round_key(state, self._round_keys[self._ROUNDS])

        for rnd in range(self._ROUNDS - 1, 0, -1):
            state = _inv_shift_rows(state)
            state = _inv_sub_bytes(state)
            state = _add_round_key(state, self._round_keys[rnd])
            state = _inv_mix_columns(state)

        state = _inv_shift_rows(state)
        state = _inv_sub_bytes(state)
        state = _add_round_key(state, self._round_keys[0])

        return _state_to_bytes(state)
