Bits  = list[int]   # 0/1 integers
Bytes = bytes


def permute(block: Bits, table: list[int]) -> Bits:
    """Rearrange bits by 1-indexed table (standard DES convention)."""
    return [block[i - 1] for i in table]


def left_shift(bits: Bits, n: int) -> Bits:
    """Circular left-shift by n positions."""
    n = n % len(bits)
    return bits[n:] + bits[:n]


def xor_bits(a: Bits, b: Bits) -> Bits:
    return [x ^ y for x, y in zip(a, b)]


def xor_bytes(a: Bytes, b: Bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def bytes_to_bits(data: Bytes) -> Bits:
    """Convert bytes to a flat bit list, MSB first."""
    result: Bits = []
    for byte in data:
        for i in range(7, -1, -1):
            result.append((byte >> i) & 1)
    return result


def bits_to_bytes(bits: Bits) -> bytes:
    """Convert a flat bit list (MSB first) back to bytes. Length must be a multiple of 8."""
    if len(bits) % 8 != 0:
        raise ValueError(f"bits length must be a multiple of 8, got {len(bits)}")
    result = []
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i:i + 8]:
            byte = (byte << 1) | bit
        result.append(byte)
    return bytes(result)


def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError("Empty data")
    pad_len = data[-1]
    if pad_len == 0 or pad_len > len(data):
        raise ValueError(f"Invalid padding byte: {pad_len}")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid PKCS#7 padding")
    return data[:-pad_len]
