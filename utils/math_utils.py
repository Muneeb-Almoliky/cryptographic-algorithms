import random
import math


def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return a


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Returns (g, x, y) such that a*x + b*y = g = gcd(a, b)."""
    if b == 0:
        return a, 1, 0
    g, x, y = extended_gcd(b, a % b)
    return g, y, x - (a // b) * y


def mod_inverse(a: int, m: int) -> int:
    """Returns a^-1 mod m. Raises ValueError if the inverse doesn't exist."""
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"No modular inverse for {a} mod {m} (gcd={g})")
    return x % m


def _miller_rabin_round(n: int, d: int, r: int, a: int) -> bool:
    x = pow(a, d, n)
    if x == 1 or x == n - 1:
        return True
    for _ in range(r - 1):
        x = pow(x, 2, n)
        if x == n - 1:
            return True
    return False


def is_prime(n: int, k: int = 20) -> bool:
    if n < 2:
        return False
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    if n in small_primes:
        return True
    if any(n % p == 0 for p in small_primes):
        return False

    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    witnesses = random.sample(range(2, min(n - 2, 1000)), min(k, n - 4))
    return all(_miller_rabin_round(n, d, r, a) for a in witnesses)


def generate_prime(bits: int) -> int:
    while True:
        candidate = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(candidate):
            return candidate


def matrix_multiply(a: list[list[int]], b: list[list[int]], mod: int) -> list[list[int]]:
    n = len(a)
    result = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            result[i][j] = sum(a[i][k] * b[k][j] for k in range(n)) % mod
    return result


def matrix_determinant(matrix: list[list[int]], mod: int) -> int:
    n = len(matrix)
    if n == 1:
        return matrix[0][0] % mod
    if n == 2:
        return (matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]) % mod

    det = 0
    for col in range(n):
        minor = [
            [matrix[row][c] for c in range(n) if c != col]
            for row in range(1, n)
        ]
        det += ((-1) ** col) * matrix[0][col] * matrix_determinant(minor, mod)
    return det % mod


def _matrix_cofactor(matrix: list[list[int]], mod: int) -> list[list[int]]:
    n = len(matrix)
    cofactors = []
    for r in range(n):
        row = []
        for c in range(n):
            minor = [
                [matrix[i][j] for j in range(n) if j != c]
                for i in range(n) if i != r
            ]
            row.append(((-1) ** (r + c)) * matrix_determinant(minor, mod) % mod)
        cofactors.append(row)
    return cofactors


def matrix_mod_inverse(matrix: list[list[int]], mod: int) -> list[list[int]]:
    """Adjugate method: M^-1 = det(M)^-1 * adj(M) mod `mod`."""
    det = matrix_determinant(matrix, mod) % mod
    det_inv = mod_inverse(det, mod)

    cofactors = _matrix_cofactor(matrix, mod)

    n = len(matrix)
    adjugate = [[cofactors[j][i] for j in range(n)] for i in range(n)]

    return [[(det_inv * adjugate[i][j]) % mod for j in range(n)] for i in range(n)]
