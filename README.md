# Cryptographic Algorithms — From Scratch in Python

Eight cryptographic algorithms built from scratch in Python — no external crypto libraries, just the standard library. Includes an interactive CLI and a browser UI.

![Encipher Web UI](docs/screenshot.png)

---


## Algorithms

| # | Algorithm | Type | Key |
|---|-----------|------|-----|
| 1 | **Caesar** | Classical substitution | Shift (0–25) |
| 2 | **Playfair** | Classical digraph substitution | Keyword → 5×5 matrix |
| 3 | **Hill** | Classical polygraphic substitution | n×n invertible matrix |
| 4 | **Vigenère** | Polyalphabetic substitution | Keyword |
| 5 | **Vernam / OTP** | XOR stream | Random or repeating key bytes |
| 6 | **DES** | Symmetric block cipher | 64-bit (56-bit effective) |
| 7 | **AES** | Symmetric block cipher | 128 / 192 / 256-bit |
| 8 | **RSA** | Asymmetric public-key | Public / private keypair |

---

## Project Structure

```
cryptographic-algorithms/
├── ciphers/
│   ├── caesar.py         # Caesar cipher
│   ├── playfair.py       # Playfair cipher
│   ├── hill.py           # Hill cipher
│   ├── vigenere.py       # Vigenère cipher
│   ├── vernam_otp.py     # Vernam cipher / One-Time Pad
│   ├── des.py            # DES block cipher (FIPS 46-3)
│   ├── aes.py            # AES block cipher, 128/192/256-bit (FIPS 197)
│   └── rsa.py            # RSA public-key cryptosystem
├── utils/
│   ├── math_utils.py     # GCD, modular inverse, primality, matrix ops
│   └── bit_utils.py      # Bit manipulation, permutations, PKCS7 padding
├── tests/
│   ├── test_caesar.py
│   ├── test_playfair.py
│   ├── test_hill.py
│   ├── test_vigenere.py
│   ├── test_vernam_otp.py
│   ├── test_des.py       # Includes NIST FIPS 46-3 test vector
│   ├── test_aes.py       # Includes NIST FIPS 197 test vector
│   └── test_rsa.py
├── webapp/
│   ├── server.py         # Zero-dependency HTTP server (stdlib only)
│   ├── index.html        # UI shell
│   ├── style.css         # Styles
│   └── app.js            # Frontend logic
└── main.py               # Interactive CLI demo
```

---

## Quick Start

```bash
# Install test dependencies
pip install -r requirements.txt

# Interactive CLI — prompts for plaintext, key, etc.
python main.py

# Browser UI — opens at http://localhost:8080
python webapp/server.py
```

### Run tests

```bash
python -m pytest tests/ -v
```

---

## Usage Examples

### Caesar Cipher
```python
from ciphers.caesar import CaesarCipher

ct = CaesarCipher.encrypt("Hello, World!", shift=7)  # "Olssv, Dvysk!"
pt = CaesarCipher.decrypt(ct, shift=7)               # "Hello, World!"

# Brute force all 26 shifts
for shift, candidate in CaesarCipher.brute_force(ct):
    print(f"shift={shift}: {candidate}")
```

### Playfair Cipher
```python
from ciphers.playfair import PlayfairCipher

pf = PlayfairCipher("MONARCHY")
ct = pf.encrypt("INSTRUMENTS")  # "GATLMZCLRQXA"
pt = pf.decrypt(ct)
```

### Hill Cipher
```python
from ciphers.hill import HillCipher

key = [[6, 24, 1], [13, 16, 10], [20, 17, 15]]
hc  = HillCipher(key)
ct  = hc.encrypt("ACT")  # "POH"
pt  = hc.decrypt(ct)     # "ACT"
```

### Vigenère Cipher
```python
from ciphers.vigenere import VigenereCipher

vc = VigenereCipher("LEMON")
ct = vc.encrypt("ATTACKATDAWN")  # "LXFOPVEFRNHR"
pt = vc.decrypt(ct)              # "ATTACKATDAWN"
```

### Vernam / One-Time Pad
```python
from ciphers.vernam_otp import VernamOTP

# Vernam (repeating key)
ct = VernamOTP.encrypt(b"Hello", key=b"KEY")
pt = VernamOTP.decrypt(ct, key=b"KEY")

# One-Time Pad (auto-generate a fresh random key)
ct, key = VernamOTP.encrypt_otp(b"Secret message")
pt = VernamOTP.decrypt(ct, key)
```

### DES
```python
from ciphers.des import DES

des = DES(key=bytes.fromhex("133457799BBCDFF1"))  # 8-byte hex key
ct  = des.encrypt(b"Hello, World!")               # PKCS5-padded ECB
pt  = des.decrypt(ct)

# Single 8-byte block (no padding)
ct_block = des.encrypt_block(b"ABCDEFGH")
```

### AES
```python
from ciphers.aes import AES

# 16 bytes → AES-128   24 bytes → AES-192   32 bytes → AES-256
aes = AES(key=bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C"))
ct  = aes.encrypt(b"Hello, AES!")  # PKCS7-padded ECB
pt  = aes.decrypt(ct)

# Single 16-byte block (no padding)
ct_block = aes.encrypt_block(b"A" * 16)
```

### RSA
```python
from ciphers.rsa import RSA

rsa  = RSA(bits=1024)
pub  = rsa.public_key
priv = rsa.private_key

ct = RSA.encrypt(b"Hello RSA!", pub)
pt = RSA.decrypt(ct, priv)         # b"Hello RSA!"

# String convenience wrappers
ct = RSA.encrypt_text("Hello!", pub)
pt = RSA.decrypt_text(ct, priv)    # "Hello!"
```

---

## Design Notes

All the math is done from scratch — no `cryptography`, no `PyCryptodome`, nothing external. DES and AES are verified against the official NIST test vectors. RSA uses Miller-Rabin primality testing (20 witness rounds). The Hill cipher handles arbitrary n×n matrices, not just the usual 2×2 toy version. OTP key generation goes through `os.urandom` so it uses the OS CSPRNG. Both DES and AES run in ECB mode with PKCS#7 padding — fine for learning, not for anything real.

---

## Security Notice

> These implementations are for **educational purposes only**.  
> Do not use them in production systems. For real security, use a well-audited library such as Python's `cryptography` package or `PyCryptodome`.
