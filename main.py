import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ciphers.caesar     import CaesarCipher
from ciphers.playfair   import PlayfairCipher
from ciphers.hill       import HillCipher
from ciphers.vigenere   import VigenereCipher
from ciphers.vernam_otp import VernamOTP
from ciphers.des        import DES
from ciphers.aes        import AES
from ciphers.rsa        import RSA


DIVIDER = "─" * 60

def header(title: str) -> None:
    print(f"\n{'═' * 60}")
    print(f"  {title}")
    print(f"{'═' * 60}")

def section(label: str, value) -> None:
    print(f"  {label:<18} {value}")

def prompt(msg: str, default: str) -> str:
    res = input(f"  {msg} [{default}]: ").strip()
    return res if res else default


def demo_caesar() -> None:
    header("Caesar Cipher")
    plaintext = prompt("Enter plaintext", "Hello, World!")
    shift_str = prompt("Enter shift (0-25)", "7")
    try:
        shift = int(shift_str) % 26
    except ValueError:
        print("  [!] Invalid shift, using 7.")
        shift = 7

    ct = CaesarCipher.encrypt(plaintext, shift)
    pt = CaesarCipher.decrypt(ct, shift)

    print()
    section("Plaintext:",  plaintext)
    section("Shift:",      shift)
    section("Ciphertext:", ct)
    section("Decrypted:",  pt)

    print(f"\n  Brute-force (first 5 shifts):")
    for s, candidate in CaesarCipher.brute_force(ct)[:5]:
        print(f"    shift={s:2d}  →  {candidate}")


def demo_playfair() -> None:
    header("Playfair Cipher")
    key       = prompt("Enter keyword", "MONARCHY").upper()
    plaintext = prompt("Enter plaintext", "INSTRUMENTS").upper()

    pf = PlayfairCipher(key)
    ct = pf.encrypt(plaintext)
    pt = pf.decrypt(ct)

    print()
    section("Key:",        key)
    section("Plaintext:",  plaintext)
    section("Ciphertext:", ct)
    section("Decrypted:",  pt)

    print("\n  Key matrix:")
    for row in pf.matrix:
        print("    " + "  ".join(row))


def demo_hill() -> None:
    header("Hill Cipher")
    print("  (Using a fixed 3x3 key matrix for this demo)")
    key_matrix = [[6, 24, 1], [13, 16, 10], [20, 17, 15]]
    plaintext  = prompt("Enter plaintext", "ACT").upper()

    hc = HillCipher(key_matrix)
    ct = hc.encrypt(plaintext)
    pt = hc.decrypt(ct)

    print()
    section("Key matrix:",  str(key_matrix))
    section("Plaintext:",   plaintext)
    section("Ciphertext:",  ct)
    section("Decrypted:",   pt)


def demo_vigenere() -> None:
    header("Vigenère Cipher")
    key       = prompt("Enter keyword", "LEMON").upper()
    plaintext = prompt("Enter plaintext", "ATTACKATDAWN").upper()

    vc = VigenereCipher(key)
    ct = vc.encrypt(plaintext)
    pt = vc.decrypt(ct)

    print()
    section("Key:",        key)
    section("Plaintext:",  plaintext)
    section("Ciphertext:", ct)
    section("Decrypted:",  pt)


def demo_vernam_otp() -> None:
    header("Vernam Cipher / One-Time Pad")

    msg_str = prompt("Enter plaintext", "Hello, Vernam!")
    key_str = prompt("Enter key (will repeat if too short)", "KEY")
    
    msg = msg_str.encode("utf-8")
    key = key_str.encode("utf-8")
    
    ct  = VernamOTP.encrypt(msg, key)
    pt  = VernamOTP.decrypt(ct, key)

    print("\n  [Vernam — repeating key]")
    section("Plaintext:",  msg)
    section("Key:",        key)
    section("Ciphertext:", ct.hex())
    section("Decrypted:",  pt.decode("utf-8", errors="replace"))

    msg2_str = prompt("\nEnter plaintext for OTP", "One-Time Pad!")
    msg2 = msg2_str.encode("utf-8")
    ct2, key2 = VernamOTP.encrypt_otp(msg2)
    pt2       = VernamOTP.decrypt(ct2, key2)

    print("\n  [One-Time Pad — random auto-generated key]")
    section("Plaintext:",  msg2)
    section("Key (hex):",  key2.hex())
    section("Ciphertext:", ct2.hex())
    section("Decrypted:",  pt2.decode("utf-8", errors="replace"))


def demo_des() -> None:
    header("DES (Data Encryption Standard)")
    key_hex = prompt("Enter 16-character hex key", "133457799BBCDFF1").replace(" ", "")
    msg_str = prompt("Enter plaintext", "Hello, DES World!")

    try:
        if len(key_hex) != 16: raise ValueError
        key = bytes.fromhex(key_hex)
    except ValueError:
        print("  [!] Invalid hex key. Using default: 133457799BBCDFF1")
        key = bytes.fromhex("133457799BBCDFF1")

    plaintext = msg_str.encode("utf-8")
    des = DES(key)
    ct  = des.encrypt(plaintext)
    pt  = des.decrypt(ct)

    print()
    section("Key (hex):",  key.hex().upper())
    section("Plaintext:",  plaintext)
    section("Ciphertext:", ct.hex().upper())
    section("Decrypted:",  pt.decode("utf-8", errors="replace"))

    print("\n  NIST FIPS 46-3 test vector:")
    des_nist = DES(bytes.fromhex("0133457799BBCDFF"))
    nist_ct  = des_nist.encrypt_block(bytes.fromhex("0123456789ABCDEF"))
    expected = "85E813540F0AB405"
    status   = "✓ PASS" if nist_ct.hex().upper() == expected else "✗ FAIL"
    section("Expected:",   expected)
    section("Got:",        nist_ct.hex().upper())
    section("Status:",     status)


def demo_aes() -> None:
    header("AES (Advanced Encryption Standard)")
    key_hex = prompt("Enter 32/48/64 hex char key", "2B7E151628AED2A6ABF7158809CF4F3C").replace(" ", "")
    msg_str = prompt("Enter plaintext", "Hello, AES World!")

    try:
        if len(key_hex) not in (32, 48, 64): raise ValueError
        key = bytes.fromhex(key_hex)
    except ValueError:
        print("  [!] Invalid hex key. Using default 128-bit key.")
        key = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")

    plaintext = msg_str.encode("utf-8")
    aes = AES(key)
    ct  = aes.encrypt(plaintext)
    pt  = aes.decrypt(ct)

    print()
    section("Key (hex):",  key.hex().upper())
    section("Plaintext:",  plaintext)
    section("Ciphertext:", ct.hex().upper())
    section("Decrypted:",  pt.decode("utf-8", errors="replace"))

    print("\n  NIST FIPS 197 test vector (Appendix B):")
    aes_nist = AES(bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C"))
    nist_ct  = aes_nist.encrypt_block(bytes.fromhex("3243F6A8885A308D313198A2E0370734"))
    expected = "3925841D02DC09FBDC118597196A0B32"
    status   = "✓ PASS" if nist_ct.hex().upper() == expected else "✗ FAIL"
    section("Expected:",   expected)
    section("Got:",        nist_ct.hex().upper())
    section("Status:",     status)


def demo_rsa() -> None:
    header("RSA Public-Key Cryptosystem")
    bits_str = prompt("Enter key size in bits (e.g., 512, 1024)", "512")
    try:
        bits = int(bits_str)
    except ValueError:
        print("  [!] Invalid bit size, using 512.")
        bits = 512

    print(f"  Generating {bits}-bit key pair (may take a moment)...")
    rsa  = RSA(bits=bits)
    pub  = rsa.public_key
    priv = rsa.private_key

    print(f"  Key size:  {rsa.key_size} bits")
    print(f"  Public e:  {pub.e}")
    print(f"  Modulus n: {str(pub.n)[:40]}…")

    msg = prompt("\nEnter plaintext", "Hello, RSA!")
    ct  = RSA.encrypt_text(msg, pub)
    pt  = RSA.decrypt_text(ct, priv)

    print()
    section("Plaintext:",       msg)
    section("Ciphertext (int):", str(ct)[:40] + "…")
    section("Decrypted:",        pt)
    section("Match:",            "✓ PASS" if pt == msg else "✗ FAIL")


DEMOS = {
    "1": ("Caesar Cipher",            demo_caesar),
    "2": ("Playfair Cipher",          demo_playfair),
    "3": ("Hill Cipher",              demo_hill),
    "4": ("Vigenère Cipher",          demo_vigenere),
    "5": ("Vernam / One-Time Pad",    demo_vernam_otp),
    "6": ("DES",                      demo_des),
    "7": ("AES-128",                  demo_aes),
    "8": ("RSA",                      demo_rsa),
    "9": ("Run ALL demos",            None),
    "0": ("Exit",                     None),
}


def main() -> None:
    print("\n" + "═" * 60)
    print("   Cryptographic Algorithms — From Scratch in Python")
    print("═" * 60)

    while True:
        print("\n  Select a demo:")
        for key, (name, _) in DEMOS.items():
            print(f"    [{key}] {name}")

        choice = input("\n  Enter choice: ").strip()

        if choice == "0":
            print("\n  Goodbye!\n")
            break
        elif choice == "9":
            for key, (name, fn) in DEMOS.items():
                if fn:
                    fn()
        elif choice in DEMOS:
            _, fn = DEMOS[choice]
            if fn:
                fn()
        else:
            print("  Invalid choice. Please try again.")


if __name__ == "__main__":
    main()
