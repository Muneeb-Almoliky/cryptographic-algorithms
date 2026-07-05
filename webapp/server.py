

import sys
import os
import json
from http.server import HTTPServer, BaseHTTPRequestHandler

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

from ciphers.caesar     import CaesarCipher
from ciphers.playfair   import PlayfairCipher
from ciphers.hill       import HillCipher
from ciphers.vigenere   import VigenereCipher
from ciphers.vernam_otp import VernamOTP
from ciphers.des        import DES
from ciphers.aes        import AES
from ciphers.rsa        import RSA

_rsa_pub  = None
_rsa_priv = None
_rsa_size = 0

_WEBAPP = os.path.dirname(os.path.abspath(__file__))

_MIME = {
    ".html": "text/html; charset=utf-8",
    ".css":  "text/css; charset=utf-8",
    ".js":   "application/javascript; charset=utf-8",
}



class CipherHandler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        print(f"  [{self.address_string()}] {fmt % args}")

    def do_OPTIONS(self):
        self.send_response(200)
        self._cors()
        self.end_headers()

    def do_GET(self):
        path = "/index.html" if self.path in ("/", "/index.html") else self.path
        ext  = os.path.splitext(path)[1]
        if ext not in _MIME:
            self.send_error(404); return
        full = os.path.join(_WEBAPP, path.lstrip("/").replace("/", os.sep))
        try:
            with open(full, "rb") as f:
                body = f.read()
            self.send_response(200)
            self.send_header("Content-Type", _MIME[ext])
            self.send_header("Content-Length", len(body))
            self._cors()
            self.end_headers()
            self.wfile.write(body)
        except FileNotFoundError:
            self.send_error(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        try:
            data = json.loads(self.rfile.read(length))
        except Exception:
            return self._json({"error": "Invalid JSON body"}, 400)

        if self.path == "/api/cipher":
            self._json(self._handle_cipher(data))
        elif self.path == "/api/rsa/generate":
            self._json(self._handle_rsa_generate(data))
        else:
            self.send_error(404)

    def _json(self, payload, status=200):
        body = json.dumps(payload, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def _handle_cipher(self, data: dict) -> dict:
        global _rsa_pub, _rsa_priv

        cipher    = data.get("cipher", "").lower()
        operation = data.get("operation", "encrypt")   # "encrypt" | "decrypt"
        text      = data.get("text", "")
        key       = data.get("key", "")
        params    = data.get("params", {})

        try:
            if cipher == "caesar":
                shift = int(key) if key != "" else 0
                out   = (CaesarCipher.encrypt if operation == "encrypt"
                         else CaesarCipher.decrypt)(text, shift)
                return {"output": out}

            elif cipher == "playfair":
                pf  = PlayfairCipher(key or "KEY")
                out = (pf.encrypt if operation == "encrypt" else pf.decrypt)(text)
                return {"output": out, "matrix": pf.matrix}

            elif cipher == "hill":
                matrix = json.loads(key)
                hc     = HillCipher(matrix)
                out    = (hc.encrypt if operation == "encrypt" else hc.decrypt)(text)
                return {"output": out}

            elif cipher == "vigenere":
                vc  = VigenereCipher(key or "KEY")
                out = (vc.encrypt if operation == "encrypt" else vc.decrypt)(text)
                return {"output": out}

            elif cipher == "vernam_otp":
                mode = params.get("mode", "vernam")   # "vernam" | "otp"

                if operation == "encrypt":
                    if mode == "otp":
                        # Auto-generate a truly random key
                        ct, key_bytes = VernamOTP.encrypt_otp(text.encode("utf-8"))
                        return {"output": ct.hex(), "generated_key": key_bytes.hex()}
                    else:
                        # Vernam: UTF-8 key, plaintext → hex ciphertext
                        key_bytes = key.encode("utf-8")
                        ct = VernamOTP.encrypt(text.encode("utf-8"), key_bytes)
                        return {"output": ct.hex()}

                else:  # decrypt
                    try:
                        ct_bytes = bytes.fromhex(text.replace(" ", ""))
                        if mode == "otp":
                            key_bytes = bytes.fromhex(key.replace(" ", ""))
                        else:
                            key_bytes = key.encode("utf-8")
                    except ValueError:
                        return {"error": "Invalid hex string provided for decryption. Ciphertext (and OTP key) must be valid hex."}
                    pt = VernamOTP.decrypt(ct_bytes, key_bytes)
                    return {"output": pt.decode("utf-8", errors="replace")}

            elif cipher == "des":
                try:
                    key_bytes = bytes.fromhex(key.replace(" ", ""))
                except ValueError:
                    return {"error": "DES key must be a valid hex string."}
                des = DES(key_bytes)
                if operation == "encrypt":
                    return {"output": des.encrypt(text.encode("utf-8")).hex().upper()}
                else:
                    try:
                        ct_bytes = bytes.fromhex(text.replace(" ", ""))
                    except ValueError:
                        return {"error": "DES ciphertext must be a valid hex string."}
                    pt = des.decrypt(ct_bytes)
                    return {"output": pt.decode("utf-8")}

            elif cipher == "aes":
                try:
                    key_bytes = bytes.fromhex(key.replace(" ", ""))
                except ValueError:
                    return {"error": "AES key must be a valid hex string."}
                if len(key_bytes) not in (16, 24, 32):
                    return {"error": "AES key must be 32, 48, or 64 hex characters (128/192/256-bit)."}
                aes_obj = AES(key_bytes)
                if operation == "encrypt":
                    return {"output": aes_obj.encrypt(text.encode("utf-8")).hex().upper()}
                else:
                    try:
                        ct_bytes = bytes.fromhex(text.replace(" ", ""))
                    except ValueError:
                        return {"error": "AES ciphertext must be a valid hex string."}
                    pt = aes_obj.decrypt(ct_bytes)
                    return {"output": pt.decode("utf-8")}

            elif cipher == "rsa":
                if _rsa_pub is None:
                    return {"error": "No RSA key pair — click 'Generate Key Pair' first."}
                if operation == "encrypt":
                    ct = RSA.encrypt(text.encode("utf-8"), _rsa_pub)
                    return {"output": str(ct)}
                else:
                    pt = RSA.decrypt(int(text.strip()), _rsa_priv)
                    return {"output": pt.decode("utf-8")}

            else:
                return {"error": f"Unknown cipher: '{cipher}'"}

        except Exception as exc:
            return {"error": str(exc)}

    def _handle_rsa_generate(self, data: dict) -> dict:
        global _rsa_pub, _rsa_priv, _rsa_size
        bits = max(256, min(int(data.get("bits", 512)), 1024))
        try:
            rsa       = RSA(bits=bits)
            _rsa_pub  = rsa.public_key
            _rsa_priv = rsa.private_key
            _rsa_size = rsa.key_size
            n_str     = str(_rsa_pub.n)
            return {
                "key_size":  _rsa_size,
                "e":         _rsa_pub.e,
                "n_preview": n_str[:50] + ("…" if len(n_str) > 50 else ""),
            }
        except Exception as exc:
            return {"error": str(exc)}


if __name__ == "__main__":
    PORT   = 8080
    server = HTTPServer(("localhost", PORT), CipherHandler)
    print(f"  Encipher server running at http://localhost:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Server stopped.")
