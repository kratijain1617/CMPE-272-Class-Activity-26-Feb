"""
Approach 2: Application-Layer Security - SENDER
===============================================
Encrypts file with AES-256, signs with HMAC-SHA256 for integrity,
exchanges symmetric key via RSA (or pre-shared key for demo).
Achieves CIAA: Confidentiality (AES), Integrity (HMAC),
Authenticity (shared secret / key fingerprint), Availability (TCP).
"""

import socket
import struct
import sys
from pathlib import Path
from hashlib import sha256
import hmac
import os

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    print("Run: pip install cryptography")
    sys.exit(1)

CHUNK_SIZE = 64 * 1024
IV_SIZE = 16
SALT_SIZE = 32
HMAC_SIZE = 32
KEY_SIZE = 32  # AES-256

def derive_keys(password: bytes) -> tuple[bytes, bytes]:
    """Derive AES key and HMAC key from password using PBKDF2."""
    salt = os.urandom(SALT_SIZE)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_SIZE * 2, salt=salt, iterations=100000, backend=default_backend())
    keys = kdf.derive(password)
    aes_key = keys[:KEY_SIZE]
    hmac_key = keys[KEY_SIZE:]
    return aes_key, hmac_key, salt

def encrypt_and_sign_file(filepath: Path, aes_key: bytes, hmac_key: bytes) -> tuple[bytes, object, int, bytes]:
    """Encrypt file with AES-256-CBC and compute HMAC.
    Returns (iv, ciphertext_source, ciphertext_len, mac).
    ciphertext_source: bytes for small files, or path to temp file for large files."""
    iv = os.urandom(IV_SIZE)
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(128).padder()

    mac = hmac.new(hmac_key, digestmod=sha256)
    file_size = filepath.stat().st_size
    use_temp = file_size > 50 * 1024 * 1024  # > 50MB: use temp file for 4GB support

    if use_temp:
        import tempfile
        with tempfile.NamedTemporaryFile(delete=False, suffix='.enc') as tmp:
            tmp_path = tmp.name
            with open(filepath, 'rb') as f:
                while True:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    padded = padder.update(chunk)
                    encrypted = encryptor.update(padded)
                    mac.update(encrypted)
                    tmp.write(encrypted)
            padded = padder.finalize()
            encrypted = encryptor.update(padded) + encryptor.finalize()
            mac.update(encrypted)
            tmp.write(encrypted)
        mac_value = mac.digest()
        ciphertext_len = os.path.getsize(tmp_path)
        return iv, tmp_path, ciphertext_len, mac_value
    else:
        chunks = []
        with open(filepath, 'rb') as f:
            while True:
                chunk = f.read(CHUNK_SIZE)
                if not chunk:
                    break
                padded = padder.update(chunk)
                encrypted = encryptor.update(padded)
                mac.update(encrypted)
                chunks.append(encrypted)
            padded = padder.finalize()
            encrypted = encryptor.update(padded) + encryptor.finalize()
            mac.update(encrypted)
            chunks.append(encrypted)
        ciphertext = b''.join(chunks)
        mac_value = mac.digest()
        return iv, ciphertext, len(ciphertext), mac_value

def send_file_app_layer(host: str, port: int, filepath: str, password: str):
    """Send encrypted file over plain TCP (application-layer security)."""
    filepath = Path(filepath)
    if not filepath.exists():
        print(f"Error: File not found: {filepath}")
        sys.exit(1)

    file_size = filepath.stat().st_size
    print(f"Encrypting and sending {filepath.name} ({file_size:,} bytes) to {host}:{port}...")

    # Derive keys from password
    pw_bytes = password.encode('utf-8')
    aes_key, hmac_key, salt = derive_keys(pw_bytes)

    # Encrypt and sign
    print("  Encrypting (AES-256-CBC)...")
    iv, ciphertext_src, ciphertext_len, mac_value = encrypt_and_sign_file(filepath, aes_key, hmac_key)
    print(f"  Computed HMAC-SHA256 for integrity.")

    # Protocol: [salt(32)][iv(16)][filename_len(2)][filename][ciphertext_len(8)][ciphertext][mac(32)]
    filename = filepath.name.encode('utf-8')
    header = salt + iv + struct.pack('!H', len(filename)) + filename + struct.pack('!Q', ciphertext_len)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((host, port))

        sock.sendall(header)

        # Send ciphertext - from bytes or stream from temp file
        sent = 0
        if isinstance(ciphertext_src, bytes):
            total = len(ciphertext_src)
            while sent < total:
                chunk = ciphertext_src[sent:sent + CHUNK_SIZE]
                sock.sendall(chunk)
                sent += len(chunk)
                if sent % (10 * 1024 * 1024) == 0 or sent == total:
                    pct = 100 * sent / total
                    print(f"  Sent {sent:,} / {total:,} ({pct:.1f}%)")
        else:
            # Temp file path - stream
            total = ciphertext_len
            try:
                with open(ciphertext_src, 'rb') as f:
                    while sent < total:
                        chunk = f.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        sock.sendall(chunk)
                        sent += len(chunk)
                        if sent % (10 * 1024 * 1024) == 0 or sent == total:
                            pct = 100 * sent / total
                            print(f"  Sent {sent:,} / {total:,} ({pct:.1f}%)")
            finally:
                os.unlink(ciphertext_src)

        sock.sendall(mac_value)

    print("Transfer complete.")

if __name__ == "__main__":
    if len(sys.argv) < 5:
        print("Usage: python app_sender.py <host> <port> <filepath> <shared_password>")
        sys.exit(1)
    host = sys.argv[1]
    port = int(sys.argv[2])
    filepath = sys.argv[3]
    password = sys.argv[4]
    send_file_app_layer(host, port, filepath, password)
