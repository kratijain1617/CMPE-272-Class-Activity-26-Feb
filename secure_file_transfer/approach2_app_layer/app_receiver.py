"""
Approach 2: Application-Layer Security - RECEIVER
=================================================
Receives encrypted file, verifies HMAC, decrypts with AES.
Streams large files (4GB) to temp file to avoid memory issues.
"""

import os
import socket
import tempfile
import struct
import sys
from pathlib import Path
from hashlib import sha256
import hmac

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
KEY_SIZE = 32

def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Receive exactly n bytes."""
    data = b''
    while len(data) < n:
        chunk = sock.recv(min(CHUNK_SIZE, n - len(data)))
        if not chunk:
            raise ConnectionError("Connection closed")
        data += chunk
    return data

def derive_keys(password: bytes, salt: bytes) -> tuple[bytes, bytes]:
    """Derive AES key and HMAC key from password and salt."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_SIZE * 2, salt=salt, iterations=100000, backend=default_backend())
    keys = kdf.derive(password)
    return keys[:KEY_SIZE], keys[KEY_SIZE:]

def receive_file_app_layer(port: int, password: str, output_dir: str = "."):
    """Receive and decrypt file."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    pw_bytes = password.encode('utf-8')

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('0.0.0.0', port))
        sock.listen(1)
        print(f"Receiver listening on port {port} (application-layer encryption)...")

        conn, addr = sock.accept()
        with conn:
            print(f"Connected from {addr}")

            # Receive header
            salt = recv_exact(conn, SALT_SIZE)
            iv = recv_exact(conn, IV_SIZE)
            fn_len = struct.unpack('!H', recv_exact(conn, 2))[0]
            filename = recv_exact(conn, fn_len).decode('utf-8')
            ciphertext_len = struct.unpack('!Q', recv_exact(conn, 8))[0]

            # Derive keys
            aes_key, hmac_key = derive_keys(pw_bytes, salt)

            # Receive ciphertext - stream to temp file for large files (>50MB)
            use_temp = ciphertext_len > 50 * 1024 * 1024
            if use_temp:
                with tempfile.NamedTemporaryFile(delete=False, suffix='.enc') as tmp:
                    tmp_path = tmp.name
                    received = 0
                    while received < ciphertext_len:
                        to_read = min(CHUNK_SIZE, ciphertext_len - received)
                        chunk = recv_exact(conn, to_read)
                        tmp.write(chunk)
                        received += len(chunk)
                        if received % (10 * 1024 * 1024) == 0 or received == ciphertext_len:
                            pct = 100 * received / ciphertext_len
                            print(f"  Received {received:,} / {ciphertext_len:,} ({pct:.1f}%)")
                try:
                    # Verify HMAC by streaming
                    mac_obj = hmac.new(hmac_key, digestmod=sha256)
                    with open(tmp_path, 'rb') as f:
                        while True:
                            chunk = f.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            mac_obj.update(chunk)
                    computed_mac = mac_obj.digest()
                    expected_mac = recv_exact(conn, HMAC_SIZE)
                    if not hmac.compare_digest(computed_mac, expected_mac):
                        print("ERROR: Integrity check FAILED - file may be tampered!")
                        sys.exit(1)
                    print("  Integrity verified (HMAC-SHA256 OK)")

                    # Decrypt from temp to output
                    print("  Decrypting (AES-256-CBC)...")
                    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
                    decryptor = cipher.decryptor()
                    unpadder = padding.PKCS7(128).unpadder()
                    out_file = output_path / filename
                    with open(tmp_path, 'rb') as fin, open(out_file, 'wb') as fout:
                        while True:
                            chunk = fin.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            padded = decryptor.update(chunk)
                            fout.write(unpadder.update(padded))
                        padded = decryptor.finalize()
                        fout.write(unpadder.update(padded) + unpadder.finalize())
                finally:
                    os.unlink(tmp_path)
            else:
                ciphertext = b''
                received = 0
                while received < ciphertext_len:
                    to_read = min(CHUNK_SIZE, ciphertext_len - received)
                    chunk = recv_exact(conn, to_read)
                    ciphertext += chunk
                    received += len(chunk)
                    if received % (10 * 1024 * 1024) == 0 or received == ciphertext_len:
                        pct = 100 * received / ciphertext_len
                        print(f"  Received {received:,} / {ciphertext_len:,} ({pct:.1f}%)")

                expected_mac = recv_exact(conn, HMAC_SIZE)
                computed_mac = hmac.new(hmac_key, ciphertext, sha256).digest()
                if not hmac.compare_digest(computed_mac, expected_mac):
                    print("ERROR: Integrity check FAILED - file may be tampered!")
                    sys.exit(1)
                print("  Integrity verified (HMAC-SHA256 OK)")

                print("  Decrypting (AES-256-CBC)...")
                cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv), backend=default_backend())
                decryptor = cipher.decryptor()
                padded = decryptor.update(ciphertext) + decryptor.finalize()
                unpadder = padding.PKCS7(128).unpadder()
                plaintext = unpadder.update(padded) + unpadder.finalize()

                out_file = output_path / filename
                with open(out_file, 'wb') as f:
                    f.write(plaintext)

            print(f"File saved: {out_file}")

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python app_receiver.py <port> <shared_password> [output_dir]")
        sys.exit(1)
    port = int(sys.argv[1])
    password = sys.argv[2]
    output_dir = sys.argv[3] if len(sys.argv) > 3 else "."
    receive_file_app_layer(port, password, output_dir)
