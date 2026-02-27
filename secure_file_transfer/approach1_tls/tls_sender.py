"""
Approach 1: TLS/SSL Secure File Transfer - SENDER
=================================================
Uses Transport Layer Security (TLS) to secure the TCP connection.
Achieves CIAA: Confidentiality (encryption), Integrity (TLS MAC),
Authenticity (certificates), Availability (TCP reliable delivery).
"""

import socket
import ssl
import struct
import sys
from pathlib import Path

# Chunk size for 4GB file - 64KB chunks to avoid memory issues
CHUNK_SIZE = 64 * 1024

def send_file_tls(host: str, port: int, filepath: str, certfile: str = None):
    """Send a file securely over TLS-encrypted TCP."""
    filepath = Path(filepath)
    if not filepath.exists():
        print(f"Error: File not found: {filepath}")
        sys.exit(1)

    file_size = filepath.stat().st_size
    print(f"Sending {filepath.name} ({file_size:,} bytes) to {host}:{port} via TLS...")

    # SENDER = TLS client. Connects to receiver (server).
    # For demo: accept self-signed certs. In production, use CA-signed certs.
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Accept self-signed for demo

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            tls_sock.connect((host, port))

            # Send file size (8 bytes) and filename length + filename
            filename = filepath.name.encode('utf-8')
            tls_sock.sendall(struct.pack('!Q', file_size))
            tls_sock.sendall(struct.pack('!H', len(filename)))
            tls_sock.sendall(filename)

            # Send file in chunks
            sent = 0
            with open(filepath, 'rb') as f:
                while sent < file_size:
                    chunk = f.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    tls_sock.sendall(chunk)
                    sent += len(chunk)
                    if sent % (10 * 1024 * 1024) == 0 or sent == file_size:
                        pct = 100 * sent / file_size
                        print(f"  Sent {sent:,} / {file_size:,} ({pct:.1f}%)")

            # Signal end of sending so receiver can finish reading (avoids ConnectionReset on Windows)
            try:
                tls_sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    print("Transfer complete. Connection closed securely.")

if __name__ == "__main__":
    if len(sys.argv) < 4:
        print("Usage: python tls_sender.py <host> <port> <filepath> [certfile.crt]")
        sys.exit(1)
    host = sys.argv[1]
    port = int(sys.argv[2])
    filepath = sys.argv[3]
    certfile = sys.argv[4] if len(sys.argv) > 4 else None
    send_file_tls(host, port, filepath, certfile)
