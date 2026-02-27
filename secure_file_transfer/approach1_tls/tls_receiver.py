"""
Approach 1: TLS/SSL Secure File Transfer - RECEIVER
===================================================
Listens for incoming TLS connections and saves received files.
"""

import socket
import ssl
import struct
import sys
from pathlib import Path

CHUNK_SIZE = 64 * 1024

def recv_exact(conn, n: int) -> bytes:
    """Receive exactly n bytes."""
    data = b''
    while len(data) < n:
        chunk = conn.recv(min(CHUNK_SIZE, n - len(data)))
        if not chunk:
            raise ConnectionError("Connection closed")
        data += chunk
    return data

def receive_file_tls(port: int, output_dir: str = ".", certfile: str = None, keyfile: str = None):
    """Receive a file over TLS-encrypted TCP."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    if certfile and keyfile and Path(certfile).exists() and Path(keyfile).exists():
        context.load_cert_chain(certfile, keyfile)
    else:
        # Use adhoc for demo (Python 3.12+ has load_default_certs)
        try:
            context.load_cert_chain(
                Path(__file__).parent / "server.crt",
                Path(__file__).parent / "server.key"
            )
        except FileNotFoundError:
            # Generate in-memory cert for demo
            import tempfile
            with tempfile.NamedTemporaryFile(suffix='.pem', delete=False) as tmp:
                # Create minimal cert - use subprocess openssl if available
                print("Warning: No server.crt/server.key. Run generate_certs.py first.")
                print("Attempting to use SSL with adhoc...")
                # Python doesn't have built-in adhoc for server. Must have cert.
                sys.exit(1)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(('0.0.0.0', port))
        sock.listen(1)
        print(f"Receiver listening on port {port} (TLS)...")

        with context.wrap_socket(sock, server_side=True) as tls_sock:
            conn, addr = tls_sock.accept()
            with conn:
                print(f"Connected from {addr}")

                # Receive file size and filename
                size_buf = recv_exact(conn, 8)
                file_size = struct.unpack('!Q', size_buf)[0]

                fn_len = struct.unpack('!H', recv_exact(conn, 2))[0]
                filename = recv_exact(conn, fn_len).decode('utf-8')

                out_file = output_path / filename
                print(f"Receiving {filename} ({file_size:,} bytes) -> {out_file}")

                received = 0
                with open(out_file, 'wb') as f:
                    while received < file_size:
                        to_read = min(CHUNK_SIZE, file_size - received)
                        chunk = recv_exact(conn, to_read)
                        if not chunk:
                            break
                        f.write(chunk)
                        received += len(chunk)
                        if received % (10 * 1024 * 1024) == 0 or received == file_size:
                            pct = 100 * received / file_size
                            print(f"  Received {received:,} / {file_size:,} ({pct:.1f}%)")

                if received == file_size:
                    print(f"File saved successfully: {out_file}")
                else:
                    print(f"Warning: Incomplete transfer ({received}/{file_size})")
                    out_file.unlink(missing_ok=True)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python tls_receiver.py <port> [output_dir] [certfile] [keyfile]")
        sys.exit(1)
    port = int(sys.argv[1])
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "."
    certfile = sys.argv[3] if len(sys.argv) > 3 else Path(__file__).parent / "server.crt"
    keyfile = sys.argv[4] if len(sys.argv) > 4 else Path(__file__).parent / "server.key"
    receive_file_tls(port, output_dir, str(certfile), str(keyfile))
