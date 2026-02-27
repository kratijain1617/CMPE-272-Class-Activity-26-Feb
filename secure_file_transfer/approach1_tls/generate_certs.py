"""
Generate self-signed certificates for TLS demo.
Run this once before using the TLS-based file transfer.
Uses cryptography library (no OpenSSL required).
"""
import sys
from pathlib import Path

def generate_certs():
    """Generate self-signed certificate and private key for TLS."""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.backends import default_backend
        import datetime
    except ImportError:
        print("Run: pip install cryptography")
        sys.exit(1)

    cert_dir = Path(__file__).parent
    key_file = cert_dir / "server.key"
    cert_file = cert_dir / "server.crt"

    # Generate private key
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())

    # Create self-signed certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CMPE272"),
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256(), default_backend())
    )

    # Write key
    with open(key_file, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))

    # Write cert
    with open(cert_file, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

    print(f"Generated: {key_file}, {cert_file}")

if __name__ == "__main__":
    generate_certs()
