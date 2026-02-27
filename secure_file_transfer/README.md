# Secure File Transfer - CIAA Implementation

Two approaches for securely sending a 4GB file over a public TCP/IP network, achieving **CIAA** (Confidentiality, Integrity, Availability, Authenticity).

---

## CIAA Explained

| Property | Description |
|----------|-------------|
| **Confidentiality** | Data cannot be read by eavesdroppers |
| **Integrity** | Data cannot be altered without detection |
| **Availability** | System remains accessible and data is delivered |
| **Authenticity** | Parties can verify each other's identity |

---

## Approach 1: Transport Layer Security (TLS/SSL)

**How it works:** The entire TCP connection is wrapped in TLS. All data is encrypted and authenticated at the transport layer before it leaves the sender.

**CIAA mapping:**
- **Confidentiality:** TLS symmetric encryption (AES) of all traffic
- **Integrity:** TLS Record Protocol uses MAC (Message Authentication Code) per record
- **Authenticity:** X.509 certificates verify server (and optionally client) identity
- **Availability:** TCP provides reliable, ordered delivery; TLS adds minimal overhead

**Use when:** You want to secure any TCP-based protocol without changing the application. Standard approach for HTTPS, SMTP, etc.

### Usage

```bash
# 1. Generate self-signed certificates (run once)
cd approach1_tls
pip install cryptography
python generate_certs.py

# 2. On RECEIVER machine - start listener
python tls_receiver.py 9999

# 3. On SENDER machine - send file
python tls_sender.py <receiver_host> 9999 /path/to/yourfile.bin
```

---

## Approach 2: Application-Layer Security (AES + HMAC)

**How it works:** The application encrypts the file with AES-256 before sending. HMAC-SHA256 provides integrity. A shared password (with PBKDF2 key derivation) establishes the keys.

**CIAA mapping:**
- **Confidentiality:** AES-256-CBC encryption of file contents
- **Integrity:** HMAC-SHA256 over ciphertext (encrypt-then-MAC)
- **Authenticity:** Shared secret (password) — only parties with the password can decrypt
- **Availability:** Plain TCP delivers encrypted payload; app handles retries if needed

**Use when:** You need end-to-end encryption independent of the transport, or the transport cannot use TLS (e.g., custom protocols).

### Usage

```bash
# 1. Install dependency
pip install cryptography

# 2. On RECEIVER machine - start listener
cd approach2_app_layer
python app_receiver.py 9998 "our_shared_secret_password"

# 3. On SENDER machine - send file
python app_sender.py <receiver_host> 9998 /path/to/yourfile.bin "our_shared_secret_password"
```

---

## Comparison

| Aspect | Approach 1 (TLS) | Approach 2 (App-Layer) |
|--------|------------------|------------------------|
| Where encryption happens | Transport layer | Application layer |
| Key management | Certificates / PKI | Shared password (PBKDF2) |
| Protects against | Eavesdropping, MITM (with proper cert verification) | Eavesdropping, tampering |
| Complexity | Lower (built-in) | Higher (custom protocol) |
| Flexibility | Tied to TLS stack | Full control over algorithm |

---

## File Format (Approach 2)

```
[salt 32B][IV 16B][filename_len 2B][filename][ciphertext_len 8B][ciphertext][HMAC 32B]
```

---

## Notes for 4GB Files

- Both implementations use **chunked I/O** (64KB chunks) to avoid loading the entire file into memory.
- For Approach 2, the ciphertext is built in memory before sending; for very large files (e.g., 4GB), consider streaming to a temp file or using a system with sufficient RAM.
