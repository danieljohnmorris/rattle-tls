# Security Policy

## AnTT Formal Verification Boundary

`rattle-tls` formally proves protocol state-machine and framing safety properties in AnTT (`0 axioms`, `0 holes`), verified by `rattle theorem` + `rattle verdict`:

- **Proved in AnTT (`crates/core`):**
  - Zero application plaintext permitted before `HandshakeComplete` (`C_ESTABLISHED` / `S_ESTABLISHED`)
  - Strict RFC 8446 handshake transition order (no skipping `EncryptedExtensions`, `CertificateVerify`, or `Finished`)
  - TLS 1.2 (`0x0303`) downgrade rejection (`supported_versions` must equal `0x0304`)
  - Strict 64-bit AEAD record sequence monotonicity (wrapping at `u64::MAX` is forbidden — forces close/rekey before nonce reuse)
  - Plaintext (`<= 16,384`) and ciphertext (`<= 16,640`) record size limits
  - Mandatory transition to terminal `Closed` state on any fatal alert or authentication failure
- **Verified by Known-Answer & Live Interop Tests (Not Side-Channel Constant-Time Proved in Hardware):**
  - Cryptographic primitives in `rattle_tls_crypto` are verified against NIST/RFC test vectors and live OpenSSL 4.1.0 interop, and use XOR-accumulate tag comparison for Poly1305. Microarchitectural timing side-channel hardening of pure-Rattle field arithmetic is out of scope for the `v0.1.0` AnTT theorem.
  - Certificate chain/PKI WebPKI trust-store validation is intentionally minimal in `v0.1.0` (peer signature verification is enforced on `CertificateVerify`; full X.509 path/CT/OCSP validation is planned for `v0.2.0`).

## Reporting a Vulnerability

Please report security vulnerabilities or proof gaps privately via [GitHub Security Advisories](https://github.com/danieljohnmorris/rattle-tls/security/advisories/new) or open a `Proof Gap` issue for non-sensitive contract improvements.
