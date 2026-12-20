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
  - **Server authentication is not implemented yet.** There is no X.509 chain, trust-store, validity-date or hostname validation, and ECDSA P-256 / RSA-PSS `CertificateVerify` signatures cannot be verified. Only Ed25519 `CertificateVerify` is checked, against the key in the leaf certificate's `SubjectPublicKeyInfo` (parsed from DER), which does not tie the connection to the intended server. Do not use `rattle-tls` against untrusted networks. Full X.509 path/CT/OCSP validation is planned.
  - **Fail closed.** The client advertises only Ed25519 in `signature_algorithms` and aborts the handshake if the server uses another scheme (`handshake_failure`) or if the Ed25519 signature or key is bad (`decrypt_error`). `ClientConfig::dangerous_accept_any_server_certificate()` is an explicit, off-by-default opt-in for interop testing only; it also advertises ECDSA/RSA-PSS and accepts them unverified, so any server or man-in-the-middle is accepted.

## Reporting a Vulnerability

Please report security vulnerabilities or proof gaps privately via [GitHub Security Advisories](https://github.com/danieljohnmorris/rattle-tls/security/advisories/new) or open a `Proof Gap` issue for non-sensitive contract improvements.
