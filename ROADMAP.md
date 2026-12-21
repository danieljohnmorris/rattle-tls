# Roadmap

Planned technical work for `rattle-tls` beyond `v0.5.0`.

## Near term (`v0.6.x`)

- **Post-quantum authentication (`ML-DSA-65` / `ML-DSA-87`)**: add pure-Rattle FIPS 204 ML-DSA verification and signing alongside Ed25519, ECDSA P-256/P-384, and RSA-PSS.
- **Certificate revocation hooks**: expose OCSP stapling (`status_request` extension) and CRL checking through `ServerCertVerifier`.
- **Additional `CryptoProvider` implementations**: make it straightforward to plug external `maraca.dev` verified cryptographic primitives into `rattle-tls`.
- **Extended `x86_64` disassembly verification**: add an `x86_64` constant-time branch checker alongside the existing ARM64 checker in `scripts/check_ct_asm.py`.

## Medium term (`v1.0` readiness)

- **QUIC (RFC 9001) handshake adapter**: expose header-protection keys and handshake message hooks without record framing so a pure-Rattle QUIC stack can sit directly on `rattle_tls_handshake`.
- **Independent cryptographic review**: complete a formal third-party human cryptographic audit of `crates/aes`, `crates/crypto`, `crates/p256`, `crates/mlkem`, `crates/sig`, and `crates/x509` before recommending `rattle-tls` for high-stakes production traffic.
- **0-RTT early data with explicit replay protection**: evaluate opt-in RFC 8446 §4.2.10 early data only behind an anti-replay store interface.

## Non-goals

- Supporting SSL, TLS 1.0, TLS 1.1, or TLS 1.2.
- Linking OpenSSL, BoringSSL, aws-lc, or any C cryptography library.
- Silently disabling certificate verification or falling back to deterministic entropy by default.
