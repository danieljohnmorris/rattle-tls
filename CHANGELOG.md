# Changelog

All notable changes to `rattle-tls` are documented in this file.

## [0.1.0] - 2026-12-20

### Added
- `rattle_tls_core` (`568 LOC`): `#![total]` AnTT-proved RFC 8446 client/server handshake FSM, 64-bit AEAD nonce-reuse guard, strict record bounds (`<= 16,384` plaintext / `<= 16,640` ciphertext), TLS 1.2 downgrade rejection, fatal-alert teardown, and zero-`unsafe` wire codec (`0 axioms`, `0 holes`, `6` negative mutations × `3` targets = `18/18` rejected).
- `rattle_tls_crypto` (`998 LOC`): Pure-Rattle, zero-C, zero-`unsafe` SHA-256, HMAC-SHA256, HKDF-SHA256 & TLS 1.3 key schedule, ChaCha20-Poly1305 (`0x1303`), X25519, SHA-512, Ed25519, and DER X.509 verified against official NIST/RFC test vectors.
- `rattle_tls` (`643 LOC`): Async `TlsStream<S>` implementing `rattle_async_core::traits::{AsyncRead, AsyncWrite}` via safe `Pin<Box<S>>`, `TlsConnector`, and `TlsAcceptor`.
- Live bidirectional OpenSSL 4.1.0 TLS 1.3 interoperability harness (`scripts/test_openssl_interop.sh`), 64-session async TLS 1.3 test, and deterministic `SimCluster` MitM ciphertext-tampering chaos suite.
- GitHub Pages documentation site (`site/`), `maraca.dev` verified seed manifests, `rattlebell.json`, `snekpm.toml`, `Rattle.toml`, and Bazel skeletons.
