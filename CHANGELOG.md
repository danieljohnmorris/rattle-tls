# Changelog

All notable changes to `rattle-tls` are documented in this file.

## [Unreleased]

### Security
- The client now fails closed: a `CertificateVerify` scheme other than Ed25519 aborts the handshake with `handshake_failure`; a bad Ed25519 key or signature aborts with `decrypt_error` (was `handshake_failure`, and unsupported schemes were silently accepted).
- `signature_algorithms` advertises only Ed25519 by default (ECDSA P-256 and RSA-PSS were advertised but never verified).
- `extract_ed25519_spki_pubkey` parses the certificate DER down to the `SubjectPublicKeyInfo` instead of searching for a byte pattern; malformed input and other key algorithms are rejected.
- README and SECURITY.md state that server authentication (X.509 chain, hostname, ECDSA/RSA) is not implemented yet.

### Added
- `ClientConfig::dangerous_accept_any_server_certificate()`: explicit, off-by-default, testing-only opt-in (replaces the `verify_ed25519_sig` field). `tls_interop client` takes a `dangerous` argument.
- `encode_client_hello_sigs` (`rattle_tls_core`), `tests/test_tls_fail_closed.rt`, SPKI parser negative tests, and ECDSA/RSA fail-closed cases in `scripts/test_openssl_interop.sh`.

## [0.2.0] - 2026-12-20

### Added
- `rattle_tls_aes` (`231 LOC`): Pure-Rattle, zero-C FIPS 197 AES-128 block cipher + NIST SP 800-38D AES-128-GCM AEAD (`TLS_AES_128_GCM_SHA256 = 0x1301`) verified byte-for-byte against NIST SP 800-38D Test Cases 1–4.
- RFC 7301 ALPN (`0x0010`) negotiation (`"h2"` / `"http/1.1"`) in `ClientHello` & `EncryptedExtensions`, exposed via `TlsStream::negotiated_alpn()` and `negotiated_cipher()`.
- Two new `#![total]` AnTT-proved laws (`select_cipher_suite`, `select_alpn_protocol`) -> **8/8 proved invariants**, **24/24 negative mutations rejected** across all 3 targets (`0 axioms`, `0 holes`).
- Kernel OS CSPRNG (`os_random_32()`, `ClientConfig::with_os_random()`, `ServerConfig::self_signed_os_random()`) via `std::os::linux::getrandom`, keeping deterministic seeds for `SimCluster`.
- Live 4/4 bidirectional OpenSSL 4.1.0 wire interop across both `TLS_AES_128_GCM_SHA256` (+ ALPN `h2`) and `TLS_CHACHA20_POLY1305_SHA256`.

## [0.1.0] - 2026-12-20

### Added
- `rattle_tls_core` (`568 LOC`): `#![total]` AnTT-proved RFC 8446 client/server handshake FSM, 64-bit AEAD nonce-reuse guard, strict record bounds (`<= 16,384` plaintext / `<= 16,640` ciphertext), TLS 1.2 downgrade rejection, fatal-alert teardown, and zero-`unsafe` wire codec (`0 axioms`, `0 holes`, `6` negative mutations × `3` targets = `18/18` rejected).
- `rattle_tls_crypto` (`998 LOC`): Pure-Rattle, zero-C, zero-`unsafe` SHA-256, HMAC-SHA256, HKDF-SHA256 & TLS 1.3 key schedule, ChaCha20-Poly1305 (`0x1303`), X25519, SHA-512, Ed25519, and DER X.509 verified against official NIST/RFC test vectors.
- `rattle_tls` (`643 LOC`): Async `TlsStream<S>` implementing `rattle_async_core::traits::{AsyncRead, AsyncWrite}` via safe `Pin<Box<S>>`, `TlsConnector`, and `TlsAcceptor`.
- Live bidirectional OpenSSL 4.1.0 TLS 1.3 interoperability harness (`scripts/test_openssl_interop.sh`), 64-session async TLS 1.3 test, and deterministic `SimCluster` MitM ciphertext-tampering chaos suite.
- GitHub Pages documentation site (`site/`), `maraca.dev` verified seed manifests, `rattlebell.json`, `snekpm.toml`, `Rattle.toml`, and Bazel skeletons.
