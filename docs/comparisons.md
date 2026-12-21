# Comparisons

This page compares `rattle-tls` against other TLS and transport cryptography libraries in the Rattle ecosystem and against Rust's `rustls`.

## Rattle ecosystem

| Library | Language / deps | Protocol | Cipher suites | X.509 / WebPKI | AnTT proofs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `rattle-tls` `0.5.0` | Pure Rattle, zero C, zero `unsafe` | TLS 1.3 (RFC 8446), ALPN, HRR, `KeyUpdate`, 1-RTT PSK, mTLS, `X25519MLKEM768` (FIPS 203), async + sync APIs | `0x1301` (AES-128-GCM), `0x1302` (AES-256-GCM), `0x1303` (ChaCha20-Poly1305) | Full DER/PEM chain verify, OS root store, RFC 6125 wildcards, `KeyUsage`/`EKU`, pluggable `ServerCertVerifier` | 3 `#![total]` kernels, 9/9 target verdicts, 19 negative mutations |
| `apenugon/tls13` | Pure Rattle (sync) | TLS 1.3 client | Subset of TLS 1.3 suites | Basic verification | None published |
| `openssl-rattle` | C FFI bindings to OpenSSL | TLS 1.2 / 1.3 via libcrypto/libssl | All OpenSSL suites | OpenSSL X.509 | Foreign FFI boundary |
| `rattle_noise` | Pure Rattle | Noise protocol (not TLS) | Noise AEAD patterns | None (raw static keys) | Partial |
| `rattle_p384` | Pure Rattle | P-384 elliptic curve primitive only | N/A | N/A | Primitive-level |

## Comparison with `rustls` (Rust)

`rustls` is the mature, independently audited Rust TLS implementation. `rattle-tls` borrows its fail-closed defaults and strict separation between protocol logic and transport I/O, while using Rattle's native `pin` fields and AnTT prover.

| Dimension | `rattle-tls` `0.5.0` | `rustls` |
| :--- | :--- | :--- |
| Implementation language | Pure Rattle (no C, no assembly) | Rust + `aws-lc-rs` or `ring` (C/assembly crypto) |
| TLS 1.3 suites (`0x1301`/`0x1302`/`0x1303`) | Supported | Supported (plus TLS 1.2) |
| Key exchange groups | X25519, P-256 (`HelloRetryRequest`), `X25519MLKEM768` (`0x11ec`) | X25519, P-256, P-384, `X25519MLKEM768` |
| Pluggable providers & verifiers | `CryptoProvider`, `ServerCertVerifier` (`WebPkiServerVerifier`, `PinnedCertVerifier`) | `CryptoProvider`, `ServerCertVerifier` |
| Server signing | Ed25519, ECDSA P-256 (RFC 6979) | RSA, ECDSA P-256/P-384, Ed25519 |
| Sync and async transports | `rattle_tls::sync::TlsStream` (blocking) and `rattle_tls::TlsStream<S>` (`rattle-async`) | Sync core + `tokio-rustls` / `futures-rustls` |
| Mutual TLS and 1-RTT PSK | Supported | Supported (plus 0-RTT early data) |
| Formal protocol proofs | Machine-checked AnTT kernels (`0 axioms`, `0 holes`) | Extensive testing and fuzzing (no built-in prover) |
| Crypto performance | Pure Rattle (no AES-NI / ARMv8 Crypto extensions) | Hardware-accelerated AES-NI / ARMv8 Crypto / AVX2 |
| Security audit status | AI-assisted red-team audit + disassembly checks (no independent human audit yet) | Multiple independent third-party human audits |

Use `rattle-tls` when you are building in Rattle and want a zero-C TLS 1.3 stack with machine-checked protocol invariants. Do not treat `rattle-tls` as a drop-in replacement for an independently audited, hardware-accelerated library like `rustls` in high-security production deployments until it receives an independent cryptographic review.
