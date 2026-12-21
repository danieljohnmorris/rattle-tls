# rattle-tls

A pure-Rattle TLS 1.3 (RFC 8446) library with WebPKI X.509 certificate verification, built on [rattle-async](https://github.com/danieljohnmorris/rattle-async).

At a high level, `rattle-tls` provides:

- Full TLS 1.3 client and server handshakes with zero C code, zero OpenSSL bindings, and zero `unsafe` pinning.
- All three standard TLS 1.3 cipher suites (`AES-128-GCM-SHA256`, `AES-256-GCM-SHA384`, `ChaCha20-Poly1305-SHA256`), X25519 and P-256 ECDHE with `HelloRetryRequest`, ALPN, `KeyUpdate`, 1-RTT PSK resumption, and mutual TLS.
- Fail-closed defaults: `ClientConfig::new` loads OS root certificates and draws fresh per-handshake OS CSPRNG entropy (`getrandom`).
- Three `#![total]` AnTT kernels (`0 axioms`, `0 holes`) proving handshake ordering, nonce-wrap prevention, X.509 chain rules, HRR limits, mTLS gating, and PSK constraints.

[![CI](https://github.com/danieljohnmorris/rattle-tls/actions/workflows/ci.yml/badge.svg)](https://github.com/danieljohnmorris/rattle-tls/actions/workflows/ci.yml)
[![maraca.dev](https://img.shields.io/badge/maraca.dev-0.4.0-0f766e)](https://maraca.dev)
[![Docs](https://img.shields.io/badge/docs-rattle--tls-0f766e)](https://danieljohnmorris.github.io/rattle-tls/)
[![License](https://img.shields.io/badge/license-Apache--2.0-555)](LICENSE)

[Website](https://danieljohnmorris.github.io/rattle-tls/) |
[Guide](https://danieljohnmorris.github.io/rattle-tls/guide.html) |
[Formal Proofs](docs/proofs.md) |
[Comparisons](docs/comparisons.md) |
[Security Audit](docs/security-audit-deepseek.md) |
[Security Policy](SECURITY.md)

## Overview

`rattle-tls` implements RFC 8446 TLS 1.3 and RFC 5280 WebPKI certificate chain verification in 11 small Rattle crates (`<= 1,000 LOC` each). All symmetric and curve primitives are written in pure Rattle and checked in compiled ARM64 disassembly for zero secret-dependent branches across `arm64-macos` and `aarch64-linux`.

`rattle-tls` has **not** undergone an independent third-party human cryptographic audit. See [SECURITY.md](SECURITY.md) for what is formally proved, what is checked by disassembly and interop tests, and what remains in the trusted computing base.

## Example

Add `rattle_tls` via [maraca.dev](https://maraca.dev):

```sh
maraca add rattle_tls
```

Connect to a public HTTPS host with system root certificate verification:

```rust
use rattle_async::io::{read, write_all};
use rattle_async::LocalRuntime;
use rattle_tls::{ClientConfig, TlsConnector};

#[partial]
#[unconfined]
fn main() -> u8 {
    let Ok(rt) = LocalRuntime::new() else { return 1; };
    rt.block_on_with(|h| async move {
        let Ok(tcp) = h.tcp_connect_host("api.github.com", 443).await else { return 1; };
        let Ok(cfg) = ClientConfig::new("api.github.com") else { return 1; };
        let pin mut tls = match TlsConnector::new(cfg.with_alpn_http11()).connect(tcp).await {
            Ok(s) => s,
            Err(_) => return 1,
        };

        let req = b"GET /zen HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: rattle-tls\r\nConnection: close\r\n\r\n";
        if write_all(&pin mut tls, req).await.is_err() { return 1; }
        let mut buf = [0u8; 4096];
        if let Ok(n) = read(&pin mut tls, &mut buf).await {
            println!("{}", core::str::from_utf8(&buf[..n]).unwrap_or(""));
        }
        0
    })
}
```

More examples (`https_get`, `tls_interop`) live in [`examples/`](examples/).

## Crates

The workspace is split into 11 stock-Rattle crates (`<= 1,000 LOC` each), all published to `maraca.dev`:

- `rattle_tls_core`: `#![total]` AnTT-proved RFC 8446 state machines, nonce guards, ALPN/cipher selection, HRR, mTLS, and PSK laws.
- `rattle_tls_wire`: Zero-`unsafe` TLS 1.3 handshake and record wire codec.
- `rattle_tls_aes`: Branchless FIPS 197 AES-128 / AES-256 and NIST SP 800-38D GCM (`0x1301`, `0x1302`).
- `rattle_tls_crypto`, `rattle_tls_kdf`: SHA-256/384/512, HMAC, HKDF-SHA256/384 TLS 1.3 key schedules, ChaCha20-Poly1305 (`0x1303`), X25519, Ed25519.
- `rattle_tls_p256`: Branchless fixed-width `[u32; 8]` P-256 Montgomery ECDHE (`0x0017`) and RFC 6979 ECDSA signing.
- `rattle_tls_sig`, `rattle_tls_x509`: ECDSA P-256/P-384 and RSA-PKCS#1/PSS verification, DER/PEM parsing, RFC 6125 wildcards, `KeyUsage`/`EKU`, OS root store.
- `rattle_tls_record`, `rattle_tls_handshake`, `rattle_tls`: AEAD record framing, client/server handshakes, and async `TlsStream<S>` (`AsyncRead` + `AsyncWrite`).

## Verification and testing

- Formal proofs: 3 `#![total]` AnTT kernels (`verify_tls_core.rt`, `verify_x509.rt`, `verify_tls_advanced.rt`), `9/9` target verdicts (`0 axioms`, `0 holes`), `19/19` negative invariant mutations rejected. See [docs/proofs.md](docs/proofs.md).
- Disassembly checks: `scripts/check_ct_asm.py` checks 13 constant-time primitives for zero secret-dependent conditional branches in compiled `-O3` ARM64 binaries (`arm64-macos` and `aarch64-linux`).
- Interoperability and KATs: Offline NIST SP 800-38D, RFC, and Wycheproof edge-case vectors (`tests/test_wycheproof_kats.rt`); 11 live OpenSSL 4.1.0 wire interop scenarios (`scripts/test_openssl_interop.sh`); and live public HTTPS tests against `example.com`, `api.github.com`, and `maraca.dev`.
- Adversarial review: Multi-round AI-assisted red-team audit with every confirmed issue fixed and regression-tested. See [docs/security-audit-deepseek.md](docs/security-audit-deepseek.md).

## Contributing

Contributions, interop reports, and proof-gap issues are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for workspace guardrails and verification commands.

## License

This project is licensed under the [Apache-2.0 License](LICENSE).
