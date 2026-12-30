<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
    <img src="docs/assets/logo.svg" alt="rattle-tls" height="48">
  </picture>
</p>

<p align="center">
  A TLS 1.3 client and server library written in Rattle.
</p>

# Status

`rattle-tls` implements RFC 8446 TLS 1.3, [ordered X.509 chain checks](docs/x509.md) and hybrid post-quantum `X25519MLKEM768` (FIPS 203) in pure Rattle with zero C dependencies. It has **not** undergone an independent third-party human cryptographic audit; read [SECURITY.md](SECURITY.md) and the [Claims Table](docs/claims.md) before deciding whether it fits your threat model.

We maintain a [roadmap](ROADMAP.md) for upcoming work and a [benchmarking guide](BENCHMARKING.md) for measuring handshake and record throughput on your own hardware. If you would like to contribute, please read [CONTRIBUTING.md](CONTRIBUTING.md).

[![CI](https://github.com/danieljohnmorris/rattle-tls/actions/workflows/ci.yml/badge.svg)](https://github.com/danieljohnmorris/rattle-tls/actions/workflows/ci.yml)
[![rattle_tls_crypto proof](https://maraca.dev/badge/rattle_tls_crypto.svg)](https://maraca.dev/#/seeds/rattle_tls_crypto)
[![rattle_tls_crypto score](https://maraca.dev/badge/rattle_tls_crypto.svg?metric=score)](https://maraca.dev/#/seeds/rattle_tls_crypto)
[![rattle_tls proof](https://maraca.dev/badge/rattle_tls.svg)](https://maraca.dev/#/seeds/rattle_tls)
[![rattle_tls score](https://maraca.dev/badge/rattle_tls.svg?metric=score)](https://maraca.dev/#/seeds/rattle_tls)
[![Docs](https://img.shields.io/badge/docs-rattle--tls-0f766e)](https://danieljohnmorris.github.io/rattle-tls/)
[![License](https://img.shields.io/badge/license-Apache--2.0-555)](LICENSE)

[Website](https://danieljohnmorris.github.io/rattle-tls/) |
[Manual](https://danieljohnmorris.github.io/rattle-tls/manual/index.html) |
[API Reference](https://danieljohnmorris.github.io/rattle-tls/api.html) |
[Claims Table](docs/claims.md) |
[Security Policy](SECURITY.md)

[Production SHA-256 verification](docs/proofs.md#production-sha-256) checks the
actual library against a functional model. [X25519 verification](docs/proofs.md#production-x25519)
checks returned bytes against a fixed-width model, without a termination or
field-equivalence claim. [Reproduce both on Linux](CONTRIBUTING.md#production-sha-256).

# Approach

`rattle-tls` aims to make safe TLS 1.3 defaults require no configuration, and to refuse obsolete protocol versions and unverified connections unless the caller explicitly opts out.

- **TLS 1.3 only**: SSL, TLS 1.0, TLS 1.1, TLS 1.2, CBC modes, and RSA key transport are not implemented.
- **Fail-closed defaults**: `ClientConfig::new` loads OS root certificates and draws fresh per-handshake entropy from `getrandom`. Disabling certificate verification requires calling `ClientConfig::dangerous_skip_cert_verification`.
- **Hybrid post-quantum key exchange**: clients advertise `X25519MLKEM768` (`0x11ec`) alongside an `X25519` fallback share so post-quantum peers (such as Cloudflare and OpenSSL 4.1) negotiate `X25519MLKEM768` in 1-RTT while classical peers negotiate `X25519` without a retry. `secp256r1` (`HelloRetryRequest`) is also supported.
- **Pluggable policy**: `CryptoProvider` selects cipher and group policy (`default_provider`, `classical_provider`, `aes_gcm_only_provider`), and `ServerCertVerifier` lets callers swap in custom trust verifiers such as `PinnedCertVerifier`.
- **Async and sync APIs**: works over any `rattle_async` stream (`TlsStream<S>`) and over plain blocking sockets (`rattle_tls::sync::TlsStream`) with no async runtime required.

# Examples

Already have a TLS stack? The [standalone hybrid key share example](examples/hybrid_share/README.md)
uses just ML-KEM and crypto. It explains the 0.5.0 application policy refusal
and how to try the unreleased contracts.

To verify an ECDSA or RSA signature without the TLS stack, use [rattle_tls_sig](docs/sig.md). The [P-384 example](examples/sig/src/main.rt) takes a public key, the original message and a DER signature.

To parse certificates or verify a server or client chain with your own roots, use [rattle_tls_x509](docs/x509.md). The [offline example](examples/x509/src/main.rt) checks a P-384 chain and DNS name. It needs neither TLS nor `rattle_async`. Maraca's default `used_functional` policy refuses the example; the guide explains why.

## Registry compatibility

Installation is separate from permission to run. With Maraca 0.1.3, public Rattle 0.1.0 and default `used_functional`, these are the results for **specific calls**, not whole-package certifications. Source means this checkout, not a published update.

| Direct call | Published 0.5.0 | Source |
| --- | --- | --- |
| `core::select_alpn_protocol` | Runs | Runs |
| `crypto::sha256`, `crypto::x25519_public_key`, `crypto::x25519_checked`, the three [hybrid operations](examples/hybrid_share/README.md) | E2001 | Run |
| `sig::ecdsa_p384_verify`, `x509::decode_pem_blocks` | E2001 | E2001 |
| `aes::aes128_gcm_seal`, `kdf::make_record_nonce`, `p256::p256_generator` | E2001 | E2001 |
| `wire::decode_certificate_request`, `record::alpn_name`, `handshake::run_client_handshake`, `rattle_tls::connect_with_config` | E2001 | E2001 |

Names before `::` abbreviate `rattle_tls_<crate>` except for the facade `rattle_tls`. E2001 stops execution before compilation. Keep policy intact. Run `maraca audit --frozen --json` after adding your calls and check that the functions appear in `called_fns`. An empty inventory is inconclusive, especially for methods.

Add `rattle_tls` from [maraca.dev](https://maraca.dev). The following snippets illustrate the API; installation alone does not establish that the examples will run under default policy.

```sh
maraca add rattle_tls
```

### Synchronous HTTPS client (no async runtime)

With Maraca 0.1.3 and `rattle_tls` 0.5.0, the sync example builds, but
the audit lists no calls for these methods. A passing audit with an empty
inventory does not establish functional verification.

```rust
use rattle_tls::sync::TlsStream;

#[partial]
#[unconfined]
fn main() -> u8 {
    let Ok(mut tls) = TlsStream::connect("api.github.com", 443) else { return 1; };
    let req = b"GET /zen HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: rattle-tls\r\nConnection: close\r\n\r\n";
    if tls.write_all(req).is_err() { return 1; }
    let mut body = Vec::new();
    let _ = tls.read_to_end(&mut body);
    println!("{}", core::str::from_utf8(body.as_slice()).unwrap_or(""));
    0
}
```

### Asynchronous HTTPS client (`rattle-async`)

Add the runtime **before** copying this example into the application.
`rattle_tls` brings in `rattle_async_core`, not the `run_local` runtime.

```sh
maraca add rattle_async@0.8.0
```

With both dependencies installed, Maraca 0.1.3 still refuses
`rattle_tls::connect_stream` from 0.5.0 under `used_functional` (E2001).
This is an API illustration, not a runnable registry example.

```rust
use rattle_async::run_local;
use rattle_tls::connect_stream;

#[partial]
#[unconfined]
fn main() -> u8 {
    let res = run_local(|h| async move {
        let tcp = h.tcp_connect_str("example.com:443").await.ok()?;
        let mut tls = connect_stream(tcp, "example.com").await.ok()?;
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        tls.write_all(req).await.ok()?;
        let mut buf = [0u8; 4096];
        let n = tls.read(&mut buf).await.ok()?;
        println!("{}", core::str::from_utf8(&buf[..n]).unwrap_or(""));
        Some(())
    });
    if matches!(res, Ok(Some(()))) { 0 } else { 1 }
}
```

### Command-line tools

Runnable client and server binaries live in [`examples/tls_client`](examples/tls_client/src/main.rt) and [`examples/tls_server`](examples/tls_server/src/main.rt):

```sh
# Connect to a public HTTPS host and print negotiated cipher, group, and response
./build/tls_client-arm64-macos example.com 443 --path /
# connected (async): cipher=TLS_AES_128_GCM_SHA256 group=X25519MLKEM768 alpn=http/1.1

# Run a local TLS 1.3 server with a PEM certificate and optional client CA (mTLS)
./build/tls_server-arm64-macos --listen 127.0.0.1:8443 --cert cert.pem --key key.pem
```

# Verification boundary

The table links to standalone AnTT kernels (`0 axioms`, `0 holes`). [Production contract checks](docs/proofs.md) run separately. Neither check establishes the correctness of the full TLS stack.

| Invariant | Bug class prevented | Proof |
| :--- | :--- | :--- |
| TLS 1.3 transition constraints (`0x0304` only) | Application plaintext before `Finished`, TLS 1.2 downgrade, second HRR loop | [`verify_tls_core.rt`](crates/core/tests/verify_tls_core.rt), [`verify_tls_advanced.rt`](crates/core/tests/verify_tls_advanced.rt) |
| Monotonic 64-bit record sequence numbers & bounds | AEAD nonce reuse on wraparound, oversized plaintext/ciphertext records | [`verify_tls_core.rt`](crates/core/tests/verify_tls_core.rt) |
| X.509 CA, validity, `KeyUsage`/`EKU`, and RFC 6125 wildcards | TLD wildcards (`*.com`), non-CA intermediates, missing `clientAuth`/`keyCertSign` | [`verify_x509.rt`](crates/x509/tests/verify_x509.rt), [`verify_tls_advanced.rt`](crates/core/tests/verify_tls_advanced.rt) |

Every claim is categorized in [docs/claims.md](docs/claims.md):

- **Proved in the kernels**: selected handshake transitions, nonce monotonicity, record length bounds, ALPN and two-suite cipher selection, at-most-once `HelloRetryRequest`, mTLS gating, PSK constraints and X.509 policy.
- **Checked in ARM64 disassembly**: a [branch-pattern check](docs/proofs.md#disassembly-constant-time-verification) for 14 selected helpers on `arm64-macos` and `aarch64-linux`. It does not prove constant-time execution.
- **Tested**: offline NIST SP 800-38D, FIPS 202/203, RFC, and Wycheproof KAT suites; 13 live OpenSSL 4.1.0 bidirectional interop scenarios (classical and `X25519MLKEM768`); and live public HTTPS tests against `example.com`, `api.github.com`, and `maraca.dev`.
- **Assumed (TCB)**: OS `getrandom` entropy, OS root trust stores, kernel sockets, Rattle compiler codegen, and hardware microarchitecture.

# Contributing and license

Bug reports, interoperability reports, and proof-gap issues are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md).

Licensed under the [Apache-2.0 License](LICENSE).
