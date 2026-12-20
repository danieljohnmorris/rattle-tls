<p align="center">
  <img src="docs/assets/banner.svg" alt="rattle-tls v0.3.0 — Pure-Rattle, AnTT-verified TLS 1.3 (RFC 8446) & WebPKI" width="100%">
</p>

<p align="center">
  <a href="https://danieljohnmorris.github.io/rattle-tls/"><img src="https://img.shields.io/badge/docs-rattle--tls-C25120?style=flat-square" alt="Documentation"></a>
  <a href="https://github.com/danieljohnmorris/rattle-tls/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/release-v0.3.0-1B6B4A?style=flat-square" alt="Release v0.3.0"></a>
  <a href="https://maraca.dev"><img src="https://img.shields.io/badge/maraca.dev-VERIFIED%3A%20yes-1B6B4A?style=flat-square" alt="maraca.dev VERIFIED: yes"></a>
  <img src="https://img.shields.io/badge/AnTT%202%20kernels-6%2F6%20verdicts%20%C2%B7%200%20axioms%20%C2%B7%2013%20neg%20tests-15181C?style=flat-square" alt="AnTT 0 axioms 0 holes">
  <img src="https://img.shields.io/badge/Public%20HTTPS-example.com%20%C2%B7%20github%20%C2%B7%20maraca.dev-1B6B4A?style=flat-square" alt="Live Public Internet HTTPS">
  <img src="https://img.shields.io/badge/C%20%2F%20unsafe-0%20lines-15181C?style=flat-square" alt="Zero C zero unsafe">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-555?style=flat-square" alt="Apache-2.0"></a>
</p>

# `rattle-tls`

**Pure-Rattle, zero-C, zero-`unsafe`, AnTT-verified TLS 1.3 (RFC 8446) and WebPKI X.509 verifier built on [`rattle-async`](https://github.com/danieljohnmorris/rattle-async) — connecting to real public HTTPS servers (`example.com`, `api.github.com`, `maraca.dev`) and passing 4/4 bidirectional OpenSSL 4.1.0 wire interop.**

Every TLS 1.3 handshake state transition, AEAD 64-bit sequence counter (forbidding nonce reuse), cipher/ALPN negotiation, record length bound (`<= 16,384` plaintext / `<= 16,640` ciphertext), X.509 chain depth & CA constraint, certificate validity window, RFC 6125 wildcard hostname rule, and RFC 8446 §7.2 `KeyUpdate` epoch reset is formally proved in Rattle's native proof assistant (**AnTT**) with **`0 axioms`, `0 holes`**, across `arm64-macos`, `aarch64-linux` (`FROM scratch`, `0` ARMv8.1 LSE opcodes), and `x86_64-linux`.

---

## Install (`maraca.dev`)

```sh
maraca add rattle_tls        # Full async TLS 1.3 + WebPKI X.509 + OS Root CAs + ALPN h2 + OS CSPRNG
maraca add rattle_tls_core   # Zero-dep AnTT-proved RFC 8446 / RFC 7301 FSM + wire codec
maraca add rattle_tls_aes    # Pure-Rattle constant-time FIPS 197 AES-128 + NIST SP 800-38D GCM (0x1301)
maraca add rattle_tls_crypto # Pure-Rattle SHA-256/384/512, HKDF, ChaCha20-Poly1305, X25519, Ed25519
maraca add rattle_tls_sig    # Pure-Rattle ECDSA P-256/P-384 & RSA-PKCS#1/RSA-PSS (2048/4096-bit)
maraca add rattle_tls_x509   # Pure-Rattle AnTT-proved X.509 v3 DER/PEM parser, chain verifier & OS Root CA store
```

Also packaged for `shedpkg.dev` (`Shed.toml`), `rattlebell` (`rattlebell.json`), `snekpm` (`snekpm.toml`), `crotalus` (`Rattle.toml`), and Bazel (`MODULE.bazel` + `crates/*/BUILD.bazel`).

---

## Quickstart — Verified Public Internet HTTPS (Zero C)

```rust
use rattle_async::io::{read, write_all};
use rattle_async::LocalRuntime;
use rattle_tls::{ClientConfig, TlsConnector};

#[partial]
#[unconfined]
fn main() {
    let rt = LocalRuntime::new().expect("runtime");
    rt.block_on_with(|h| async move {
        // 1. Resolve DNS + connect non-blocking TCP via rattle-async v0.6.0
        let tcp = h.tcp_connect_host("api.github.com", 443).await.expect("connect");

        // 2. Load OS Root CA bundle (/etc/ssl/cert.pem or /etc/ssl/certs/ca-certificates.crt)
        //    + OS CSPRNG + full X.509 chain, validity window & RFC 6125 SAN verification
        let cfg = ClientConfig::with_system_roots("api.github.com").expect("roots").with_alpn_http11();
        let pin mut tls = TlsConnector::new(cfg).connect(tcp).await.expect("TLS 1.3 + X.509");

        write_all(&pin mut tls, b"GET /zen HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: rattle-tls\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 4096];
        let n = read(&pin mut tls, &mut buf).await.unwrap();
        println!("{}", core::str::from_utf8(&buf[..n]).unwrap_or(""));
    });
}
```

---

## Architecture (`6` Crates, `4,817` Total LOC, Every Crate `<= 1,000 LOC`)

| Crate | LOC | Dependencies | Role |
|---|---:|---|---|
| [`crates/core`](crates/core) (`rattle_tls_core`) | 827 | **Zero** | `#![total]` AnTT-proved RFC 8446 client/server FSM, RFC 7301 ALPN + dual-cipher selector, AEAD nonce-reuse guard, multi-cert & `KeyUpdate` wire codec (`8` neg mutations rejected) |
| [`crates/aes`](crates/aes) (`rattle_tls_aes`) | 255 | **Zero** | Constant-time algebraic GF(2^8) FIPS 197 AES-128 + NIST SP 800-38D AES-128-GCM (`0x1301`) with constant-time tag verify |
| [`crates/crypto`](crates/crypto) (`rattle_tls_crypto`) | 999 | **Zero** | Pure-Rattle SHA-256/SHA-384/SHA-512, HMAC-SHA256, HKDF & TLS 1.3 key schedule + `KeyUpdate` traffic secrets, ChaCha20-Poly1305 (`0x1303`), X25519, Ed25519 |
| [`crates/sig`](crates/sig) (`rattle_tls_sig`) | 874 | `rattle_tls_crypto` | Word-level CIOS Montgomery `BigUint`, FIPS 186-4 ECDSA P-256 (`0x0403`) & P-384 (`0x0503`), RFC 8017 RSA-PKCS#1 v1.5 & RSA-PSS (SHA-256/SHA-384, 2048/4096-bit) |
| [`crates/x509`](crates/x509) (`rattle_tls_x509`) | 876 | `core`, `crypto`, `sig` | `#![total]` AnTT-proved X.509 v3 DER/PEM parser, RFC 6125 wildcard matcher, WebPKI chain verifier, PKCS#8 Ed25519 loader & OS `RootCertStore` (`5` neg mutations rejected) |
| [`crates/tls`](crates/tls) (`rattle_tls`) | 986 | `rattle_async_core`, `core`, `aes`, `crypto`, `sig`, `x509` | `TlsStream<S>` (`AsyncRead` + `AsyncWrite` via safe `Pin<Box<S>>`), `TlsConnector`, `TlsAcceptor`, `NewSessionTicket` + `KeyUpdate` handling, secret zeroization on `Drop` |

---

## Formal Proofs & Negative Mutation Testing (`0 axioms`, `0 holes`)

Two `#![total]` AnTT verification kernels ([`verify_tls_core.rt`](crates/core/tests/verify_tls_core.rt) and [`verify_x509.rt`](crates/x509/tests/verify_x509.rt)) pass `rattle theorem` + `rattle verdict` across all 3 targets (`6/6` verdicts, `0 axioms`, `0 holes`, `2/2` `FROM scratch` Docker PASS, `0` ARMv8.1 LSE opcodes), guarded by **13 unique automated negative mutation tests**:

| Kernel | Mutation Test | Bug Injected | AnTT Verdict |
|---|---|---|---|
| `verify_tls_core.rt` | `plaintext-before-finished` | Allow application plaintext in `C_WAIT_FINISHED` | **REJECTED** (0 binary) |
| `verify_tls_core.rt` | `nonce-reuse-wrap` | Wrap AEAD 64-bit sequence counter at `u64::MAX` back to `0` | **REJECTED** (0 binary) |
| `verify_tls_core.rt` | `record-len-overflow` | Accept TLS plaintext record `> 16,384` bytes | **REJECTED** (0 binary) |
| `verify_tls_core.rt` | `skip-server-finished` | Jump directly from `C_WAIT_CV` to `C_CONNECTED` | **REJECTED** (0 binary) |
| `verify_tls_core.rt` | `downgrade-tls12-accepted` | Accept `ServerHello` with `supported_versions = 0x0303` | **REJECTED** (0 binary) |
| `verify_tls_core.rt` | `alert-ignored` | Keep connection open instead of transitioning to `C_CLOSED` on fatal alert | **REJECTED** (0 binary) |
| `verify_tls_core.rt` | `unoffered-cipher-selected` | Select `0x1301` when client did not offer it | **REJECTED** (0 binary) |
| `verify_tls_core.rt` | `unoffered-alpn-selected` | Select ALPN `h2` when client did not offer it | **REJECTED** (0 binary) |
| `verify_x509.rt` | `x509-chain-depth-zero` | Accept empty (`depth == 0`) certificate chain | **REJECTED** (0 binary) |
| `verify_x509.rt` | `x509-expired-accepted` | Ignore `not_after` expiry check in validity window | **REJECTED** (0 binary) |
| `verify_x509.rt` | `x509-non-ca-intermediate` | Allow intermediate cert with `BasicConstraints CA=false` | **REJECTED** (0 binary) |
| `verify_x509.rt` | `x509-tld-wildcard-allowed` | Allow 2-label TLD wildcard (`*.com`) | **REJECTED** (0 binary) |
| `verify_x509.rt` | `tls-keyupdate-seq-not-reset` | Fail to reset record sequence to `0` on `KeyUpdate` | **REJECTED** (0 binary) |

---

## Verified Gates (Real Command Output — `v0.3.0`)

| Gate | Target / Command | Measured Result |
|---|---|---|
| **Live Public Internet HTTPS (macOS)** | `build/https_get-arm64-macos --test-suite` (`/etc/ssl/cert.pem`, 128 roots) | **`example.com` (`200 OK`, RSA-2048 root), `api.github.com/zen` (`200 OK`, `*.github.com` + P-384 root), `maraca.dev` (`200 OK`, P-384 leaf + RSA-4096 root)** + **3/3 WebPKI negative attacks rejected** (`HostnameMismatch`, `ExpiredOrNotYetValid`, `UnknownIssuer`) |
| **Live Public Internet HTTPS (Linux arm64)** | `alpine:3.20` Docker `build/https_get-aarch64-linux --test-suite` (`0` LSE) | **3/3 live public hosts `200 OK` + 3/3 negative WebPKI attacks rejected** using Linux `/etc/ssl/certs/ca-certificates.crt` |
| **AnTT Proofs + Negative Mutations** | `python3 scripts/prove.py --suite all --negative` (3 targets) | **`6/6` verdicts PASS (`0 axioms`, `0 holes`), `13/13` unique mutations rejected, `2/2` `FROM scratch` Docker PASS** |
| **Live OpenSSL 4.1.0 Interop** | `bash scripts/test_openssl_interop.sh` | **4/4 PASS** (both directions × both `TLS_AES_128_GCM_SHA256` + ALPN `h2` and `TLS_CHACHA20_POLY1305_SHA256`) |
| **NIST & RFC Crypto KATs** | `build/test_crypto_vectors-arm64-macos` + `build/test_sig_x509-arm64-macos` | **9/9 PASS** (SHA-256, SHA-384, HKDF, RFC 8448, X25519, ChaCha20-Poly1305, AES-128-GCM TC1–4, Ed25519, CIOS Montgomery, RFC 6125 wildcards, 128 OS roots) |
| **Static-PIE + `0` LSE + `codesign`** | `check_aarch64_elf.py` + `codesign -v -v` | **`0 PT_INTERP`, `0` ARMv8.1 LSE opcodes** (Pi Zero 2 W safe), macOS `codesign` valid |

---

## Companion Flagship Library

| Project | Role | Docs |
|---|---|---|
| [`rattle-async`](https://github.com/danieljohnmorris/rattle-async) | 6-mode, inline-reactor, lock-free AnTT-verified async runtime + async RFC 1035 DNS | [danieljohnmorris.github.io/rattle-async](https://danieljohnmorris.github.io/rattle-async/) |
| **`rattle-tls`** | Pure-Rattle, zero-C, AnTT-verified TLS 1.3 (RFC 8446) & WebPKI X.509 verifier | [danieljohnmorris.github.io/rattle-tls](https://danieljohnmorris.github.io/rattle-tls/) |

Licensed under [Apache-2.0](LICENSE).
