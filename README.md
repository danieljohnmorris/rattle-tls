<p align="center">
  <img src="docs/assets/banner.svg" alt="rattle-tls — Pure-Rattle, AnTT-verified TLS 1.3 (RFC 8446)" width="100%">
</p>

<p align="center">
  <a href="https://danieljohnmorris.github.io/rattle-tls/"><img src="https://img.shields.io/badge/docs-rattle--tls-C25120?style=flat-square" alt="Documentation"></a>
  <a href="https://maraca.dev"><img src="https://img.shields.io/badge/maraca.dev-VERIFIED%3A%20yes-1B6B4A?style=flat-square" alt="maraca.dev VERIFIED: yes"></a>
  <img src="https://img.shields.io/badge/AnTT-0%20axioms%20%C2%B7%200%20holes-15181C?style=flat-square" alt="AnTT 0 axioms 0 holes">
  <img src="https://img.shields.io/badge/OpenSSL%204.1.0-bidirectional%20interop-1B6B4A?style=flat-square" alt="OpenSSL 4.1.0 bidirectional interop">
  <img src="https://img.shields.io/badge/C%20%2F%20unsafe-0%20lines-15181C?style=flat-square" alt="Zero C zero unsafe">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-555?style=flat-square" alt="Apache-2.0"></a>
</p>

# `rattle-tls`

**Pure-Rattle, zero-C, zero-`unsafe`, AnTT-verified TLS 1.3 (RFC 8446) built on [`rattle-async`](https://github.com/danieljohnmorris/rattle-async) — with live bidirectional OpenSSL 4.1.0 wire interoperability.**

Every state transition of the RFC 8446 handshake state machine, every 64-bit AEAD record sequence number update (forbidding nonce reuse), every record length guard (`<= 16,384` plaintext / `<= 16,640` ciphertext), and fatal-alert teardown is formally proved in Rattle's native proof assistant (**AnTT**) with **`0 axioms`, `0 holes`**, and verified across `arm64-macos`, `aarch64-linux` (`FROM scratch`, `0` ARMv8.1 LSE opcodes), and `x86_64-linux`.

> [!WARNING]
> **Server authentication is not implemented yet.** The client does not validate the X.509 chain, trust anchors, validity dates or hostname, and it cannot verify ECDSA or RSA signatures. The only `CertificateVerify` scheme it checks is Ed25519, and that proves possession of the key in the presented certificate, not that the certificate belongs to the server you meant to reach. Do not use `rattle-tls` against untrusted networks. By default the client advertises only Ed25519 and aborts the handshake (`handshake_failure` / `decrypt_error`) if the server signs with anything else. `ClientConfig::dangerous_accept_any_server_certificate()` turns that off for interop testing only. See [SECURITY.md](SECURITY.md).

---

## Install (`maraca.dev`)

```sh
maraca add rattle_tls        # Full async TLS 1.3 (AES-128-GCM + ChaCha20-Poly1305 + ALPN h2 + OS CSPRNG)
maraca add rattle_tls_core   # Zero-dep AnTT-proved RFC 8446 / RFC 7301 FSM + wire codec
maraca add rattle_tls_aes    # Pure-Rattle FIPS 197 AES-128 + NIST SP 800-38D AES-128-GCM (0x1301)
maraca add rattle_tls_crypto # Pure-Rattle SHA-256, HKDF, ChaCha20-Poly1305, X25519, Ed25519
```

Also packaged for `shedpkg.dev` (`Shed.toml`), `rattlebell` (`rattlebell.json`), `snekpm` (`snekpm.toml`), `crotalus` (`Rattle.toml`), and Bazel (`MODULE.bazel` + `crates/*/BUILD.bazel`).

---

## Quickstart

```rust
use rattle_async::io::{read_exact, write_all};
use rattle_async::net::SocketAddrV4;
use rattle_async::Runtime;
use rattle_tls::{ClientConfig, ServerConfig, TlsAcceptor, TlsConnector};

#[partial]
#[unconfined]
fn main() -> u8 {
    let rt = Runtime::new_current_thread();
    rt.block_on_with(|h| async move {
        let acceptor = TlsAcceptor::new(ServerConfig::self_signed([0x42u8; 32], "localhost", 1));
        let listener = h.tcp_bind(SocketAddrV4::new([127, 0, 0, 1], 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = h.spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut req = [0u8; 4];
            read_exact(&pin mut tls, &mut req).await.unwrap();
            write_all(&pin mut tls, b"PONG").await.unwrap();
        });

        let tcp = h.tcp_connect(addr).await.unwrap();
        let connector = TlsConnector::new(ClientConfig::new("localhost", 2));
        let mut tls = connector.connect(tcp).await.unwrap();
        write_all(&pin mut tls, b"PING").await.unwrap();
        let mut resp = [0u8; 4];
        read_exact(&pin mut tls, &mut resp).await.unwrap();
        let _ = srv.await;
    });
    0
}
```

---

## Architecture (`4` Crates, `2,803` Total LOC, Every Crate `<= 1,000 LOC`)

| Crate | LOC | Dependencies | Role |
|---|---:|---|---|
| [`crates/core`](crates/core) (`rattle_tls_core`) | 759 | **Zero** | `#![total]` AnTT-proved RFC 8446 client/server FSM, RFC 7301 ALPN + dual-cipher selector, AEAD nonce-reuse guard, record length bounds (`8` theorems, `24/24` neg mutations rejected) |
| [`crates/aes`](crates/aes) (`rattle_tls_aes`) | 231 | **Zero** | Pure-Rattle FIPS 197 AES-128 block cipher + NIST SP 800-38D AES-128-GCM (`0x1301`) with constant-time tag verify |
| [`crates/crypto`](crates/crypto) (`rattle_tls_crypto`) | 998 | **Zero** | Pure-Rattle SHA-256, HMAC-SHA256, HKDF & TLS 1.3 key schedule, ChaCha20-Poly1305 (`0x1303`), X25519, SHA-512, Ed25519, DER X.509 |
| [`crates/tls`](crates/tls) (`rattle_tls`) | 815 | `rattle_async_core`, `rattle_tls_core`, `rattle_tls_aes`, `rattle_tls_crypto` | `TlsStream<S>` (`AsyncRead` + `AsyncWrite` via safe `Pin<Box<S>>`), `TlsConnector`, `TlsAcceptor`, kernel `getrandom` CSPRNG, `negotiated_alpn()` / `negotiated_cipher()` |

---

## Formal Proofs & Negative Mutation Testing

Every proved law in [`crates/core/tests/verify_tls_core.rt`](crates/core/tests/verify_tls_core.rt) + [`proofs.antt`](crates/core/tests/proofs.antt) is checked by `rattle theorem` + `rattle verdict` with **`0 axioms`, `0 holes`** across all 3 targets, and guarded by **6 automated negative mutation tests** (`18/18` rejected across 3 targets with zero binary emitted):

| Mutation Test | Bug Injected | AnTT Verdict |
|---|---|---|
| `plaintext-before-finished` | Allow application plaintext in `C_WAIT_FINISHED` | **REJECTED** (0 binary) |
| `nonce-reuse-wrap` | Wrap AEAD 64-bit sequence counter at `u64::MAX` back to `0` | **REJECTED** (0 binary) |
| `record-len-overflow` | Accept TLS plaintext record `> 16,384` bytes | **REJECTED** (0 binary) |
| `skip-server-finished` | Jump directly from `C_WAIT_SH` to `C_ESTABLISHED` | **REJECTED** (0 binary) |
| `downgrade-tls12-accepted` | Accept `ServerHello` with `supported_versions = 0x0303` | **REJECTED** (0 binary) |
| `alert-ignored` | Keep connection open instead of transitioning to `C_CLOSED` on fatal alert | **REJECTED** (0 binary) |

---

## Verified Gates (Real Command Output)

| Gate | Command / Target | Measured Result |
|---|---|---|
| **AnTT Core + Negative Mutations** | `python3 scripts/prove.py --negative` (`arm64-macos`, `aarch64-linux`, `x86_64-linux`) | **3/3 verdicts PASS (`0 axioms`, `0 holes`)**, **18/18 negative mutations rejected** |
| **NIST & RFC Crypto KATs** | `build/test_crypto_vectors-arm64-macos` | **4/4 PASS byte-for-byte** (NIST SHA-256, RFC 5869 HKDF, RFC 8448 Key Schedule, RFC 7748 X25519, RFC 8439 ChaCha20-Poly1305 + tamper rejection, RFC 8032 Ed25519 + X.509 DER) |
| **64-Session Async TLS 1.3** | `build/test_tls_async-arm64-macos` & `aarch64-linux` Docker | **64/64 concurrent HTTPS/1.1 TLS 1.3 sessions PASS** (`318 ms` macOS, `245 ms` Linux arm64) |
| **`SimCluster` Chaos & MitM** | `build/test_tls_sim_chaos-arm64-macos` | Latency jitter + 15% drops + partition/heal + **1-bit MitM ciphertext flip -> `BadRecordMac` + `C_CLOSED` in 11 ms wall time** |
| **Live OpenSSL 4.1.0 Interop** | `bash scripts/test_openssl_interop.sh` | **Both directions PASS** (`rattle-tls <-> openssl s_server` AND `openssl s_client <-> rattle-tls`, `TLSv1.3 TLS_CHACHA20_POLY1305_SHA256`) |
| **Static-PIE + `0` LSE + `FROM scratch`** | `check_aarch64_elf.py` + `FROM scratch` Docker + `codesign -v -v` | **0 `PT_INTERP`**, **0 ARMv8.1 LSE opcodes**, `FROM scratch` exit `0`, macOS `codesign` valid |

---

## Rattle Verified Stack

| Project | Purpose | Docs |
|---|---|---|
| [`rattle-async`](https://github.com/danieljohnmorris/rattle-async) | 6-mode, inline-reactor, lock-free, AnTT-verified async runtime | [danieljohnmorris.github.io/rattle-async](https://danieljohnmorris.github.io/rattle-async/) |
| [`rattle-cli`](https://github.com/danieljohnmorris/rattle-cli) | Zero-dep, AnTT-proved declarative CLI & subcommand parser (`clap` for Rattle) | [danieljohnmorris.github.io/rattle-cli](https://danieljohnmorris.github.io/rattle-cli/) |
| **`rattle-tls`** | Pure-Rattle, zero-C, AnTT-verified TLS 1.3 (RFC 8446) with OpenSSL interop | [danieljohnmorris.github.io/rattle-tls](https://danieljohnmorris.github.io/rattle-tls/) |
| [`rattle-h2`](https://github.com/danieljohnmorris/rattle-h2) | AnTT-verified HTTP/2 (RFC 9113) + WebSocket (RFC 6455) with Rapid-Reset proof | [danieljohnmorris.github.io/rattle-h2](https://danieljohnmorris.github.io/rattle-h2/) |

Licensed under [Apache-2.0](LICENSE).
