# Changelog

All notable changes to `rattle-tls` are documented in this file.

## Unreleased

- Added functional contracts and a proof for ECDSA P-256 verification. `ecdsa_p256_verify_hash` and `ecdsa_p256_verify` are now total and return exactly what the specification says. `scripts/prove_sig.py` has two more refusal cases. See [proof scope](docs/proofs.md#production-ecdsa-verification).

## [0.5.12] - 2027-01-02

- Added functional contracts and an AnTT proof for ECDSA P-384 verification, from the big number arithmetic to `ecdsa_p384_verify_hash`, with seventeen refusal cases in `scripts/prove_sig.py`. The DER reader now rejects an `INTEGER` length byte of 128 or more itself. Such a signature was already refused later. See [proof scope](docs/proofs.md#production-ecdsa-verification).
- Synced workspace manifests and all twelve crate `Seed.toml` versions to `0.5.12`.

- Check standalone proof suites and refusal identities before running. The client model now checks unexpected events through the CertificateVerify state. The loopback matrix reports the installed OpenSSL version.

- Check registry dependency floors and direct crate dependencies against the native build graph in `python3 scripts/ci_check.py`. The checkout still targets published 0.5.0 seeds.

- Clarified the async example's runtime dependency and policy refusal, separated Linux and macOS verification commands, and documented what the ARM64 branch check can establish.

- Added [X25519 partial correctness contracts](docs/proofs.md#production-x25519) for the fixed-width implementation, including the two crypto calls required by ML-KEM. No caller API change. The published crypto 0.5.0 does not include these contracts.

- Made `rattle_tls_x509` usable as a separate Bazel module. Added a [standalone certificate guide](docs/x509.md), a P-384 server example and offline server and client checks against public certificates.
- Added a [standalone P-384 example](docs/sig.md) and offline ECDSA and RSA verification cases. CI now builds the signature seed outside the monorepo as well as inside it.
- Added Linux contract checks, standalone kernel verdicts and offline crypto tests to CI, including SHA-256 padding and long-message vectors.
- Support independent ML-KEM modules. Add key length and malformed input contracts, a [hybrid exchange example](examples/hybrid_share/README.md) and an isolated archive check. The published 0.5.0 seeds are unchanged.

- Nicolas Claverie's production SHA-256 contracts and AnTT proof, checked on Linux with eleven negative controls. See [proof scope](docs/proofs.md#production-sha-256).

## [0.5.0] - 2026-12-21

### Added
- Hybrid post-quantum key exchange `X25519MLKEM768` (`0x11ec`, RFC 10024 / FIPS 203 ML-KEM-768 + FIPS 202 SHA3/SHAKE) in `rattle_tls_mlkem` (`crates/mlkem`), enabled by default with 1-RTT classical `X25519` fallback and verified live bidirectionally against OpenSSL 4.1.0 (13/13 scenarios) and Cloudflare (`example.com`, `maraca.dev`).
- Constant-time `mlkem_ct_select_32` added to `scripts/check_ct_asm.py` (14/14 ARM64 primitives verified with zero secret-dependent branches).
- Synchronous TLS 1.3 transport (`rattle_tls::sync::TlsStream::connect(host, port)`) portable across `arm64-macos`, `aarch64-linux`, and `x86_64-linux` with zero async runtime required.
- Ergonomic async helpers: `rattle_tls::connect_stream`, `ServerConfig::from_pem_files`, direct `TlsStream::{read, read_exact, write, write_all, flush, shutdown}`, and `negotiated_group_name()` / `negotiated_cipher_name()`.
- Pluggable `CryptoProvider` (`default_provider`, `classical_provider`, `aes_gcm_only_provider`) and `ServerCertVerifier` (`WebPkiServerVerifier`, `PinnedCertVerifier`).
- Runnable CLI tools `examples/tls_client` and `examples/tls_server`, plus `tests/test_pq_and_sync.rt`.
- Maintainer docs (`ROADMAP.md`, `BENCHMARKING.md`, `CODE_OF_CONDUCT.md`, `docs/claims.md`), bespoke SVG wordmarks, and a 7-chapter TLS engineering manual site.

## [0.4.0] - 2026-12-20

### Security
- **Fail-closed client defaults (credit: `@babang1da`, Issue #1 / PR #2):** `ClientConfig::new(server_name)` now returns `Result<ClientConfig, TlsError>`, loads the OS root certificate store, and uses fresh per-handshake OS CSPRNG entropy (`getrandom`). Skipping CA verification now requires explicitly opting into `ClientConfig::dangerous_skip_cert_verification(...)`.
- **RFC 8446 alert precision (credit: `@babang1da`, Issue #1 / PR #2):** Invalid `CertificateVerify` signatures send `ALERT_DECRYPT_ERROR (51)`; untrusted CA sends `ALERT_UNKNOWN_CA (48)`; expired cert sends `ALERT_CERTIFICATE_EXPIRED (45)`; malformed cert or hostname mismatch sends `ALERT_BAD_CERTIFICATE (42)`.
- **Strict DER Ed25519 SPKI extraction (credit: `@babang1da`, Issue #1 / PR #2):** Replaced the byte-pattern scan in `extract_ed25519_spki_pubkey` with strict ASN.1 DER traversal rejecting embedded subject CN spoofing, non-zero BIT STRING unused bits, and trailing parameters.
- **Fixed dead negative mutation (credit: `@babang1da`, Issue #1 / PR #2):** Fixed the `alert-ignored` mutation in `scripts/prove.py` and audited all 19 negative mutations so every mutation parses cleanly and fails AnTT strictly on its theorem obligation.
- **Branchless constant-time crypto (`scripts/check_ct_asm.py`):** Removed secret-dependent branches across AES-128/AES-256, GF(2^8)/GF(2^128) GHASH, Ed25519 scalar multiply and mod-L reduction, X25519 all-zero shared-secret rejection (RFC 7748 §6.1), Poly1305 reduction, and fixed-width `[u32; 8]` P-256 Montgomery arithmetic. Verified 13/13 primitives with zero secret-dependent branches in compiled `-O3` ARM64 disassembly on both `arm64-macos` and `aarch64-linux`.
- **Adversarial DeepSeek red-team audit fixes (`docs/security-audit-deepseek.md`):**
  - Fresh per-handshake OS CSPRNG seed (never reusing ECDHE keys or AES-256-GCM session ticket nonces across connections; fails closed with `TlsError::RngFailed` if OS RNG fails).
  - Reject post-handshake plaintext `CT_ALERT` truncation injection once record encryption is active.
  - Cap `post_hs_buf` to 65,536 bytes to prevent memory exhaustion.
  - Enforce offered-cipher, HRR-cipher continuity, `session_id` echo, HRR `CH2` requested group/cookie validation, and reject coalesced handshake messages across the key-change boundary after `Finished`.
  - Tightened canonical DER checks for UTCTime/GeneralizedTime lengths, `pathLenConstraint` non-negativity, and PKCS#8 trailing bytes.

### Added
- **All 3 TLS 1.3 cipher suites:** Added FIPS 197 AES-256-GCM (`TLS_AES_256_GCM_SHA384 = 0x1302`) and full SHA-384 HMAC/HKDF/TLS 1.3 key schedule (`rattle_tls_kdf`).
- **Fixed-width P-256 ECDHE & ECDSA signing (`rattle_tls_p256`):** Branchless `[u32; 8]` Montgomery arithmetic, Renes-Costello-Batina complete addition, `GROUP_SECP256R1 (0x0017)` ECDHE, and RFC 6979 deterministic ECDSA P-256 server signing (`ServerConfig::from_pem_ecdsa_p256`).
- **Full RFC 8446 protocol parity:** `HelloRetryRequest` (`message_hash` transcript synthesis + cookie echo + double-HRR loop rejection), bidirectional mutual TLS (`mTLS`), 1-RTT PSK session resumption (`NewSessionTicket` + `pre_shared_key` binders), and RFC 5280 `KeyUsage` / `ExtendedKeyUsage` enforcement.
- **3rd AnTT `#![total]` kernel (`verify_tls_advanced.rt`, `0 axioms`, `0 holes`):** Proves at-most-once HRR, cipher-to-hash binding, mTLS `require_client_auth` gating, PSK lifetime/binder rules, and `KeyUsage`/`EKU` enforcement (`9/9` target verdicts, `19/19` negative mutations rejected).
- **Offline Wycheproof / NIST / RFC KAT suite (`tests/test_wycheproof_kats.rt`)** and **11-scenario live OpenSSL 4.1.0 interop suite** (`scripts/test_openssl_interop.sh`).
- **Modular 11-crate layout:** Split into `core`, `wire`, `aes`, `crypto`, `kdf`, `p256`, `sig`, `x509`, `record`, `handshake`, and `tls` (every crate `<= 1,000 LOC`).

## [0.3.0] - 2026-12-20

### Added
- **Connect to the Real Public Internet (Zero C):** Verified live HTTPS GET against `https://example.com/` (Cloudflare + RSA-2048 root), `https://api.github.com/zen` (`*.github.com` wildcard + P-384 root), and `https://maraca.dev/` (P-384 leaf + Let's Encrypt + RSA-4096 root) on both `arm64-macos` and `aarch64-linux` Docker (`0` LSE), plus 3/3 negative WebPKI security tests (`HostnameMismatch`, `ExpiredOrNotYetValid`, `UnknownIssuer`).
- `rattle_tls_sig` (`874 LOC`): Pure-Rattle word-level CIOS Montgomery `BigUint`, FIPS 186-4 ECDSA P-256 (`0x0403`) & P-384 (`0x0503`), and RFC 8017 RSA-PKCS#1 v1.5 & RSA-PSS (SHA-256/SHA-384, 2048/4096-bit).
- `rattle_tls_x509` (`876 LOC`): Pure-Rattle X.509 v3 DER/PEM parser, RFC 6125 wildcard hostname matcher, WebPKI chain verifier, PKCS#8 Ed25519 key loader (`ServerConfig::from_pem_ed25519`), and automatic OS `RootCertStore::from_system_roots()` (`/etc/ssl/cert.pem` on macOS, `/etc/ssl/certs/ca-certificates.crt` on Linux).
- **2nd AnTT `#![total]` Verification Kernel (`verify_x509.rt`, `0 axioms`, `0 holes`):** Proves X.509 chain depth bounds, certificate validity windows, `BasicConstraints CA=true` + `pathLenConstraint`, RFC 6125 wildcard safety, and RFC 8446 §7.2 `KeyUpdate` epoch/seq reset (`6/6` 3-target verdicts, `13/13` unique negative mutations rejected across both kernels, `2/2` `FROM scratch` Docker PASS).
- **Constant-Time Algebraic AES S-Box (`rattle_tls_aes`):** Replaced 256-byte lookup table with constant-time GF(2^8) inverse + affine transform (eliminates cache timing leaks and shrinks AnTT proof terms).
- **Production TLS 1.3 Hardening:** Multi-certificate chain codec, post-handshake `NewSessionTicket` + RFC 8446 §7.2 `KeyUpdate` traffic-key rekeying, FIPS 180-4 SHA-384, and explicit key/IV/secret zeroization on `Drop`.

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
