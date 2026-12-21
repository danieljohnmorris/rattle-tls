# Security Policy

## Audit status

`rattle-tls` has **not** undergone an independent third-party human cryptographic audit.

What has been checked as of `v0.4.0`:

- **Machine-checked AnTT proofs (`0 axioms`, `0 holes`):** Three `#![total]` verification kernels (`verify_tls_core.rt`, `verify_x509.rt`, `verify_tls_advanced.rt`) pass `rattle theorem` and `rattle verdict` across `arm64-macos`, `aarch64-linux`, and `x86_64-linux` (9/9 verdicts), guarded by 19 automated negative mutation tests. See [docs/proofs.md](docs/proofs.md).
- **Disassembly constant-time checks:** `scripts/check_ct_asm.py` verifies zero secret-dependent conditional branches across 13 symmetric, curve, and comparison primitives in compiled `-O3` `arm64-macos` and `aarch64-linux` binaries. Compiler code generation can still change across compiler versions, and microarchitectural side channels (such as power or electromagnetic leakage) are out of scope.
- **Known-answer and interop tests:** Offline NIST SP 800-38D, RFC 8448, RFC 7748, RFC 8032, and Wycheproof edge-case vectors; 11 live OpenSSL 4.1.0 wire interop scenarios (all three TLS 1.3 suites, ALPN, `HelloRetryRequest`, P-256 server signing, mTLS, 1-RTT PSK, fail-closed rejection); and live public HTTPS verification against `example.com`, `api.github.com`, and `maraca.dev`.
- **AI-assisted adversarial review:** Multi-round red-team audit using `DeepSeek-V4.1-Flash-1214-Uncensored` on local hardware, with every confirmed finding fixed and covered by regression tests. See [docs/security-audit-deepseek.md](docs/security-audit-deepseek.md).

## Verification boundary (what is and is not proved)

| Layer | Verification level | Notes |
| :--- | :--- | :--- |
| Protocol FSM, nonce monotonicity, record bounds, ALPN/cipher selection, HRR, mTLS, PSK, X.509 policy (`crates/core`, `crates/x509` laws) | Formally proved in AnTT (`0 axioms`, `0 holes`) | Checked by `rattle theorem` and `rattle verdict`; called directly by runtime handshake and verifier code |
| Cryptographic primitives (`crates/aes`, `crates/crypto`, `crates/kdf`, `crates/p256`, `crates/sig`) | Disassembly-checked + KATs + live interop | Pure Rattle, zero C, zero `unsafe`; verified against NIST/RFC/Wycheproof vectors and OpenSSL 4.1.0, not mathematically proved for constant-time hardware execution |
| Wire parsing, async transport, OS root loading (`crates/wire`, `crates/record`, `crates/handshake`, `crates/tls`) | `#[partial]` / `#[unconfined]` Rattle | Checked by Rattle's ownership, bounds, and confinement rules; OS CSPRNG (`getrandom`) and kernel sockets remain in the TCB |

## Fail-closed defaults

- `ClientConfig::new(server_name)` loads the OS root certificate bundle and fresh per-handshake OS CSPRNG entropy (`getrandom`). If root loading or the OS RNG fails, the call returns an error instead of falling back to an unverified connection or deterministic seed.
- Testing with self-signed certificates without a custom `RootCertStore` requires explicitly opting into `ClientConfig::dangerous_skip_cert_verification(...)`.
- Post-handshake plaintext alerts are rejected once traffic encryption is active.
- `Drop` implementations zeroize symmetric keys, IVs, and handshake secrets.

## Supported versions

| Version | Supported |
| :--- | :--- |
| `0.4.x` | Yes |
| `< 0.4.0` | No (upgrade to `0.4.0` for fail-closed defaults, per-handshake CSPRNG, strict Ed25519 SPKI parsing, and plaintext alert rejection) |

## Reporting a vulnerability

Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/danieljohnmorris/rattle-tls/security/advisories/new). For non-sensitive contract or proof gaps, open an issue using the `Proof Gap` template.
