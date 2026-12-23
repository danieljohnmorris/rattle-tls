# Security Policy

## Audit status

`rattle-tls` has **not** undergone an independent third-party human cryptographic audit.

What has been checked as of `v0.5.0`:

- **Machine-checked AnTT proofs (`0 axioms`, `0 holes`)**: three `#![total]` verification kernels (`verify_tls_core.rt`, `verify_x509.rt`, `verify_tls_advanced.rt`) pass `rattle theorem` and `rattle verdict` across `arm64-macos`, `aarch64-linux`, and `x86_64-linux` (9/9 verdicts), guarded by 19 automated non-dead negative mutation tests. See [docs/claims.md](docs/claims.md) and [docs/proofs.md](docs/proofs.md).
- **Disassembly checks**: `scripts/check_ct_asm.py` checks branch patterns and the number of recognized fixed-loop branches for [14 selected helpers](docs/proofs.md#disassembly-constant-time-verification) in `arm64-macos` and `aarch64-linux` probe binaries. This heuristic does not track secret data flow or prove constant-time execution. Compiler output can change; power, cache and electromagnetic side channels remain out of scope.
- **Known-answer and interoperability tests**: offline NIST SP 800-38D, FIPS 202, FIPS 203 (cross-checked against OpenSSL 4.1.0), RFC 8448, RFC 7748, RFC 8032, and Wycheproof edge-case vectors; 13 live OpenSSL 4.1.0 wire interop scenarios (all three TLS 1.3 suites, ALPN, `HelloRetryRequest`, P-256 server signing, mTLS both ways, 1-RTT PSK, fail-closed rejection, and bidirectional `X25519MLKEM768`); and live public HTTPS tests against `example.com`, `api.github.com`, and `maraca.dev` over both async and sync APIs.
- **AI-assisted adversarial review**: multi-round red-team audit using `DeepSeek-V4.1-Flash-1214-Uncensored` on local hardware, with every confirmed finding fixed and covered by regression tests. See [docs/security-audit-deepseek.md](docs/security-audit-deepseek.md).

## Verification boundary

See [docs/claims.md](docs/claims.md) for the complete Claims Table separating AnTT proofs, disassembly checks, runtime tests, and trusted computing base assumptions.

## Fail-closed defaults

- `ClientConfig::new(server_name)` loads the OS root certificate bundle and draws fresh per-handshake entropy from `getrandom`. If either fails, the call returns an error instead of falling back to an unverified connection or deterministic seed.
- Testing with self-signed certificates without a custom `RootCertStore` or `PinnedCertVerifier` requires explicitly calling `ClientConfig::dangerous_skip_cert_verification(...)`.
- Post-handshake plaintext alerts are rejected once traffic encryption is active.
- `Drop` implementations zeroize symmetric keys, IVs, and signing keys.

## Supported versions

| Version | Supported |
| :--- | :--- |
| `0.5.x` | Yes |
| `0.4.x` | Security fixes only |
| `< 0.4.0` | No (upgrade for fail-closed defaults, per-handshake CSPRNG, strict Ed25519 SPKI parsing, and plaintext alert rejection) |

## Reporting a vulnerability

Report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/danieljohnmorris/rattle-tls/security/advisories/new). For non-sensitive contract or proof gaps, open an issue using the `Proof Gap` template.
