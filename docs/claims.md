# Claims Table

The first three rows describe standalone kernels. Each has its own copy of the logic. [Production proof checks](proofs.md) cover the contracts on the functions in `crates/core/src/fsm.rt`, `crates/core/src/laws_adv.rt` and `crates/x509/src/laws.rt`. Neither these local contracts nor the mathematical specifications in `specs/` establish end-to-end TLS correctness.

| Component | Claim | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `core` kernel | No application data before `Connected` or after `Closed`; no early transition to Connected; TLS 1.3 only (`0x0304`); fatal alerts close; 64-bit record sequence never wraps; record bounds (`<= 16384` plaintext, `<= 16640` ciphertext); ALPN and two-suite cipher selection only pick mutually offered values | **Proved for the kernel** | `crates/core/tests/verify_tls_core.rt` (`0 axioms`, `0 holes`, 3 targets, 8 non-dead negative mutations) |
| `advanced` kernel | `HelloRetryRequest` accepted at most once; cipher-to-hash binding (`0x1302 -> SHA-384`, `0x1301`/`0x1303 -> SHA-256`); mTLS requires verified client cert + `CertificateVerify` + `Finished`; PSK lifetime `<= 7` days and binder match; X.509 `KeyUsage` and `ExtendedKeyUsage` policy | **Proved for the kernel** | `crates/core/tests/verify_tls_advanced.rt` (`0 axioms`, `0 holes`, 3 targets, 6 non-dead negative mutations) |
| `x509` kernel | Chain depth `>= 1` and bounded; validity window `not_before <= now <= not_after`; non-CA intermediate rejection; RFC 6125 TLD wildcard rejection; `KeyUpdate` sequence reset to `0` | **Proved for the kernel** | `crates/x509/tests/verify_x509.rt` (`0 axioms`, `0 holes`, 3 targets, 5 non-dead negative mutations) |
| `crates/wire/src/wire_ext.rt` | `is_hrr_random` does not panic | **Compiler annotation** | `#[never_panics]` on that function, not the whole parser |
| `crates/mlkem/src/kem.rt` | Key generation output lengths and rejection of wrong-length inputs, on return | **Partial correctness** | [Production contracts and example](../examples/hybrid_share/README.md); not totality, panic freedom or FIPS 203 equivalence |
| `crates/aes`, `crypto`, `p256`, `mlkem` | Conditional branch patterns and limits on the number of recognized fixed-loop branches for [14 selected helpers](proofs.md#disassembly-constant-time-verification) | **ARM64 disassembly heuristic** | `scripts/check_ct_asm.py` on `arm64-macos` and `aarch64-linux`. No secret-flow or timing proof. |
| `crates/crypto/src/sha256.rt` | `sha256` terminates and returns `specs.sha256 data.now` for every Rattle byte slice. The FIPS 180-4 correspondence is for fewer than 2^61 bytes. | **Production library theorem and typing**, not a linked binary verdict | [Specification, assumptions and eleven controls](proofs.md#production-sha-256) |
| `crates/crypto/src/curve25519.rt` | X25519 agrees with the fixed-width model on return, including public-key derivation and checked exchange. | **Production partial correctness**, not field equivalence or totality | [Model and five controls](proofs.md#production-x25519) |
| `crates/sig/src/ecdsa.rt`, `bigint.rt` | `ecdsa_p256_verify_hash` and `ecdsa_p384_verify_hash` terminate and return `specs.ecdsa_p256` and `specs.ecdsa_p384` of their three arguments. `ecdsa_p256_verify` terminates and returns the same with SHA-256 of the message. `ecdsa_p384_verify` agrees on return, with SHA-384 of the message. | **Production library theorem and typing**, against Jacobian formulas, not the abstract group law | [Specification, limits and nineteen controls](proofs.md#production-ecdsa-verification) |
| Cryptographic correctness | Byte-for-byte agreement with SHA-256 vectors, NIST SP 800-38D (AES-128/256-GCM), FIPS 202 (SHA3/SHAKE), FIPS 203 (ML-KEM-768 vs OpenSSL 4.1.0), RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 8448 (TLS 1.3), and Wycheproof edge cases | **Tested** | `tests/test_crypto_vectors.rt` + `tests/test_wycheproof_kats.rt` + `tests/test_pq_and_sync.rt` |
| Wire interoperability & fail-closed defaults | Bidirectional TLS 1.3 interop with OpenSSL 4.1.0 across all 3 ciphers, ALPN `h2`, `HelloRetryRequest` P-256, ECDSA P-256 server certs, mTLS both directions, 1-RTT PSK resumption, bidirectional `X25519MLKEM768`, fail-closed untrusted rejection, and live public HTTPS (`example.com`, `api.github.com`, `maraca.dev`) over async and sync APIs | **Tested** | `scripts/test_openssl_interop.sh` (13/13) + `tests/test_tls_fail_closed.rt` + `tests/test_pq_and_sync.rt --live` |
| Adversarial code review | Multi-round red-team review (`DeepSeek-V4.1-Flash-1214-Uncensored`), all confirmed findings fixed and regression-tested | **AI-assisted review (no independent human cryptographic audit)** | [docs/security-audit-deepseek.md](security-audit-deepseek.md) |
| OS CSPRNG (`getrandom`), OS trust stores, kernel sockets, Rattle codegen, CPU microarchitecture | Soundness of OS randomness, system root CAs, compiler backend, and CPU cache/power behavior | **Assumed (TCB)** | Outside AnTT and disassembly check scope |

[Signature verification](sig.md) is runtime-tested against selected NIST and Wycheproof cases in `tests/test_sig.rt`. The ECDSA verifiers also have a functional contract, listed above. The RSA verifiers have no postcondition relating their Boolean results to the standards.

[Certificate checks](x509.md) use selected Limbo, rustls and BoringSSL certificates. `tests/test_x509_profiles.rt` checks fields and certificate signatures. `tests/test_x509_chains.rt` checks ordered server and client chains with explicit trust. These are runtime results, not proofs of the parser, DNS matcher or chain verifier, and not full RFC 5280 or RFC 9525 conformance.

## Reproducing the verification gates

On x86-64 Linux, use a [clean checkout](../CONTRIBUTING.md#production-sha-256) for the production SHA-256 and X25519 checks:

```sh
bash scripts/setup_linux.sh
python3 scripts/prove_crypto.py --rattle .rattle/rattle --negative
```

On Apple Silicon, use the [maintainer fork](proofs.md#maintainer-checks-on-apple-silicon) and prebuilt probe and interop binaries. The Linux targets below are cross-target checks run from macOS.

```sh
python3 scripts/ci_check.py
python3 scripts/prove.py --suite all --target arm64-macos --negative
python3 scripts/prove.py --suite all --target aarch64-linux
python3 scripts/prove.py --suite all --target x86_64-linux
python3 scripts/check_ct_asm.py build/ct_asm_probe-arm64-macos
bash scripts/test_openssl_interop.sh build/tls_interop-arm64-macos
```
