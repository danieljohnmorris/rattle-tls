# Claims Table

This table separates security properties proved in AnTT from properties checked in compiled ARM64 disassembly, tested against external implementations, or assumed as part of the trusted computing base.

| Component | Claim | Status | Evidence |
| :--- | :--- | :--- | :--- |
| `crates/core/src/fsm.rt` | No application data before `Connected` or after `Closed`; strict handshake ordering; TLS 1.3 only (`0x0304`); fatal alerts close; 64-bit record sequence never wraps; record bounds (`<= 16384` plaintext, `<= 16640` ciphertext); ALPN and 3-suite cipher selection only pick mutually offered values | **Proved in AnTT** | Direct `requires`/`ensures` + `crates/core/tests/verify_tls_core.rt` (`0 axioms`, `0 holes`, 3 targets, 8 non-dead negative mutations) |
| `crates/core/src/laws_adv.rt` | `HelloRetryRequest` accepted at most once; cipher-to-hash binding (`0x1302 -> SHA-384`, `0x1301`/`0x1303 -> SHA-256`); mTLS requires verified client cert + `CertificateVerify` + `Finished`; PSK lifetime `<= 7` days and binder match; X.509 `KeyUsage` and `ExtendedKeyUsage` policy | **Proved in AnTT** | Direct `requires`/`ensures` + `crates/core/tests/verify_tls_advanced.rt` (`0 axioms`, `0 holes`, 3 targets, 6 non-dead negative mutations) |
| `crates/x509` policy laws | Chain depth `>= 1` and bounded; validity window `not_before <= now <= not_after`; non-CA intermediate rejection; RFC 6125 TLD wildcard rejection; `KeyUpdate` sequence reset to `0` | **Proved in AnTT** | `crates/x509/tests/verify_x509.rt` (`0 axioms`, `0 holes`, 3 targets, 5 non-dead negative mutations) |
| `crates/wire/src/wire_ext.rt`, `crates/mlkem/src/` | Panic-free handshake/extension parsers and FIPS 202/203 ML-KEM-768 operations | **Checked by compiler (`#[never_panics]`) + Tested** | Compiled with `#[never_panics]` + Wycheproof/FIPS 203 KATs |
| `crates/aes`, `crypto`, `p256`, `mlkem` secret primitives | Zero secret-dependent conditional branches across 14 core primitives (`xtime`, `gf256_mul`, `gf128_mul`, `aes_sbox`, `fe_cswap`, `fe_cselect`, `ct_sub_mod_l`, `ed_cselect`, `p256_ct_select`, `p256_ct_is_zero`, `p256_ct_eq`, `p256_pt_cselect`, `p256_complete_add`, `mlkem_ct_select_32`) | **Checked in ARM64 disassembly** | `scripts/check_ct_asm.py` on `arm64-macos` and `aarch64-linux` (not a hardware or microarchitectural timing proof) |
| `crates/crypto/src/sha256.rt` (`sha256`) | Equal to FIPS 180-4 SHA-256 for every input: `sha256(data)` returns the digest that the spec function in `crates/crypto/specs/Lib.antt` (FIPS 180-4 sections 4.1.2, 4.2.2, 5.1.1, 5.3.3, 6.2) gives for `data`; the function is `#[total]` (proved to terminate); the spec computes the FIPS 180-4 example digests (empty, `abc`, 448-bit, 896-bit) | **Proved in AnTT** | `ensures` on `sha256` and `sha256_compress` + `crates/crypto/specs/` and `crates/crypto/proofs/` (proved `bazel build` with the pinned toolchain, `0 axioms`, `0 holes`, 11 non-dead negative mutations in `scripts/prove_crypto.py`) |
| Cryptographic correctness | Byte-for-byte agreement with NIST SP 800-38D (AES-128/256-GCM), FIPS 202 (SHA3/SHAKE), FIPS 203 (ML-KEM-768 vs OpenSSL 4.1.0), RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 8448 (TLS 1.3), and Wycheproof edge cases | **Tested** | `tests/test_wycheproof_kats.rt` + `tests/test_pq_and_sync.rt` |
| Wire interoperability & fail-closed defaults | Bidirectional TLS 1.3 interop with OpenSSL 4.1.0 across all 3 ciphers, ALPN `h2`, `HelloRetryRequest` P-256, ECDSA P-256 server certs, mTLS both directions, 1-RTT PSK resumption, bidirectional `X25519MLKEM768`, fail-closed untrusted rejection, and live public HTTPS (`example.com`, `api.github.com`, `maraca.dev`) over async and sync APIs | **Tested** | `scripts/test_openssl_interop.sh` (13/13) + `tests/test_tls_fail_closed.rt` + `tests/test_pq_and_sync.rt --live` |
| Adversarial code review | Multi-round red-team review (`DeepSeek-V4.1-Flash-1214-Uncensored`), all confirmed findings fixed and regression-tested | **AI-assisted review (no independent human cryptographic audit)** | [docs/security-audit-deepseek.md](docs/security-audit-deepseek.md) |
| OS CSPRNG (`getrandom`), OS trust stores, kernel sockets, Rattle codegen, CPU microarchitecture | Soundness of OS randomness, system root CAs, compiler backend, and CPU cache/power behavior | **Assumed (TCB)** | Outside AnTT and disassembly check scope |

## Reproducing the verification gates

```sh
python3 scripts/ci_check.py
python3 scripts/prove.py --suite all --target arm64-macos --negative
python3 scripts/prove_crypto.py --rattle .rattle/rattle --negative
python3 scripts/prove.py --suite all --target aarch64-linux
python3 scripts/prove.py --suite all --target x86_64-linux
python3 scripts/check_ct_asm.py build/ct_asm_probe-arm64-macos
bash scripts/test_openssl_interop.sh build/tls_interop-arm64-macos
```
