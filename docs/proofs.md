# Formal verification and constant-time checks

`rattle-tls` uses Rattle's native theorem prover (AnTT) to verify protocol state machines, framing bounds, and X.509 certificate validation rules. Every proved kernel is `#![total]`, carries `0 axioms` and `0 holes`, and is verified across all three targets (`arm64-macos`, `aarch64-linux`, `x86_64-linux`).

## Production SHA-256

Nicolas Claverie's proof checks the code in `crates/crypto/src/sha256.rt`, not a
second implementation. All three functions are `#[total]` under Rattle semantics:

- `rotr32(x, n)` returns the 32-bit rotation for any `u32` count.
- `sha256_compress` requires exactly 64 input bytes. The new eight-word state
  equals `specs.block` applied to the old state and those bytes.
- `sha256` has no input precondition. It returns `specs.sha256 data.now`.
  Loop invariants relate the schedule, round state, block prefix, padding and
  digest writes to the model. Decreasing measures establish termination.

`crates/crypto/specs/Lib.antt` models [FIPS 180-4](https://doi.org/10.6028/NIST.FIPS.180-4)
§§4.1.2, 4.2.2, 5.1.1, 5.2.1, 5.3.3 and 6.2: big-endian parsing, the
64-word schedule, 64 rounds with addition modulo 2^32, chaining and serialization.
The standard limits byte messages to **less than 2^61 bytes**. Outside that
domain both model and code use the low 64 bits of the bit length. Four computed
examples (empty, `abc`, 448 and 896 bits) check the model, not a compiled binary.
Correspondence of the formalization to the written standard remains a review
obligation. Preserve [the upstream notices](../crates/crypto/NOTICE) in distributions.

The [Linux check](../CONTRIBUTING.md#production-sha-256) requires the library
theorem and typing, without module exemptions or added axioms. It trusts the
pinned compiler binary, Rattle semantics, AnTT, standard library and build tools.
It is not a linked program verdict, a separate memory-safety audit, a timing or
cryptographic security guarantee, or a proof of HMAC, HKDF, AES, GHASH, ChaCha20,
Poly1305, ML-KEM or TLS. Standalone `specs/` checks, runtime vectors and OpenSSL
interoperability test different things.

## AnTT verification kernels

| Kernel | Target file | Properties proved | Verdicts | Negative mutations |
| :--- | :--- | :--- | :---: | :---: |
| `core` | `crates/core/tests/verify_tls_core.rt` | RFC 8446 client/server handshake order, zero plaintext before `Finished`, 64-bit AEAD nonce-wrap rejection, `<= 16,384` plaintext / `<= 16,640` ciphertext bounds, TLS 1.2 downgrade rejection, fatal alert teardown, RFC 7301 ALPN and cipher offer intersection | 3/3 | 8/8 rejected |
| `x509` | `crates/x509/tests/verify_x509.rt` | Non-empty certificate chains, depth bounds, validity window enforcement, `BasicConstraints CA=true` and `pathLenConstraint`, RFC 6125 wildcard matching (rejects TLD wildcards like `*.com`), RFC 8446 `KeyUpdate` sequence reset | 3/3 | 5/5 rejected |
| `advanced` | `crates/core/tests/verify_tls_advanced.rt` | At-most-once `HelloRetryRequest` (second HRR closes connection), cipher-to-hash binding (`0x1302` to SHA-384, `0x1301`/`0x1303` to SHA-256), mTLS `require_client_auth` gate, PSK ticket lifetime and binder checks, X.509 `KeyUsage` and `ExtendedKeyUsage` enforcement | 3/3 | 6/6 rejected |

Total: 9/9 target verdicts (`0 axioms`, `0 holes`), 19/19 non-dead negative invariant mutations rejected with zero binary emitted, and 3/3 `aarch64-linux` static-PIE proof binaries executed in `FROM scratch` Linux containers with `0` ARMv8.1 LSE opcodes.

## Negative mutation testing

Every negative mutation test injects a deliberate bug into a temporary copy of the proved kernel, verifies that the mutated source still parses cleanly, and asserts that `rattle theorem` rejects the broken invariant with zero output binary emitted.

| Kernel | Mutation ID | Injected bug |
| :--- | :--- | :--- |
| `core` | `plaintext-before-finished` | Allow application plaintext during `C_WAIT_FINISHED` |
| `core` | `nonce-reuse-wrap` | Wrap 64-bit AEAD sequence number at `u64::MAX` back to `0` |
| `core` | `record-len-overflow` | Accept plaintext records larger than 16,384 bytes |
| `core` | `skip-server-finished` | Transition directly from `C_WAIT_CV` to `C_CONNECTED` |
| `core` | `downgrade-tls12-accepted` | Accept `supported_versions = 0x0303` in `ServerHello` |
| `core` | `alert-ignored` | Keep connection open instead of closing on `EV_FATAL_ALERT` |
| `core` | `unoffered-cipher-selected` | Select `0x1301` when client did not offer it |
| `core` | `unoffered-alpn-selected` | Select ALPN `h2` when client did not offer it |
| `x509` | `x509-chain-depth-zero` | Accept an empty certificate chain |
| `x509` | `x509-expired-accepted` | Skip `not_after` certificate expiration check |
| `x509` | `x509-non-ca-intermediate` | Accept an intermediate certificate with `CA=false` |
| `x509` | `x509-tld-wildcard-allowed` | Accept a two-label wildcard like `*.com` |
| `x509` | `tls-keyupdate-seq-not-reset` | Fail to reset record sequence to `0` on `KeyUpdate` |
| `advanced` | `hrr-second-allowed` | Allow a second `HelloRetryRequest` instead of closing |
| `advanced` | `cipher-hash-mismatch` | Bind `TLS_AES_256_GCM_SHA384` to SHA-256 instead of SHA-384 |
| `advanced` | `mtls-skip-client-cv` | Enter `S_CONNECTED` without verified client `CertificateVerify` |
| `advanced` | `psk-expired-ticket` | Accept a PSK ticket past its lifetime |
| `advanced` | `psk-bad-binder` | Accept a PSK `ClientHello` with a mismatched binder |
| `advanced` | `x509-missing-keycertsign` | Allow a CA certificate lacking `keyCertSign` when `KeyUsage` is present |

## Disassembly constant-time verification

AnTT proves functional safety invariants, not hardware timing side-channel freedom. To check compiled machine code for secret-dependent branches, `scripts/check_ct_asm.py` disassembles `-O3` binaries for both `arm64-macos` (`otool -tV`) and `aarch64-linux` (`objdump -d`) and checks 14 cryptographic primitives (`xtime`, `gf256_mul`, `gf128_mul`, `aes_sbox`, `fe_cswap`, `fe_cselect`, `ct_sub_mod_l`, `ed_cselect`, `p256_ct_select`, `p256_ct_is_zero`, `p256_ct_eq`, `p256_pt_cselect`, `p256_complete_add`, `mlkem_ct_select_32`) for zero secret-dependent conditional branches.

## Reproducing locally

```sh
# Run all 3 AnTT kernels and all 19 negative mutations across all 3 targets
python3 scripts/prove.py --suite all --target arm64-macos --negative
python3 scripts/prove.py --suite all --target aarch64-linux --negative
python3 scripts/prove.py --suite all --target x86_64-linux --negative

# Build and inspect ARM64 disassembly for constant-time primitives
python3 scripts/build.py tests/ct_asm_probe.rt --target arm64-macos -o build/ct_asm_probe-arm64-macos
python3 scripts/check_ct_asm.py build/ct_asm_probe-arm64-macos

# Run offline Wycheproof, NIST SP 800-38D, and RFC crypto vectors
python3 scripts/build.py tests/test_wycheproof_kats.rt --target arm64-macos -o build/test_wycheproof_kats-arm64-macos
./build/test_wycheproof_kats-arm64-macos
```
