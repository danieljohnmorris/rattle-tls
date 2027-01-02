# Formal verification and constant-time checks

Start with the [Linux setup](../CONTRIBUTING.md#first-build-on-linux). There are three proof checks:

- `python3 scripts/check_antt_specs.py` checks the mathematics in `specs/` with upstream AnTT. It does not read the production Rattle functions.
- `python3 scripts/verify_linux.py --library core` checks the production crate, including the contracts in `src/fsm.rt` and `src/laws_adv.rt`. Use `x509` for `src/laws.rt`. The `crypto` and `sig` builds check the obligations declared today. A `#[partial]` hash function with no digest postcondition has no functional equivalence proof.
- `python3 scripts/verify_linux.py` checks all four libraries, then proves and runs the three standalone kernels below on x86-64 Linux. The kernels contain their own `#![total]` functions. Their verdicts do not cover the production transport.

The [claims table](claims.md) lists runtime evidence separately. `tests/test_crypto_vectors.rt` compares SHA-256 results with known answers. For [signature verification](sig.md), `python3 scripts/verify_linux.py --library sig` checks `crypto` and `sig`. The four ECDSA verifiers have [functional contracts](#production-ecdsa-verification). The four RSA verifiers are `#[partial]`, and their contracts don't specify which signatures must pass. The offline vectors and the Go and OpenSSL comparisons test those results.

`python3 scripts/verify_linux.py --library x509` requires theorem and typing outputs for `core`, `crypto`, `sig` and `x509`. The production laws specify the depth and inclusive time predicates, selected CA, path length and wildcard rules, and key epoch changes. The key usage predicates live in `core`. These contracts do not say that the partial parser extracts the right inputs or that the verifier accepts exactly the right paths. The [external certificate cases](x509.md) exercise those calls with fixed inputs. They do not extend the proofs.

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

## Production X25519

The production contracts in `crates/crypto/src/curve25519.rt` specify returned
**values**, not just lengths. For two 32-byte inputs, `x25519` returns the
bytes computed by `crates/crypto/specs/Curve.antt`. The model uses the provider's
five limbs, wrapping word operations, scalar clamp, coordinate mask, 255 ladder
steps, inversion chain and little-endian serialization.

- `x25519_public_key` uses the coordinate `09` followed by 31 zero bytes.
- `ct_is_zero_32` compares the bitwise OR of all 32 bytes with zero.
- `x25519_checked` returns `None` for an all-zero result and `Some` of the
  unchanged shared bytes otherwise.

These are `#[partial]` contracts: they describe a normal return, not termination.
The model does not independently prove that the limb arithmetic implements the
mathematical field in RFC 7748. The RFC vectors and interoperability runs test
that correspondence on specific inputs. No compiled-code timing claim follows.

The [production driver](../CONTRIBUTING.md#production-sha-256) also changes
the basepoint, ladder constant, zero-test mask, rejection branch and returned
secret separately. Each change must fail at the corresponding proof declaration
before the original library is checked again.

## Production ECDSA verification

The contracts in `crates/sig/src` say which signatures pass, in both directions.
`ecdsa_p384_verify_hash` is `#[total]` and returns exactly
`specs.ecdsa_p384 pubkey.now hash.now der_sig.now` for every public key slice,
48-byte digest and signature slice. `ecdsa_p256_verify_hash` is the same for
`specs.ecdsa_p256` and a 32-byte digest. `ecdsa_p256_verify` is `#[total]` too and
returns that with `sha256 msg.now` as the digest. `ecdsa_p384_verify` does so with
`sha384 msg.now`, but stays `#[partial]` because the production SHA-384 has no
termination proof. No caller obligation is added.

`crates/sig/specs/Ecdsa.antt` states [FIPS 186-5](https://doi.org/10.6028/NIST.FIPS.186-5)
§6.4.2 on natural numbers, without limbs or Montgomery form:

- the DER form of the signature: `SEQUENCE` of two minimal non-negative `INTEGER`s and no trailing bytes
- an uncompressed key (65 bytes for P-256, 97 for P-384) with both coordinates below `p` that satisfies the curve equation
- `r` and `s` from 1 to `n - 1`, `u1 = e / s`, `u2 = r / s`, and the `x` of `u1 G + u2 Q` equal to `r` modulo `n`
- the P-256 and P-384 constants of SP 800-186, compared with the bytes in the code

The proofs cover `BigUint`, Montgomery setup, multiplication, sums and powers, the
point operations, the joint double-and-add loop and the DER reader. Contracts on
the internal functions are conditional (`IsMont → …`), so RSA calls get no new
obligation. The specification itself is computed on the RFC 6979 `sample`
signatures of A.2.5 (P-256, SHA-256) and A.2.6 (P-384, SHA-384), and on each with
its last bit changed.

What this does **not** establish:

- The specification adds points with the usual Jacobian formulas for `a = -3`. That these formulas
  are the group law of the curve is not proved.
- Division modulo `p` or `n` is written as the power `m - 2`. That `p` and `n` are prime, which makes
  this the inverse, is not proved.
- Nothing is claimed about RSA results, side channels or the strength of ECDSA. The code
  and trust assumptions listed for SHA-256 apply here too.

`python3 scripts/prove_sig.py` builds the production proof with the pinned tools,
then makes nineteen changes one at a time (a lost Montgomery carry, a skipped
range check, a wrong curve constant and so on). Each must fail in the
declaration named in the script, not through a missing name or a search limit,
before the original is checked again.

## AnTT verification kernels

The table records the earlier three-target baseline, not a verdict for
every later revision. The current standalone client model also requires
closure for unexpected events in states 0 through 4. The additional
`unexpected-client-event-kept-open` control keeps only a repeated ClientHello
open in state 4, the last covered state. This brings the suite to 20
(9 core, 5 X.509, 6 advanced). Both drivers check the required control names,
not just totals. This is not a proof of the live handshake.
Use the CI result for the exact revision and target under consideration.

| Kernel | Target file | Properties proved | Verdicts | Negative mutations |
| :--- | :--- | :--- | :---: | :---: |
| `core` | `crates/core/tests/verify_tls_core.rt` | selected client and server transitions, zero plaintext before `Finished`, 64-bit AEAD nonce-wrap rejection, `<= 16,384` plaintext / `<= 16,640` ciphertext bounds, TLS 1.2 downgrade rejection, fatal alert teardown, RFC 7301 ALPN and cipher offer intersection | 3/3 | 8/8 rejected |
| `x509` | `crates/x509/tests/verify_x509.rt` | Non-empty certificate chains, depth bounds, validity window enforcement, `BasicConstraints CA=true` and `pathLenConstraint`, RFC 6125 wildcard matching (rejects TLD wildcards like `*.com`), RFC 8446 `KeyUpdate` sequence reset | 3/3 | 5/5 rejected |
| `advanced` | `crates/core/tests/verify_tls_advanced.rt` | At-most-once `HelloRetryRequest` (second HRR closes connection), cipher-to-hash binding (`0x1302` to SHA-384, `0x1301`/`0x1303` to SHA-256), mTLS `require_client_auth` gate, PSK ticket lifetime and binder checks, X.509 `KeyUsage` and `ExtendedKeyUsage` enforcement | 3/3 | 6/6 rejected |

Total: 9/9 target verdicts (`0 axioms`, `0 holes`), 19/19 non-dead negative invariant mutations rejected with zero binary emitted, and 3/3 `aarch64-linux` static-PIE proof binaries executed in `FROM scratch` Linux containers with `0` ARMv8.1 LSE opcodes.

## Negative mutation testing

Each control edits one named function in a temporary copy. The check requires an open proof goal for that function and no output binary. A syntax error, failed download or missing compiler fails the run.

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
| `advanced` | `hrr-loop-allowed` | Allow a second `HelloRetryRequest` |
| `advanced` | `cipher-sha384-wrong-hash` | Bind `TLS_AES_256_GCM_SHA384` to SHA-256 |
| `advanced` | `mtls-bypass-without-cv` | Connect without verified client `CertificateVerify` |
| `advanced` | `psk-expired-ticket-accepted` | Accept a PSK ticket past its lifetime |
| `advanced` | `x509-ca-missing-keycertsign` | Allow a CA missing `keyCertSign` |
| `advanced` | `x509-wrong-eku-accepted` | Accept server usage in place of client usage |

## Disassembly constant-time verification

`scripts/check_ct_asm.py` inspects the probe binary you supply for `arm64-macos` (`otool -tV`) or `aarch64-linux` (`llvm-objdump -d` or `objdump -d`). It looks for 14 helpers: `xtime`, `gf256_mul`, `gf128_mul`, `aes_sbox`, `fe_cswap`, `fe_cselect`, `ct_sub_mod_l`, `ed_cselect`, `p256_ct_select`, `p256_ct_is_zero`, `p256_ct_eq`, `p256_pt_cselect`, `p256_complete_add` and `mlkem_ct_select_32`.

The checker classifies conditional branches by instruction patterns and limits the number of fixed-loop branches. It does not track which values depend on secrets. A pass applies to those patterns in that binary, not to a whole algorithm, another compiler build or hardware timing. AnTT functional proofs do not establish constant-time execution either.

## Maintainer checks on Apple Silicon

Set `RATTLE_ROOT` as described in [CONTRIBUTING.md](../CONTRIBUTING.md#reproduce-ci). These commands use the fork, not the upstream Linux CLI. The disassembly probe needs the maintainer's full build environment.

```sh
# Run all 3 AnTT kernels and all 20 negative mutations across all 3 targets
python3 scripts/prove.py --suite all --target arm64-macos --negative
python3 scripts/prove.py --suite all --target aarch64-linux --negative
python3 scripts/prove.py --suite all --target x86_64-linux --negative

# Build and inspect ARM64 disassembly for constant-time primitives
python3 scripts/build.py tests/ct_asm_probe.rt --target arm64-macos -o build/ct_asm_probe-arm64-macos
python3 scripts/check_ct_asm.py build/ct_asm_probe-arm64-macos

# Run offline Wycheproof, NIST SP 800-38D, and RFC crypto vectors
python3 scripts/build.py tests/test_wycheproof_kats.rt --target arm64-macos --layers crypto --o3 -o build/test_wycheproof_kats-arm64-macos
./build/test_wycheproof_kats-arm64-macos
```
