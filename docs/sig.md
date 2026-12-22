# Verify signatures without the TLS stack

`rattle_tls_sig` checks a signature against a public key you already trust. It doesn't sign, perform P-384 key agreement, validate a certificate chain or check a hostname. An HTTPS server with a P-384 certificate still needs a signer for `CertificateVerify`.

## Try P-384

The [complete example](../examples/sig/src/main.rt) uses the public key and SHA-384 signature for `sample` from [RFC 6979 A.2.6](https://www.rfc-editor.org/rfc/rfc6979#appendix-A.2.6). The call is `ecdsa_p384_verify(&key, b"sample", &signature)`. The message has no trailing newline. Reject a `false` result.

**Check your Maraca policy first.** The [0.5.0 release](https://maraca.dev/api/v1/seeds/rattle_tls_sig) has compiler-checked safety obligations but no functional postcondition for signature verification. Maraca's default `used_functional` policy rejects the call with `E2001`. If you need functional verification, stop here. Don't change your application policy to run the example.

For a disposable runtime test, put the public [Maraca CLI v0.1.0](https://github.com/apenugon/maraca/releases/tag/v0.1.0) on `PATH`. Use Apple Silicon macOS with Xcode command line tools or Linux x86-64 with AVX2. Save the example as `main.rt` in an empty directory and start a fresh shell there. This sets `proved` in the new demo only. It checks dependency proof status, not what the signature functions return.

```bash
set -eu
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) platform=aarch64-darwin ;;
  Linux-x86_64) platform=x86_64-linux ;;
  *) echo 'Use a macOS ARM64 or Linux x86-64 build host.' >&2; exit 1 ;;
esac
example="$PWD/main.rt"
work=$(mktemp -d)
export HOME="$work/home"
mkdir -p "$HOME" "$work/app"
cd "$work/app"
maraca init --bin --name sig_demo
maraca add rattle_tls_sig@0.5.0
maraca tree
maraca toolchain install 0.1.0 --target "$platform"
maraca toolchain active
cp "$example" src/main.rt
printf '\n[policy]\nlevel = "proved"\n' >> maraca.toml
maraca run --frozen
```

Expect `PASS: P-384/SHA-384 (RFC 6979 A.2.6)` and exit 0. No TLS checkout, X.509 library, private registry, async runtime or local compiler fork is needed.

| Host | Tested CLI SHA-256 | Registry compiler SHA-256 |
| --- | --- | --- |
| macOS ARM64 | `36f5676076a8c9ce78aefb203b4e4b9c1a23b5024ffcf3db3d6c887398d86f10` | `19244d8fb5cd976d070f26d284d96d2006d1ddbcb8a0aa39238a95c17826b86c` |
| Linux x86-64 | `38a11b7f7fd15778858eaad3d5878c6c07ba266645d2a5474778ab86dcd5f463` | `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0` |

## Choose the verifier

All verification functions return `bool`. Pass the exact signed bytes as `msg`. A valid signature doesn't tell you who supplied the key or whether your protocol permits that algorithm.

| Call | Key | Signature or parameters |
| --- | --- | --- |
| `ecdsa_p384_verify(key, msg, sig)` | 97 bytes | SHA-384, DER |
| `ecdsa_p256_verify(key, msg, sig)` | 65 bytes | SHA-256, DER |
| `rsa_pss_sha256_verify(n, e, msg, sig)` | RSA | MGF1-SHA-256, 32-byte salt |
| `rsa_pss_sha384_verify(n, e, msg, sig)` | RSA | MGF1-SHA-384, 48-byte salt |
| `rsa_pkcs1_sha256_verify(n, e, msg, sig)` | RSA | PKCS#1 v1.5, SHA-256 |
| `rsa_pkcs1_sha384_verify(n, e, msg, sig)` | RSA | PKCS#1 v1.5, SHA-384 |

- **ECDSA:** use an uncompressed [SEC 1](https://www.secg.org/sec1-v2.pdf) point (`04 || X || Y`, fixed-width big-endian coordinates), not a PEM file or DER SubjectPublicKeyInfo. Pass a DER `SEQUENCE` of two `INTEGER`s, not fixed-width `r || s`. A positive integer whose top bit is set needs a leading zero byte. `decode_der_ecdsa_sig` returns an optional pair of integers. Parsing doesn't verify the signature.
- **Already hashed?** Use `ecdsa_p256_verify_hash(key, &digest, sig)` with `&[u8; 32]` or `ecdsa_p384_verify_hash(key, &digest, sig)` with `&[u8; 48]`. Passing the digest to the message API hashes it again. The RSA calls take messages only.
- **RSA:** supply unsigned big-endian modulus and exponent slices, not a complete encoded key. The signature is exactly the modulus width in bytes. `RSA_MIN_MODULUS_BYTES` and `RSA_MAX_MODULUS_BYTES` bound the modulus to 128 through 512 bytes after leading zeros are stripped. That's a byte limit, not a minimum-strength guarantee. Apply your own key policy. The examples cover 2048, 3072 and 4096 bits. You don't need `BigUint` or `MontCtx` to verify a signature.
- **TLS 1.3:** select the scheme and construct the signed context and transcript according to [RFC 8446 §4.4.3](https://www.rfc-editor.org/rfc/rfc8446#section-4.4.3). PKCS#1 v1.5 can occur in certificate signatures but isn't a TLS 1.3 `CertificateVerify` scheme. Check identity and trust separately.

## Reproduce the checks

The [offline consumer](../tests/test_sig.rt) calls all eight verification functions. In the disposable Maraca project, replace `src/main.rt` with that file and save [signatures.txt](../tests/fixtures/signatures.txt) unchanged at `tests/fixtures/signatures.txt`. Run `maraca run --frozen` from the project root. It checks the case inventory, 14 valid cases, 19 invalid cases and 14 wrong messages. It also checks digest-sized messages and the distinction between a zero-padded RSA modulus and a fixed-width signature.

For the **candidate** sources, start with the [Linux x86-64 setup](../CONTRIBUTING.md#first-build-on-linux). From the repository root:

```bash
python3 scripts/test_seed.py sig
python3 scripts/verify_linux.py --library sig
```

The first command builds the example and test as external Bazel consumers of separate `sig` and `crypto` modules. The second checks the production libraries, not the example. `#[partial]` functions have no postcondition equating the result to ECDSA or RSA verification. Neither the [standalone specifications nor the kernels](proofs.md) establish that equivalence.

For an independent check, put OpenSSL on `PATH` and run `go run scripts/check_sig_vectors.go`. On macOS 26 with Go 1.22.2, use `go run -ldflags=-linkmode=external scripts/check_sig_vectors.go` to avoid a missing `LC_UUID` load command. The check wraps the same keys as SubjectPublicKeyInfo, checks the ECDSA digest bytes and sets MGF1 and the exact salt length for PSS. Neither tool is linked into the library.

For a native Apple Silicon measurement with the [maintainer fork](proofs.md), set `RATTLE_ROOT` and run:

```bash
python3 scripts/build.py --layers crypto --target arm64-macos --o3 tests/test_sig.rt -o build/test_sig
build/test_sig --bench
```

Each time covers ten message verifications after a successful check, excluding fixture reads and hex decoding. This measures public test inputs, not constant-time behaviour.

Maraca v0.1.0 has no Linux ARM64 binary. For that target we used the maintainer fork and its standard library to cross-compile from macOS, then ran both binaries in Linux ARM64 containers. With the fork and Docker, run from the repository root:

```bash
python3 scripts/build.py --layers crypto --target aarch64-linux --o3 examples/sig/src/main.rt -o build/intro-arm64
python3 scripts/build.py --layers crypto --target aarch64-linux --o3 tests/test_sig.rt -o build/sig-arm64
docker run --rm --network none --platform linux/arm64 -v "$PWD/build:/work/build:ro" -v "$PWD/tests/fixtures:/work/tests/fixtures:ro" -w /work alpine:3.20 sh -ec 'build/intro-arm64; build/sig-arm64'
```

## What ships in 0.5.0

The only seed dependency is `rattle_tls_crypto = "^0.5.0"`, which has no seed dependencies. The frozen project resolved both at 0.5.0. The signature archive SHA-256 is `a5e445622f7bedfb0674b9b1c5181a31fc53545f20766b67fa21f12dadae9706`; crypto is `bcdcab1316cbe0afca7192f774c575380ff49a00f744da97ac9349927a927497`.

The signature sources match [48fd204](https://github.com/danieljohnmorris/rattle-tls/tree/48fd204e3f4a24b80ac4e59533567db22532a057/crates/sig), **not** the earlier `v0.5.0` Git tag. The archive includes `Seed.lock` and a generated public BUILD target referring to `@rattle_tls_crypto`. Maraca adds `MODULE.bazel` on installation. The repository BUILD target now also works at module root. The release already has the correct external label.

## Fixture provenance

Each line is `id profile verdict key digest-or-exponent message signature`. The last four fields are hex. These are selected interoperability examples, not a complete conformance suite or FIPS validation. The NIST records are public US government test data. The example uses published RFC values, not RFC text or code.

- [NIST ACVP ECDSA-SigVer-1.0](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ECDSA-SigVer-1.0): group 25 cases 174 and 170, group 37 cases 256 and 254. `prompt.json` SHA-256 `eb41243f151f14ecb8e906d5d20a2809262fa9d8442a48cb4299ced5e6f30f8b`, `expectedResults.json` `8a2b5e18f08cfa4846dcbc64c5f38bde94127c9549feeb42130acc4fcfa5f97e`. Encoded the points and integers as above and computed the message digests independently.
- [C2SP/Google Wycheproof](https://github.com/C2SP/wycheproof/tree/cb2308fa39a7451e03405ef4796d62dc9924d82d/testvectors_v1), [Apache-2.0](../LICENSE). Adapted the first group's public keys and cases from the [pinned files](../tests/fixtures/wycheproof.sha256). `wy-` IDs end in the source `tcId`. Case 3 is valid. The invalid cases are 149/150 for PKCS#1 and 62/94 for PSS, for SHA-256/384 respectively.
- [NIST CAVP RSA](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/dss/186-3rsatestvectors.zip), SHA-256 `8405aeb3572a4f98ed4b1a3ccb3f2f49e725462dd28ec4759d6a15d88855d19c`. The first SHA-384 signature in the 3072-bit section of `SigGenPSS_186-3.rsp` uses a 48-byte salt. Only the public inputs are included.
- `other-key` cases are local checks. They substitute the other digest profile's RSA public key of the same width or the corresponding public point from RFC 6979 A.2.5 or A.2.6.
