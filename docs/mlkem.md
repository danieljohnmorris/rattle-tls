# Using `rattle_tls_mlkem` without the TLS stack

In a Maraca project, run `maraca add rattle_tls_mlkem@0.5.0`. Use `add`, not `install`: this is a library, not a command. Import from `rattle_tls_mlkem` directly. You don't need `rattle_tls`, a TLS checkout, certificates or an async runtime.

**There is one required seed dependency.** The release declares `rattle_tls_crypto = "^0.5.0"` for X25519. Maraca resolves it even if you only use SHA3 or ML-KEM. The [consumer](../examples/mlkem/src/main.rt) imports only `rattle_tls_mlkem`.

## Which API do I need?

| Operation | Inputs | Result, in order |
| --- | --- | --- |
| `mlkem768_keygen` | `&d, &z` | Encapsulation key (1,184 bytes), decapsulation key (2,400) |
| `mlkem768_encaps` | Encapsulation key slice, `&m` | `Some((secret, ciphertext))` (32, 1,088 bytes) |
| `mlkem768_decaps` | Decapsulation key and ciphertext slices | `Some(secret)` (32 bytes) |
| `x25519mlkem768_client_keygen` | `&d, &z, &client_x_priv` | Client share (1,216 bytes), ML-KEM decapsulation key |
| `x25519mlkem768_server_encaps` | Client share slice, `&m, &server_x_priv` | `Some((server_share, secret))` (1,120, 64 bytes) |
| `x25519mlkem768_client_decaps` | Decapsulation key slice, `&client_x_priv`, server share slice | `Some(secret)` (64 bytes) |

The caller supplies fresh, independent 32-byte values from a cryptographic random source for `d`, `z`, `m` and each X25519 private key. Keep the client's original private key and decapsulation key for the response. Never reuse the example's public test values for real connections. Treat `None` as an error. ML-KEM uses implicit rejection: `Some` does not authenticate a ciphertext or peer.

For a TLS server, negotiate `GROUP_X25519MLKEM768` (`0x11ec`), pass the client's **key exchange bytes** to `x25519mlkem768_server_encaps`, return the server share and use the entire secret as the TLS 1.3 key exchange input. The helpers put ML-KEM first, followed by X25519, in both shares and the secret. Your TLS implementation still handles framing, negotiation, transcript, key schedule, authentication and Finished verification. The seed also exports `sha3_256`, `sha3_512`, `shake128` and `shake256`.

## Reproduce the consumer check

Use Bash, curl, `shasum`, `jq` and `xxd` on Apple Silicon macOS or x86-64 Linux. Save just [main.rt](../examples/mlkem/src/main.rt) in an empty directory and start a new shell there. The following uses a temporary home and the public [Maraca v0.1.0 release](https://github.com/apenugon/maraca/releases/tag/v0.1.0). Different CLI builds have reported the same version. Check the digest before executing; don't ignore a mismatch.

```bash
set -euo pipefail
example="$PWD/main.rt"
work=$(mktemp -d)
export HOME="$work/home"
mkdir -p "$HOME/bin" "$work/app"
export PATH="$HOME/bin:$PATH"
cd "$work/app"
case "$(uname -s)-$(uname -m)" in
  Darwin-arm64) platform=aarch64-darwin
    sha=36f5676076a8c9ce78aefb203b4e4b9c1a23b5024ffcf3db3d6c887398d86f10 ;;
  Linux-x86_64) platform=x86_64-linux
    sha=38a11b7f7fd15778858eaad3d5878c6c07ba266645d2a5474778ab86dcd5f463 ;;
  *) echo 'Use an Apple Silicon or Linux x86-64 build host.' >&2; exit 1 ;;
esac
curl -fsSL "https://github.com/apenugon/maraca/releases/download/v0.1.0/maraca-$platform" -o "$HOME/bin/maraca"
echo "$sha  $HOME/bin/maraca" | shasum -a 256 -c -
chmod +x "$HOME/bin/maraca"
maraca init --bin --name kem_demo
maraca add rattle_tls_mlkem@0.5.0
cp "$example" src/main.rt
maraca tree
maraca inspect rattle_tls_mlkem
```

The [NIST ACVP sample vectors](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) below are **two separate cases**: group 2, case 26 of each FIPS 203 data set. The example compares the complete generated keys, ciphertext and shared secrets, not just lengths. It also tests hybrid key agreement locally. That round trip is not a TLS handshake, a NIST hybrid vector, a formal proof or FIPS validation.

```bash
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files
for suite in keyGen encapDecap; do
  curl -fsSL "$base/ML-KEM-$suite-FIPS203/internalProjection.json" -o "$suite.json"
  case "$suite" in
    keyGen) fields='d z ek dk'
      sha=1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713 ;;
    encapDecap) fields='ek dk m c k'
      sha=42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055 ;;
  esac
  echo "$sha  $suite.json" | shasum -a 256 -c -
  for field in $fields; do
    jq -er --arg field "$field" '.testGroups[] | select(.tgId == 2 and .parameterSet == "ML-KEM-768") | .tests[] | select(.tcId == 26) | .[$field]' \
      "$suite.json" | xxd -r -p > "$suite.$field"
  done
done
```

Run from the same directory so `std::fs::read` can find the fixtures. Success prints `PASS: ML-KEM-768 ACVP and X25519MLKEM768 round trip` and exits 0.

### Apple Silicon macOS

Install the Xcode command line tools first. Activating the registry toolchain selects Maraca's native driver. No Bazel or local Rattle checkout is required.

```bash
maraca toolchain install 0.1.0 --target aarch64-darwin
maraca toolchain active
maraca run --frozen
```

The tested native compiler SHA-256 was `19244d8fb5cd976d070f26d284d96d2006d1ddbcb8a0aa39238a95c17826b86c`.

### Linux x86-64

This path uses Git, tar, the pinned upstream standard library and the same [community compiler binary](https://github.com/suryarajendhran/rattle-builds/releases/tag/rattle-3237c1496) as the [Linux contributor workflow](../CONTRIBUTING.md). It requires an x86-64-v3 CPU. It compiles the two installed seeds directly, avoiding the release's Bazel label issue below. `--unproved` is for this disposable runtime check only. No proof verdict covers the executable.

```bash
rev=3237c1496bb7566637d2bacf51c67d8c984d4e56
git init -q "$work/upstream"
git -C "$work/upstream" fetch --depth=1 https://github.com/anthropics/rattle.git "$rev"
git -C "$work/upstream" checkout -q --detach "$rev"
curl -fsSL https://github.com/suryarajendhran/rattle-builds/releases/download/rattle-3237c1496/rattle-x86_64-unknown-linux-musl.tar.gz -o compiler.tgz
echo '509ed75e6e466a3a7220822d75ddd119bac5bd3feea1ca69dd84c620b00d9859  compiler.tgz' | shasum -a 256 -c -
tar -xOf compiler.tgz rattle-x86_64-unknown-linux-musl/rattle > "$HOME/bin/rattle"
chmod +x "$HOME/bin/rattle"
lib="$work/upstream/rattle/library"
```

The following function is shared with the optional ARM64 cross-build. It uses only sources, not precompiled interfaces or a local build cache.

```bash
build_consumer() {
  local out=$1 seeds="$HOME/.maraca/cache/seeds"
  shift
  rattle build --unproved "$@" --crate-name kem_demo --output "$PWD/$out" \
    --threads 4 --library-crates core,os,access,heap,global,alloc,std \
    "core=$lib/core/src/lib.rt" \
    "os=$lib/os/src/lib.rt,core" \
    "global=$lib/global/src/lib.rt,core" \
    "access=$lib/access/src/lib.rt,core,os" \
    "alloc=$lib/alloc/src/lib.rt,core,global" \
    "heap=$lib/heap/src/lib.rt,core,os,access,alloc" \
    "std=$lib/std/src/lib.rt,core,os,access,heap,global,alloc" \
    "rattle_tls_crypto=$seeds/rattle_tls_crypto-0.5.0/src/lib.rt,core,std" \
    "rattle_tls_mlkem=$seeds/rattle_tls_mlkem-0.5.0/src/lib.rt,core,std,rattle_tls_crypto" \
    "kem_demo=$PWD/src/main.rt,core,std,rattle_tls_mlkem"
}
```

```bash
build_consumer kem_demo
./kem_demo
```

### Linux ARM64 from Apple Silicon

Neither the pinned Linux compiler nor the tested macOS registry compiler accepts `--target`. This extra check requires a separately built [ARM64 fork](https://github.com/danieljohnmorris/rattle/blob/45ec93dd19b6372979b1b9238ad756ad131e6266/rattle/bootstrap/macos/README.md) and Docker with Linux ARM64 support. Set `RATTLE_ROOT` to the fork checkout containing `build/rattle`. Use the `build_consumer` function above with the fork's standard library. Restore your normal Docker context if it depends on `HOME`.

```bash
export PATH="$RATTLE_ROOT/build:$PATH"
lib="$RATTLE_ROOT/rattle/library"
build_consumer kem-arm64 --target aarch64-linux
docker run --rm --network none --platform linux/arm64 -v "$PWD:/work:ro" -w /work alpine:3.20 ./kem-arm64
```

The ARM64 Linux run used a local fork compiler and standard library sources from `45ec93dd19b6372979b1b9238ad756ad131e6266`. It does not establish that the public Maraca bundle cross-compiles to ARM64 Linux.

## Independent OpenSSL check

Optional, with OpenSSL 4.1.0 on `PATH` (not LibreSSL). These commands use only the same public fixtures. The DER headers wrap the raw ML-KEM-768 keys as SubjectPublicKeyInfo and expanded-key PKCS#8 for OpenSSL. Each `cmp` must exit 0.

```bash
openssl genpkey -algorithm ML-KEM-768 -pkeyopt "hexseed:$(cat keyGen.d keyGen.z | xxd -p -c64)" -out demo.pem
openssl pkey -in demo.pem -outform DER | tail -c 2400 | cmp - keyGen.dk
openssl pkey -in demo.pem -pubout -outform DER | tail -c 1184 | cmp - keyGen.ek
(printf '308204b2300b0609608648016503040402038204a100' | xxd -r -p; cat encapDecap.ek) > public.der
(printf '30820978020100300b06096086480165030404020482096404820960' | xxd -r -p; cat encapDecap.dk) > private.der
openssl pkeyutl -encap -pubin -inkey public.der -pkeyopt "hexikme:$(xxd -p -c32 encapDecap.m)" -out ct -secret k
cmp ct encapDecap.c
cmp k encapDecap.k
openssl pkeyutl -decap -inkey private.der -in ct -out k2
cmp k2 encapDecap.k
```

## What 0.5.0 actually ships

The clean `maraca.lock` resolved both seeds from `https://maraca.dev` at `0.5.0`. `rattle_tls_crypto` has no further seed dependencies. The registry archive checksums were:

| Seed | SHA-256 |
| --- | --- |
| `rattle_tls_mlkem` | `7e7bbaae2d5476ea00d46722c968857a4828e499dfb0a938a8b8863ff6ed92e9` |
| `rattle_tls_crypto` | `bcdcab1316cbe0afca7192f774c575380ff49a00f744da97ac9349927a927497` |

Compared with [the source at de0332f](https://github.com/danieljohnmorris/rattle-tls/tree/de0332f0d6a0921bb13a58d1dad4ad8070e72563/crates), both installed trees matched byte for byte except for Maraca-generated `MODULE.bazel` files. The ML-KEM seed includes `Seed.toml`, `BUILD.bazel`, `proofs/Lib.antt` and `src/{lib,keccak,kem}.rt`. Its published `BUILD.bazel` refers to `//crates/crypto:rattle_tls_crypto`, a repository-relative target absent from the isolated seed. The generated module instead declares an external `rattle_tls_crypto` dependency. The native and direct builds above need no changes to the downloaded files. A registry proof badge does not certify FIPS 203 input/output equivalence.

The [source BUILD file](../crates/mlkem/BUILD.bazel) now uses `@rattle_tls_crypto//:rattle_tls_crypto` at the root of an installed seed. That change is not in the published 0.5.0 archive.
