# Hybrid key shares without a TLS dependency

`rattle_tls_mlkem` depends only on the `rattle_tls_crypto` seed for X25519.
No `rattle_tls`, certificates or async runtime are needed. [main.rt](src/main.rt)
is a local client/server exchange with public test values, not a handshake or
production randomness source.

## Published 0.5.0

With [Maraca 0.1.3](https://github.com/apenugon/maraca/releases/tag/v0.1.3)
and its public Rattle 0.1.0 toolchain, from the repository root:

```sh
example="$PWD/examples/hybrid_share/src/main.rt"
cd "$(mktemp -d)"
maraca new app
cd app
maraca add rattle_tls_mlkem@0.5.0
cp "$example" src/main.rt
maraca tree
maraca audit --frozen
maraca run --frozen
```

Installation resolves both seeds at 0.5.0. **Expect E2001 on run**, not a
successful build: default `used_functional` checks the called functions for
`ensures` contracts. The published hybrid functions lack them. The registry
proof flag does not mean functional equivalence to FIPS 203. Keep application
policy intact and check `maraca audit --frozen --json` actually lists the three
called functions. An empty call inventory is not evidence of compatibility.
A separate problem affects isolated Bazel modules: 0.5.0 looks
for `//crates/crypto` inside the installed ML-KEM seed. The source fix resolves
that dependency externally at the module root; it needs a new release to reach
registry consumers and cannot itself fix E2001.

## Try the unreleased contracts

From the repository root with the public Maraca toolchain installed, create a
separate application. Keep the default `used_functional` policy. This uses the
source ML-KEM seed and the registry crypto dependency, not a new registry release.
The application audit checks the hybrid API. Running `maraca verify` inside
the ML-KEM seed itself checks a different boundary: the calls to
`x25519_public_key` and `x25519_checked` in crypto 0.5.0 lack functional
postconditions. This checkout includes both [provider contracts](../../docs/proofs.md#production-x25519).
The ML-KEM release must require a crypto release containing those contracts.
To verify the pair locally without changing either checkout or the registry:

```sh
(
  set -eu
  unset CDPATH
  TMPDIR=$(cd -P -- "${TMPDIR:-/tmp}" && pwd -P)
  export TMPDIR
  pair=$(mktemp -d)
  trap 'rm -rf "$pair"' EXIT
  cp -R crates/crypto crates/mlkem "$pair/"
  cd "$pair/mlkem"
  sed 's|^rattle_tls_crypto = .*|rattle_tls_crypto = { path = "../crypto" }|' Seed.toml > Seed.local
  grep -Fx 'rattle_tls_crypto = { path = "../crypto" }' Seed.local
  mv Seed.local Seed.toml
  maraca verify --json
  maraca audit --frozen --json
)
```

Expect both X25519 functions in the seed audit, each at two sites in `src/kem.rt`.
The Linux check audits those four calls against unpacked crypto separately from
the application. To test the application boundary against the registry crypto dependency:

```sh
repo="$PWD"
cd "$(mktemp -d)"
maraca new app
cd app
cp "$repo/examples/hybrid_share/src/main.rt" src/main.rt
printf 'rattle_tls_mlkem = { path = "%s/crates/mlkem" }\n' "$repo" >> maraca.toml
maraca lock
maraca audit --frozen --json
maraca run --frozen
```

Expect all three hybrid functions in `called_fns`, no policy violations, and
`PASS: hybrid shares, length refusals and shared secret agreement`. This test
uses public fixed inputs. A policy pass reports **contract presence**, not
independent proof checking or a guarantee of cryptographic correctness.

On return, `mlkem768_keygen` produces 1,184 and 2,400 bytes; hybrid client
key generation produces 1,216 and 2,400. Raw encapsulation rejects a key of
the wrong length, raw decapsulation rejects a wrong-length key or ciphertext,
and hybrid helpers reject a wrong-length peer share or client decapsulation
key. These are partial correctness contracts. They do not establish termination,
absence of panics, key contents, success on every well-sized input or FIPS 203
equivalence.

## Verify the unpacked seeds on x86-64 Linux

Use the [Linux prerequisites](../../CONTRIBUTING.md#production-sha-256), GNU tar
and access to maraca.dev. The script downloads hash-pinned Maraca 0.1.3 and uses
an isolated home for the dependency audit.
From a clean checkout:

```sh
bash scripts/setup_linux.sh
bash scripts/check_hybrid_share.sh
```

The script packs and extracts both seeds separately. It checks the three called
functions with default Maraca policy against unpacked ML-KEM and registry crypto.
Separately, it generates Bazel modules from the two unpacked manifests and
requires full library theorem and typing outputs for each. The external
example then runs as a separate **unproved runtime test**.
It checks both share sizes, rejects short and long shares and a truncated key,
and compares all 64 secret bytes. A failed check exits nonzero. These local
archives test module boundaries, not registry installation or publication.

## Server integration

1. Negotiate group `0x11ec` and parse the selected `KeyShareEntry`. Pass just
   its 1,216 key exchange bytes (1,184 ML-KEM, then 32 X25519) to
   `x25519mlkem768_server_encaps(client_share, &coin, &server_x_priv)`.
   Generate both 32-byte values independently with a CSPRNG for each handshake.
   A client also needs independent fresh `d`, `z` and X25519 private key inputs.
2. Abort on `None`. On `Some((reply, secret))`, send the 1,120-byte reply
   (1,088 ciphertext, then 32 public key) and feed the **whole** 64-byte secret
   (ML-KEM first) into the TLS 1.3 key schedule. Never log secret material.
   Successful decapsulation does not authenticate the peer.
3. The caller owns negotiation, retry and PSK paths, transcript, authentication
   and Finished. A server like [rattle-web](https://github.com/hikashop-nicolas/rattle-web/tree/747b12a4df1f3e1b9388ab6d7675d9bf5f12ee70/tls)
   needs new framing and proof cases for its existing 32-byte X25519 path.
   The helpers take plain byte arrays, not `Secret8`. Agree a reviewed secret
   representation and functional contract boundary before linking them into a
   total, proved server. This example does not provide that boundary.
