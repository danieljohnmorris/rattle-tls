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

For Maraca 0.1.3, see the [hybrid example](../examples/hybrid_share/README.md). Published 0.5.0 installs but fails default policy. The source example passes. Verifying the ML-KEM seed itself also checks its calls to `x25519_checked` and `x25519_public_key` in crypto. Their [partial contracts](proofs.md#production-x25519) are in source, not in crypto 0.5.0. Release crypto first and require that version or newer in the ML-KEM release.

For the NIST ACVP example, use a [clean Linux setup](../CONTRIBUTING.md#first-build-on-linux), then run `bash scripts/test_mlkem.sh`. It downloads digest-pinned public fixtures and runs the candidate in independent Bazel modules. To prepare the same inputs for the OpenSSL commands, run from the repository root:

```bash
repo=$PWD
cd "$(mktemp -d)"
bash "$repo/examples/mlkem/fixtures.sh"
```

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

Compared with [the source at de0332f](https://github.com/danieljohnmorris/rattle-tls/tree/de0332f0d6a0921bb13a58d1dad4ad8070e72563/crates), both installed trees matched byte for byte except for Maraca-generated `MODULE.bazel` files. The ML-KEM seed includes `Seed.toml`, `BUILD.bazel`, `proofs/Lib.antt` and `src/{lib,keccak,kem}.rt`. Its published `BUILD.bazel` refers to `//crates/crypto:rattle_tls_crypto`, a repository-relative target absent from the isolated seed. The generated module instead declares an external `rattle_tls_crypto` dependency. A registry proof badge does not certify FIPS 203 input/output equivalence.

The [source BUILD file](../crates/mlkem/BUILD.bazel) now uses `@rattle_tls_crypto//:rattle_tls_crypto` at the root of an installed seed. That change is not in the published 0.5.0 archive.
