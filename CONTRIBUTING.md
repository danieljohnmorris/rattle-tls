# Contributing to rattle-tls

For a change to one crate, start with its tests and proofs. You don't need a registry token or the async runtime for the Linux checks. To use a single package, see [X.509](docs/x509.md), [signature verification](docs/sig.md) or [ML-KEM](docs/mlkem.md).

## First build on Linux

Use x86-64 Linux with AVX2, 16 GiB of RAM and at least 10 GB of free disk. On Ubuntu 24.04, install Git, curl, Bash, Python 3.12, GCC and the usual build tools (`build-essential`, `unzip`, `zip`). Run from the repository root.

```sh
git clone https://github.com/danieljohnmorris/rattle-tls.git
cd rattle-tls
bash scripts/setup_linux.sh
python3 scripts/ci_check.py
python3 scripts/test_verification.py
python3 scripts/build.py --upstream --target x86_64-linux --layers crypto tests/test_crypto_vectors.rt -o build/vectors
build/vectors
python3 scripts/verify_linux.py --library crypto
```

The setup script checks out [Anthropic's sources](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56) under `.rattle/`. It checks the SHA-256 digests of Bazel 9.3.1 and a [community compiler build](https://github.com/suryarajendhran/rattle-builds/releases/tag/rattle-3237c1496) against [the pins](toolchain/pin.env). The compiler is a trusted input. A checksum identifies the binary but doesn't establish how it was built. To bootstrap from source instead, follow [upstream's instructions](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source) in a fresh `.rattle` checkout at that revision. Keep the source-built executable at `.rattle/rattle/build/rattle` and put Bazel 9.3.1 at `build/downloads/bazel` instead of running the setup script.

## Reproduce CI

The first command below checks the production libraries `core`, `crypto`, `sig` and `x509` with their declared contracts. It also builds and runs the separate `core`, `advanced` and `x509` verification kernels and checks that all 19 mutations leave the intended function unproved. The test binaries use `build --unproved` for runtime checks only. Run them in a disposable environment.

```sh
python3 scripts/verify_linux.py
python3 scripts/build.py --upstream --target x86_64-linux --layers crypto tests/test_wycheproof_kats.rt -o build/kats
build/kats
python3 scripts/test_seed.py sig
# Go 1.21+ and OpenSSL 3+ on PATH. The certificate inputs are in the checkout.
go run scripts/check_x509_profiles.go
go run scripts/check_x509_chains.go
python3 scripts/test_seed.py x509
# ML-KEM also needs jq, xxd and libdigest-sha-perl.
bash scripts/test_mlkem.sh
```

For the X.509 production checks alone, run `python3 scripts/verify_linux.py --library x509`. The [standalone tests](docs/x509.md) run separately from those proofs. If you change a certificate, document the upstream revision, case, licence and expected verdict, then update `tests/fixtures/x509/SHA256SUMS`. Never include private keys.

To check the standalone mathematical specifications in `specs/`, install rustup and run:

```sh
rustup toolchain install nightly-2026-08-15 --profile minimal
rustup run nightly-2026-08-15 cargo build --manifest-path .rattle/antt/Cargo.toml --release --locked --package antt --config 'profile.release.lto=false' --config 'profile.release.codegen-units=16'
python3 scripts/check_antt_specs.py
```

The last command also checks that AnTT rejects a deliberately false fatal-alert claim. Neither the standalone specs nor the kernels prove that a production function implements a particular mathematical definition. For that, show how the function's contract refers to the specification and check the crate containing the function.

The [cross-target commands](docs/proofs.md) use a separate [Rattle fork](https://github.com/danieljohnmorris/rattle/tree/45ec93dd19b6372979b1b9238ad756ad131e6266/rattle/bootstrap/macos) with `prove_macos.py`, a built compiler and a logic cache. They are maintainer checks for Apple Silicon macOS, Linux ARM64 and Linux x86-64. Set `RATTLE_ROOT` to that checkout. Upstream Rattle does not support `--target` or the macOS driver.

## Sending a change

- Keep the public API compatible. Discuss changes to signatures, dependencies or behaviour before reorganising a crate. Use `.rt` roots, pure Rattle, no C or unsafe pinning, and `poll_*` rather than `async fn` in traits. CI counts all `.rt` lines under each crate's `src/` against 1,000. Flag a tight budget early rather than compressing code.
- For a functional proof, identify the implementation under `crates/<name>/src/`, the definition it should match and any assumptions. Rattle looks for crate specifications in `specs/` and proof answers in `proofs/` beside `src/`. Keep existing vectors in `tests/`. Don't weaken a contract, add an axiom or leave holes to get a passing build. Include a negative control for new state-machine invariants in `scripts/prove.py`.
- Link the relevant [claim](docs/claims.md). Include the commands, targets, results and checks you couldn't run. For transport changes, include the relevant `test_tls_async`, `test_tls_sim_chaos` and `bash scripts/test_openssl_interop.sh` results when available.
- Identify any imported material, source revision, authors and terms. For MIT material, keep the original copyright and full permission notice with the imported files, including in distributed packages. Flag any exceptions to the project's [Apache-2.0 licence](LICENSE) in the PR.

Report suspected vulnerabilities [privately](SECURITY.md#reporting-a-vulnerability). Public issues are fine for non-sensitive proof gaps.
