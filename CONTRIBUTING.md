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

## Production SHA-256

Use a fresh checkout on x86-64 Linux (x86-64-v3, Git, curl, tar, coreutils,
Python 3.11+, and network access to GitHub and Bazel). From the repository root:

```sh
bash scripts/setup_linux.sh
python3 -m unittest discover -s scripts -p test_prove_crypto.py
python3 scripts/prove_crypto.py --rattle .rattle/rattle --negative
```

`toolchain/pin.env` pins the public anthropics/rattle source, Bazel 9.3.1 and
a SHA-256 checked **community** Linux compiler from suryarajendhran/rattle-builds.
The digest identifies that binary; it does not establish reproducible compilation
from source. No separate AnTT install is needed for this job. Use a dedicated
checkout, not an existing compiler development tree. The source pin rejects
tracked changes and any extra files, including ignored files, apart from the
checked `rattle/build/rattle` executable.

The driver uses a new temporary workspace and output base, ignores Bazel RC files
and shares local actions only within this run. It checks the production library,
changes one implementation expression at a time, requires the corresponding proof
diagnostic for eleven SHA-256 and five [X25519](docs/proofs.md#production-x25519)
changes, then rechecks the original. Omitting `--negative` only
checks the positive build. A timeout, crash or unexpected diagnostic is a failure.
Keep specifications in the crate's `specs/`, proofs and invariants in `proofs/`,
and add targeted refusal cases with each new functional claim. See [scope](docs/proofs.md#production-sha-256).

## Production P-384

With the same setup, `python3 scripts/prove_sig.py` checks the signature library and its
seventeen refusal cases. See [scope](docs/proofs.md#production-ecdsa-p-384-verification).

## Reproduce CI

The first command below checks the production libraries `core`, `crypto`, `sig` and `x509` with their declared contracts. It also builds and runs the separate `core`, `advanced` and `x509` verification kernels and checks that all 20 mutations leave the intended function unproved. The test binaries use `build --unproved` for runtime checks only. Run them in a disposable environment.

```sh
python3 scripts/verify_linux.py
python3 scripts/build.py --upstream --target x86_64-linux --layers crypto tests/test_wycheproof_kats.rt -o build/kats
build/kats
python3 scripts/test_seed.py sig
# Go 1.21+ and OpenSSL 3+ on PATH. The certificate inputs are in the checkout.
go run scripts/check_sig_vectors.go
go run scripts/check_x509_profiles.go
go run scripts/check_x509_chains.go
python3 scripts/test_seed.py x509
# ML-KEM also needs jq, xxd and libdigest-sha-perl.
bash scripts/test_mlkem.sh
bash scripts/check_hybrid_share.sh
```

For the X.509 production checks alone, run `python3 scripts/verify_linux.py --library x509`. The [standalone tests](docs/x509.md) run separately from those proofs. If you change a certificate, document the upstream revision, case, licence and expected verdict, then update `tests/fixtures/x509/SHA256SUMS`. Never include private keys.

To check the standalone mathematical specifications in `specs/`, install rustup and run:

```sh
rustup toolchain install nightly-2026-08-15 --profile minimal
rustup run nightly-2026-08-15 cargo build --manifest-path .rattle/antt/Cargo.toml --target-dir "$PWD/build/antt" --release --locked --package antt --config 'profile.release.lto=false' --config 'profile.release.codegen-units=16'
python3 scripts/check_antt_specs.py
```

The last command also checks that AnTT rejects a deliberately false fatal-alert claim. Neither the standalone specs nor the kernels prove that a production function implements a particular mathematical definition. For that, show how the function's contract refers to the specification and check the crate containing the function.

Keep Cargo outputs outside `.rattle`: even ignored files invalidate the compiler pin. To evaluate a [source bootstrap](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source), use another fresh checkout of that revision on x86-64 Linux with AVX2 and 32 GiB RAM. Run `./bootstrap.sh` from its `rattle/` directory without a prebuilt argument. Upstream estimates four to six hours on 12 cores. Check final-stage agreement and repeat the production checks before proposing a new pin. The current runner accepts only the recorded digests.

The [cross-target commands](docs/proofs.md) use a separate [Rattle fork](https://github.com/danieljohnmorris/rattle/tree/45ec93dd19b6372979b1b9238ad756ad131e6266/rattle/bootstrap/macos) with `prove_macos.py`, a built compiler and a logic cache. They are maintainer checks for Apple Silicon macOS, Linux ARM64 and Linux x86-64. Set `RATTLE_ROOT` to that checkout. Upstream Rattle does not support `--target` or the macOS driver.

## Before submitting human or AI-assisted changes

Read the [security policy](SECURITY.md) and [claims](docs/claims.md) first.
Keep suspected vulnerabilities, their tests and logs out of public branches
and hosted CI until the maintainers agree on disclosure. Never paste secrets
into prompts, logs, fixtures or examples. Use synthetic test data.

- Describe changes to trust assumptions, who owns each secret, and cleanup
  on error or cancellation. Get explicit maintainer approval before changing
  a cryptographic design. Keep peer authentication and OS entropy enabled in
  production examples; propagate failures instead of retrying insecurely.
- Record dependency origins and digests. Run `python3 scripts/ci_check.py`
  and `python3 scripts/test_ci_check.py` with Python 3.11 or newer. The
  checkout uses `^0.5.0` for sibling seeds and `^0.8.0` for async core.
  Check registry availability and existing frozen consumers before proposing
  a floor change. Don't copy local release-stage paths into a seed.
- Add a regression that checks the observable result. Rerun affected
  proofs and runtime cases on the exact revision. A compiler or flag change
  also requires new target-specific generated-code checks. Record skipped
  targets explicitly. Request independent review of consequential changes;
  an automated review does not replace a specialist assessment.

## Sending a change

- Keep the public API compatible. Discuss changes to signatures, dependencies or behaviour before reorganising a crate. Use `.rt` roots, pure Rattle, no C or unsafe pinning, and `poll_*` rather than `async fn` in traits. CI counts all `.rt` lines under each crate's `src/` against 1,000 (1,500 for `crates/sig`). Flag a tight budget early rather than compressing code.
- For a functional proof, identify the implementation under `crates/<name>/src/`, the definition it should match and any assumptions. Rattle looks for crate specifications in `specs/` and proof answers in `proofs/` beside `src/`. Keep existing vectors in `tests/`. Don't weaken a contract, add an axiom or leave holes to get a passing build. Include a negative control for new state-machine invariants in `scripts/prove.py`.
- Link the relevant [claim](docs/claims.md). Include the commands, targets, results and checks you couldn't run. For transport changes, include the relevant `test_tls_async`, `test_tls_sim_chaos` and `bash scripts/test_openssl_interop.sh` results when available.
- Identify any imported material, source revision, authors and terms. For MIT material, keep the original copyright and full permission notice with the imported files, including in distributed packages. Flag any exceptions to the project's [Apache-2.0 licence](LICENSE) in the PR.

Report suspected vulnerabilities [privately](SECURITY.md#reporting-a-vulnerability). Public issues are fine for non-sensitive proof gaps.
