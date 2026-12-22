# Contributing to `rattle-tls`

Thank you for helping improve `rattle-tls`!

## Hard Engineering & Verification Rules

1. **Plain `.rt` crate roots only** — never add `.rs` roots.
2. **Every crate strictly `<= 1,000 LOC`** — enforced by `python3 scripts/ci_check.py`.
3. **Zero C, zero `unsafe` pinning, zero `async fn` in traits** — keep cryptographic primitives pure Rattle and I/O traits borrowed-readiness (`poll_*(&pin mut self)`).
4. **Zero proof cheating** — never add `axioms`, `sorry`, `admit`, `postulate`, or weaken contracts to silence AnTT failures. Every new FSM invariant must ship with a negative mutation test in `scripts/prove.py`.
5. **Run all gates before opening a PR:**
   - `python3 scripts/ci_check.py`
   - `python3 scripts/prove.py --negative`
   - `test_crypto_vectors`, `test_tls_async`, `test_tls_sim_chaos`
   - `bash scripts/test_openssl_interop.sh`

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
diagnostic eleven times, then rechecks the original. Omitting `--negative` only
checks the positive build. A timeout, crash or unexpected diagnostic is a failure.
Keep specifications in the crate's `specs/`, proofs and invariants in `proofs/`,
and add targeted refusal cases with each new functional claim. See [scope](docs/proofs.md#production-sha-256).
