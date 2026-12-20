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
