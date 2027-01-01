## Summary

- [ ] Plain `.rt` crate roots only, every crate within its LOC budget (`<= 1,000 LOC`, `<= 1,500 LOC` for `crates/sig`; `python3 scripts/ci_check.py`)
- [ ] Zero C, zero `unsafe` pinning, zero `async fn` in traits
- [ ] List commands, targets, results and anything you couldn't run. See [CONTRIBUTING.md](https://github.com/danieljohnmorris/rattle-tls/blob/main/CONTRIBUTING.md).
- [ ] For proof changes, name the contract, assumptions and negative control. For imported material, include source and licence notices.

Maintainers: run cross-target checks and relevant transport tests for changes that need them.
