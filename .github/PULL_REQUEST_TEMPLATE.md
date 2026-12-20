## Summary

- [ ] Plain `.rt` crate roots only, every crate `<= 1,000 LOC` (`python3 scripts/ci_check.py`)
- [ ] Zero C, zero `unsafe` pinning, zero `async fn` in traits
- [ ] `python3 scripts/prove.py --negative` passes with `0 axioms`, `0 holes` and all mutations rejected
- [ ] Crypto KATs, 64-session async TLS, `SimCluster` MitM chaos, and OpenSSL interop pass
