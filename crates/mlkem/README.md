# `rattle_tls_mlkem`

Pure-Rattle FIPS 202 (SHA3 / SHAKE), FIPS 203 (ML-KEM-768), and TLS 1.3 `X25519MLKEM768` (`0x11ec`) hybrid key exchange.

## Scope

- **FIPS 202:** Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256.
- **FIPS 203:** ML-KEM-768 key generation, encapsulation, and decapsulation with implicit rejection and branchless `mlkem_ct_select_32`.
- **Hybrid Key Exchange:** `X25519MLKEM768` combining `rattle_tls_crypto` X25519 with ML-KEM-768 for TLS 1.3.

## Verification

- Verified with AnTT (`proofs/Lib.antt`) with zero axioms and zero proof holes.
- Checked for key-length and malformed-input contracts, standalone module isolation, and negative mutation refusals in CI.

## License

Apache-2.0
