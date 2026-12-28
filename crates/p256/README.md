# rattle_tls_p256

Pure-Rattle, branchless constant-time fixed-width `[u32; 8]` NIST P-256 (`secp256r1`) field and scalar arithmetic, Renes-Costello-Batina complete point addition, P-256 ECDHE (`0x0017`), RFC 6979 deterministic ECDSA P-256 signing, and PKCS#8/SEC1 key parsing.

- Zero C, zero `unsafe`, zero heap allocations in scalar/field hot paths
- Depends only on `rattle_tls_crypto`
- Verified with Rattle / AnTT specifications and proofs
