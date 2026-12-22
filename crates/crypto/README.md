# `rattle_tls_crypto`

Pure Rattle primitives: SHA-256/384/512, HMAC-SHA256, HKDF-SHA256, ChaCha20-Poly1305, X25519, Ed25519 and selected DER helpers. The TLS traffic key schedule is in `rattle_tls_kdf`.

The [SHA-256 proof](https://github.com/danieljohnmorris/rattle-tls/blob/main/docs/proofs.md#production-sha-256) establishes termination and equality to a model for the source implementation. It does not cover other primitives. Published 0.5.0 lacks those SHA-256 contracts.

The separate [X25519 proof](https://github.com/danieljohnmorris/rattle-tls/blob/main/docs/proofs.md#production-x25519) checks returned bytes against the provider's fixed-width operations. Public keys use base 9. Checked exchange returns `None` for all-zero shared bytes and preserves every other result. These contracts are partial, not a termination proof or a proof of the field representation. They are absent from 0.5.0.

Part of [`danieljohnmorris/rattle-tls`](https://github.com/danieljohnmorris/rattle-tls).
