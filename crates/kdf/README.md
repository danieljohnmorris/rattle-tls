# rattle_tls_kdf

Pure-Rattle RFC 2104 HMAC-SHA384, RFC 5869 HKDF-SHA384, and complete RFC 8446 §7.1 TLS 1.3 Key Schedule for both SHA-256 (`0x1301`/`0x1303`) and SHA-384 (`0x1302`), including RFC 8446 §4.2.11.2 / §4.6.1 1-RTT PSK resumption and binder derivation.

- Zero C, zero `unsafe`
- Depends only on `rattle_tls_crypto`
- Verified with Rattle / AnTT specifications and proofs
