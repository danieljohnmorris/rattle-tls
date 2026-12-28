# rattle_tls_record

RFC 8446 §5 TLS 1.3 record layer framing, AEAD protection/unprotection (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), content-type padding, and sequence-number nonce derivation.

- Zero C, zero `unsafe`
- Depends on `rattle_tls_aes`, `rattle_tls_core`, `rattle_tls_crypto`, `rattle_tls_kdf`, `rattle_tls_p256`, `rattle_tls_x509`
