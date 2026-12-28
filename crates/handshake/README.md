# rattle_tls_handshake

RFC 8446 TLS 1.3 client and server handshake state machines supporting AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, X25519, secp256r1 (P-256), `X25519MLKEM768` (`0x11ec`), `HelloRetryRequest`, mutual TLS, and 1-RTT PSK resumption.

- Zero C, zero `unsafe`
- Depends on `rattle_async_core`, `rattle_tls_aes`, `rattle_tls_core`, `rattle_tls_crypto`, `rattle_tls_kdf`, `rattle_tls_mlkem`, `rattle_tls_p256`, `rattle_tls_record`, `rattle_tls_wire`, `rattle_tls_x509`
