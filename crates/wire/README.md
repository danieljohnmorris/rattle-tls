# rattle_tls_wire

Extended RFC 8446 TLS 1.3 wire codecs: 3-suite `ClientHello`/`ServerHello` (`0x1301`, `0x1302`, `0x1303`), `X25519` (`0x001d`) and `secp256r1` (`0x0017`) and `X25519MLKEM768` (`0x11ec`) key shares, `HelloRetryRequest` (`cookie`, `message_hash`), `CertificateRequest`/mTLS `Certificate`, `NewSessionTicket`, 1-RTT `pre_shared_key`, and variable-hash `Finished`/`CertificateVerify` builders.

- Zero C, zero `unsafe`
- Depends only on `rattle_tls_core`
- Verified with Rattle / AnTT specifications and proofs
