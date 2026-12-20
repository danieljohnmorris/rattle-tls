# `rattle_tls_crypto`

Pure-Rattle, zero-C, zero-`unsafe` TLS 1.3 cryptography (`998 LOC`): SHA-256 (FIPS 180-4), HMAC-SHA256, HKDF-SHA256 & TLS 1.3 key schedule (RFC 5869 / RFC 8446), ChaCha20-Poly1305 AEAD (`0x1303`, RFC 8439), X25519 ECDH (RFC 7748), SHA-512, Ed25519 signing/verification (RFC 8032), and minimal DER X.509 certificate generation/parsing. Verified byte-for-byte against official NIST and RFC Known-Answer Test vectors.

Part of [`danieljohnmorris/rattle-tls`](https://github.com/danieljohnmorris/rattle-tls).
