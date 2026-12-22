# rattle_tls_x509

Parse a DER certificate, decode a PEM bundle, match a DNS name or check an ordered server or client chain against roots you choose. No TLS connection or async runtime is needed.

```sh
maraca add rattle_tls_x509@0.5.0
```

Import `rattle_tls_x509` directly. Maraca resolves `rattle_tls_core`, `rattle_tls_crypto` and `rattle_tls_sig`. The published seed runs with the native Maraca compiler under an explicit `proved` evaluation policy. The default `used_functional` policy refuses calls such as `decode_pem_blocks` because they have no functional postcondition. The 0.5.0 archive also lacks standalone Bazel labels. This source fixes the labels, not the policy refusal.

The [offline P-384 example](https://github.com/danieljohnmorris/rattle-tls/blob/main/examples/x509/src/main.rt) decodes one known PEM root, adds it with `RootCertStore::add_der` and calls `verify_chain` with `[leaf, intermediate]`, a DNS name and Unix time in seconds. Use `verify_client_chain` for client authentication without a hostname. A parsed certificate or a valid signature alone establishes no trust.

Read the [installation guide and coverage matrix](https://github.com/danieljohnmorris/rattle-tls/blob/main/docs/x509.md) before using it. This is not a general WebPKI verifier. There is no revocation check, general path builder or native Keychain integration. The production policy predicates have contracts; the parser and chain decisions are runtime-tested, not proved equivalent to a standard.
