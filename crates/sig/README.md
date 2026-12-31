# rattle_tls_sig

Verify ECDSA P-256/SHA-256, P-384/SHA-384 and RSA PKCS#1 v1.5 or PSS signatures with SHA-256 or SHA-384. `maraca add rattle_tls_sig` pulls in `rattle_tls_crypto`, not the TLS stack or an async runtime.

For P-384, `ecdsa_p384_verify(key, message, signature)` takes a 97-byte uncompressed SEC 1 point, the original message and a DER signature. Reject `false`. A `true` result doesn't establish trust in the key. This package doesn't sign or validate certificate chains.

In the current sources the two P-384 verifiers have functional postconditions. The P-256 and RSA verifiers lack them, and so does everything in the published 0.5.0. Maraca's `used_functional` policy rejects calls without one. See the [consumer guide](https://github.com/danieljohnmorris/rattle-tls/blob/main/docs/sig.md) for the runtime example, input formats, supported profiles and verification limits.
