# Certificate signature fixtures

These are public test certificates, not production trust anchors. Each PEM is an unchanged upstream file, renamed here. The upstream path is the case identifier; SHA-256 covers the whole PEM, including its final newline. No keys or generation scripts are needed.

- **R**: Joseph Birr-Pixton and the rustls contributors, [rustls `test-ca/` at `b99155a4332a0fe7da78661da8b1c1a18d4130bb`](https://github.com/rustls/rustls/tree/b99155a4332a0fe7da78661da8b1c1a18d4130bb/test-ca). We use the [Apache-2.0 option](https://github.com/rustls/rustls/blob/b99155a4332a0fe7da78661da8b1c1a18d4130bb/LICENSE).
- **B**: The BoringSSL Authors, [BoringSSL `crypto/x509/test/` at `44fd7610cb31e1be32736ed9028073f446cc6976`](https://github.com/google/boringssl/tree/44fd7610cb31e1be32736ed9028073f446cc6976/crypto/x509/test), [Apache-2.0](https://github.com/google/boringssl/blob/44fd7610cb31e1be32736ed9028073f446cc6976/LICENSE).

The [repository licence](../../../../LICENSE) includes the Apache-2.0 terms.

| File | Source and case | Expected certificate signature | PEM SHA-256 |
| --- | --- | --- | --- |
| `ed25519-root.pem` | R `eddsa/ca.cert` | Ed25519 | `794b2734444ac6b9b1d63bd202759fc770bcd3c5a48322d203b5502e28db6c9a` |
| `p256-root.pem` | B `basic_constraints_ca_pathlen_0.pem` | ECDSA P-256 / SHA-256 | `1a22d2d092be2f0064ea1dbd6878750770746a73f04ff6f210f2c563279a90f1` |
| `p384-root.pem` | R `ecdsa-p384/ca.cert` | ECDSA P-384 / SHA-384 | `72a092a45b3b25d0e152a199f759b00d5ad46060c6bc75bbded702088b421c82` |
| `p384-intermediate.pem` | R `ecdsa-p384/inter.cert` | ECDSA P-384 / SHA-384 | `a265f23f58abaefe8ee6d840077bc8075028471edfa6b480ecbb7fc1c695a068` |
| `p384-leaf.pem` | R `ecdsa-p384/end.cert` | ECDSA P-384 / SHA-384 | `dc6824af4db61d1b223130fa933276209f05ae0f661caf4c987f9418c3062800` |
| `pkcs1-sha256.pem` | R `rsa-2048/ca.cert` | RSA-2048 PKCS#1 v1.5 / SHA-256 | `ff007992ecb5f95990f9587b4ddd7902b90b32727c439b1268327a18dc02c009` |
| `pkcs1-sha384.pem` | R `rsa-3072/ca.cert` | RSA-3072 PKCS#1 v1.5 / SHA-384 | `6ba6919b80e8f19ea87229161d276fb029ec995c92254da519c7fe008531d2d3` |
| `pkcs1-sha512.pem` | R `rsa-4096/ca.cert` | RSA-4096 PKCS#1 v1.5 / SHA-512, unsupported by Rattle | `3a4ec82f46b934da842e8503a3b55d1917ce56ca5e4a6a9ad322a4802b62919c` |
| `pss-sha256.pem` | B `pss_sha256.pem` | RSA-2048 PSS / SHA-256 | `93a2bbdeae86454b33baaa063eb22d822ac1c0c3844157e2c65b1a9131aa08f6` |
| `pss-sha384.pem` | B `pss_sha384.pem` | RSA-2048 PSS / SHA-384 | `6fb14432312951db105131e88859e2d29eee756a2323a5c44101383c311bf961` |

## Expected results

[`test_x509_profiles.rt`](../../../test_x509_profiles.rt) checks nine valid signatures across seven supported profiles. The SHA-512 control must parse as `SigAlg::Unsupported` and fail signature verification. Changing the final signature byte of each supported certificate must leave the certificate parseable but fail verification. The consumer also rejects incomplete PEM and DER.

The P-384 leaf is signed by the intermediate, which is signed by the root. At Unix time `1735689600` (2025-01-01 UTC), trust only `p384-root.pem` and present `[leaf, intermediate]`. `second.testserver.com` must match a DNS SAN, not the subject CN `testserver.com`. `not.testserver.com` must return `HostnameMismatch`. The root's public key must not verify the leaf directly.

All other signatures are self-signatures, including the P-384 root. The P-256 CA has an explicit path length of zero. Both PSS certificates are **non-CA** test vectors with `rsaEncryption` keys, matching MGF1 hashes, standard trailers and 32/48-byte salts respectively. Their start year is 0000, which Rattle represents as Unix zero. These cases check certificate signatures, not TLS `CertificateVerify`, trust in a public website, or general PSS parameter validation.

## Independent checks

From the repository root with Go 1.21+ and OpenSSL 3+ on `PATH`:

```sh
go run scripts/check_x509_profiles.go
```

Go checks parsed fields and verifies each signature directly, including self-signatures and the SHA-512 control. It must reject all ten changed signatures. OpenSSL uses `verify -check_ss_sig` with explicit fixture trust and no default CA sources. Both references must accept all ten original signatures and verify the P-384 DNS path at the fixed time. To inspect the field values and DER offsets separately:

```sh
openssl x509 -in tests/fixtures/x509/profiles/pss-sha384.pem -noout -text
openssl asn1parse -in tests/fixtures/x509/profiles/p384-leaf.pem
```
