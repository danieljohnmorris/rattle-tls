# Offline X.509 chains

These 21 public P-256 certificates come from [C2SP/x509-limbo, `limbo.json` at `5a527272010712a5f27ba70eaacb3cc3e72f30cd`](https://github.com/C2SP/x509-limbo/blob/5a527272010712a5f27ba70eaacb3cc3e72f30cd/limbo.json). The [suite](https://github.com/C2SP/x509-limbo/blob/5a527272010712a5f27ba70eaacb3cc3e72f30cd/README.md) was created by Trail of Bits and is maintained by C2SP contributors. [Apache-2.0](https://github.com/C2SP/x509-limbo/blob/5a527272010712a5f27ba70eaacb3cc3e72f30cd/LICENSE), also included in the [project licence](../../../../LICENSE). Only certificate fields were extracted, split into named PEMs with a final LF. No certificate was reissued or modified.

Read `leaf`, `issuers` and `anchor` as `.pem` filenames. These are respectively `peer_certificate`, `untrusted_intermediates` (zero-based indices, shown in **leaf-first** consumption order) and `trusted_certs[0]`. The roots share a subject CN, `x509-limbo-root`, but have different keys. Never install them in a system trust store.

| Limbo ID | Leaf | Issuers | Anchor | Upstream result | Local check |
| --- | --- | --- | --- | --- | --- |
| `webpki::san::leftmost-wildcard-san` | `wildcard` | — | `wildcard-root` | SUCCESS | `*.example.com` accepts `api.example.com`, ASCII case changes and one trailing dot; `example.com` (also the CN), `a.b.example.com` and `api.example.org` give `HostnameMismatch`. Server only. |
| `rfc5280::eku::ee-wrong-eku` | `client` | — | `client-root` | FAILURE | `clientAuth` succeeds without a name. This leaf as server and `wildcard` as client give `InvalidExtendedKeyUsage`. |
| `pathlen::ee-with-intermediate-pathlen-0` | `server` | `intermediate` [0] | `server-root` | SUCCESS | Path length zero allows a leaf. Swapping the peers puts a CA with `keyCertSign` but no `digitalSignature` first; its DNS SAN matches, but `InvalidKeyUsage` is required. |
| `rfc5280::validity::expired-leaf` | `window` | `window-ca` [0] | `window-root` | FAILURE | Only the leaf changes validity at 1514764800 and 1609459200. Accept both endpoints; a second outside either gives `ExpiredOrNotYetValid`. |
| `rfc5280::intermediate-ca-without-ca-bit` | `nonca` | `nonca-issuer` [0] | `nonca-root` | FAILURE | `CA:FALSE` despite `keyCertSign`: `InvalidCaConstraints`. |
| `pathlen::intermediate-violates-pathlen-0` | `pathlen` | `pathlen-lower` [1], `pathlen-upper` [0] | `pathlen-root` | FAILURE | Upper CA permits no subordinate CA: `InvalidCaConstraints`. |
| `rfc5280::root-inconsistent-ca-extensions` | `ku` | — | `ku-root` | FAILURE | `CA:TRUE` without `keyCertSign` gives `UnknownIssuer` as anchor and `InvalidKeyUsage` when supplied as peer to an empty store. |
| `webpki::san::no-san` | `cn` | — | `cn-root` | FAILURE | With no SAN, this API accepts `example.com` via the CN but rejects `api.example.com`. This is a local policy contrast, not a Limbo pass. |

The [Rattle consumer](../../../test_x509_chains.rt) uses Unix time `1710460800` (2024-03-15 00:00:00 UTC) except for the four window checks. Its default DNS name is `example.com`. It uses a two-root PEM bundle for the direct server and client, individual DER anchors elsewhere and no OS roots. It requires the returned leaf CN and non-CA status on success. Missing issuer, missing trust, a same-name wrong anchor and a peer-supplied real root under the wrong anchor give `UnknownIssuer`; a same-name wrong **peer** key gives `BadSignature`. An empty list gives `EmptyChain`, invalid DER `MalformedCert`, a repeated subject at depth eight `InvalidCaConstraints`, and a ninth peer `ChainTooLong`. The depth check does not claim an eight-certificate valid path.

The suite also configures `nonca-issuer` and `pathlen-upper` as the only local anchors instead of sending them as peers. Neither can close its path: the former isn't a CA, the latter permits no subordinate CA. Both calls must return `UnknownIssuer`.

The P-384/SHA-384 server, client and IP cases reuse [the rustls fixtures](../profiles/README.md) `p384-leaf`, `p384-intermediate`, `p384-root` from that directory. `second.testserver.com` matches the second DNS SAN. The leaf has no EKU restriction. The IP SAN `198.51.100.1` is not a DNS name and gives `HostnameMismatch` here.

## Independent comparison

From the repository root run `go run scripts/check_x509_chains.go` with Go and OpenSSL 3+ on `PATH`. The [checker](../../../../scripts/check_x509_chains.go) uses `crypto/x509` with a new root pool and `openssl verify` with `-trusted` and all default CA sources disabled. Each has its own expected results. A missing command, unsupported option, input error or unrelated OpenSSL failure does not count as an expected rejection.

The 20 comparisons include 19 common cases and one policy contrast: Go and OpenSSL's IP-aware checks accept `198.51.100.1`. The Rattle-only checks include ordered peer and depth rules, key usage controls, empty/malformed input, and policies not portable across reference tools. Go does not use a legacy CN for a missing SAN. OpenSSL 4.1.0 rejected the CN-only name and declined the dotted hostname argument; the latter is not a certificate verdict. The exact `notAfter` check is kept out of the portable comparison because OpenSSL versions differ on endpoint inclusion. These are selected runtime checks, not a claim of whole-suite conformance.

## SHA-256 of PEM files

```text
fae964301c432b25b7dc458879639d22c2ebbebf01574409ddf2aa51e3738d5f  client-root.pem
5cbe09540b32a91289e19a20c9171d55a86bdbbf22b7a420d2c640632286c793  client.pem
1fc6084c209b2d2f60345d851a82e972b59a7fefefbf80dce7bfdaf2f13f049b  cn-root.pem
dee86080e4dba14b2a026404b663a3f9f32194cbf561cb8edae0076939ff7d6e  cn.pem
08b040c46ec6cd29419fff6acb4fd365da8cffae47da69adc332b31e04e05a49  intermediate.pem
06980317e08610db34cc8a981a5bf0703f9a0a326e38b775bc7a6e3459d0639e  ku-root.pem
6da0093a8d9b2e06fe6c263b93ab150306f349e06c30533e19aeaed6fb3f870a  ku.pem
76c85a235b638fe149973bcb5040b89cc6c9a8d12bbc2b7257fab3b5af6fcf1f  nonca-issuer.pem
9e2c758f4e4cac5430a53a8af34716effa01eda884466970b4c485c4cb6f18ce  nonca-root.pem
895bc288f1ad9bdcb0e36a871ed3f5da17feaec9b813db79d206c095c3a25bb4  nonca.pem
9d40a5af487a8f7f4d8c5f67b125ac220c8310362d0f93a7cbc9d81f70f81266  pathlen-lower.pem
407ec5674fc462052fea59027a2172a8ac7a5cc0d18d2850ead3ae365032ead8  pathlen-root.pem
127e7304adee43c0e4205a54c3204a2645066e4e4e194fccbc95f20213c684da  pathlen-upper.pem
f58b1ddc0bba682e549c9670352b1eab54ca959bfd22865b55596fefbe7b6d3c  pathlen.pem
524a94bea79538e52eb9db46a513fa89ac4282d213f28c7c711c9f7718e3dba8  server-root.pem
182dc6ab39ef1af30e3e9616718605d4a26000977184cca03df204a4d9dd1f25  server.pem
18b2b9eda4ae2972d23b5106235f9c585e8a3a1c39f53e949a5a055e7a54dd26  wildcard-root.pem
f35f7cb74088a1d294ec548e01ad8fdbfcaa4e9abd9c009abf13443b143d641a  wildcard.pem
39de150a100a4c3a3b97f19a78ce6131131f7d0701132e8b5409147069981f1a  window-ca.pem
9280ddb8090ec9e825f8d47cdcfbb13a6f25d77cd79b926edfe27d07af53dd49  window-root.pem
48b6c0c510e19ba90b0c9251f67fd19579c301269181f495a55a555ec22d682c  window.pem
```
