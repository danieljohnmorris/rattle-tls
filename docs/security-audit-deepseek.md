# Adversarial Red-Team Security Audit Ledger (`rattle-tls v0.4.0`)

## Scope and methodology

This document records the multi-round offensive red-team review conducted against `rattle-tls v0.4.0` before release.

- **Model and hardware:** `DeepSeek-V4.1-Flash-1214-Uncensored` (`dsv41-1214-uncensored-exl3-tf`, 1M context window) running locally on DGX Spark 1+2 (`spark1.tail1af4ee.ts.net:8888/v1`), driven by [`scripts/adversarial_audit.py`](../scripts/adversarial_audit.py).
- **Important disclaimer:** An AI-assisted adversarial review is **not** a substitute for an independent third-party human cryptographic audit. Every candidate finding was independently verified against the source code and RFC 8446 / RFC 5280 before accepting or rejecting it.
- **Threat personas:**
  - Round 1 (6 personas, 313 KB total): `cryptanalyst`, `tls-attacker`, `x509-fuzzer`, `proof-auditor`, `async-redteam`, `poc-generator`.
  - Round 2 verification (4 personas on patched code, 217 KB total): `tls-attacker`, `x509-fuzzer`, `async-redteam`, `poc-generator`.

## Round 1 findings and fixes

| ID | Severity | Persona | Location | Confirmed bug | Fix & regression test |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TLS-R1-01` | **CRITICAL** | `cryptanalyst`, `tls-attacker`, `poc-generator` | `crates/record/src/session.rt`, `crates/handshake/src/{client_hs,server_hs}.rt` | `os_entropy` was sampled once at `ClientConfig`/`ServerConfig` construction rather than per handshake, causing reused `TlsConnector`/`TlsAcceptor` instances to reuse ECDHE ephemeral keys, server randoms, and AES-256-GCM session ticket nonces across connections (and silently falling back to deterministic seed `0` if OS RNG failed). | Replaced static `os_entropy` with `use_os_random: bool` + per-config `Arc<AtomicU64>` sequence + `fresh_handshake_seed()`, drawing fresh `os_random_32()` on every handshake and failing closed with `TlsError::RngFailed` if OS RNG fails. Regression test `[7/7]` in `tests/test_tls_fail_closed.rt`. |
| `TLS-R1-02` | **HIGH** | `tls-attacker`, `poc-generator` | `crates/tls/src/stream.rt` | After handshake completion, `TlsStream::poll_read` accepted unencrypted outer `CT_ALERT` records (`close_notify`), allowing an active MitM to inject a plaintext truncation alert. | Rejected any post-handshake record whose outer content type is not `CT_APPLICATION_DATA` (with `TlsError::UnexpectedMessage`), ignoring only legacy `CT_CHANGE_CIPHER_SPEC` if needed before encryption. Regression test `[6/7]` in `tests/test_tls_fail_closed.rt`. |
| `TLS-R1-03` | **HIGH** | `tls-attacker` | `crates/tls/src/stream.rt` | `post_hs_buf` buffered incoming post-handshake handshake fragments without an upper size limit, allowing a peer to exhaust memory with incomplete fragments. | Capped `post_hs_buf` at 65,536 bytes (`TlsError::Wire(WireError::RecordOverflow)` + fatal alert on overflow). |
| `TLS-R1-04` | **MEDIUM** | `tls-attacker` | `crates/wire/src/wire_ext.rt`, `crates/handshake/src/client_hs.rt` | Client did not verify that `ServerHello`/`HRR` selected a cipher suite offered by the client, that `ServerHello` after HRR preserved the HRR cipher suite, or that `legacy_session_id_echo` matched `ClientHello`. | Added `cipher_was_offered`, HRR cipher continuity check, and `session_id` echo check in `client_hs.rt`. Regression test `[5/7]` in `tests/test_tls_fail_closed.rt`. |
| `TLS-R1-05` | **MEDIUM** | `tls-attacker` | `crates/wire/src/wire_ext.rt`, `crates/handshake/src/server_hs.rt` | Server did not validate that `ClientHello2` after `HelloRetryRequest` echoed `session_id`, echoed the HRR cookie, offered the HRR-selected cipher, and included the requested key-share group. | Enforced `session_id`, cookie (`"rattle-hrr"`), offered cipher, and requested group continuity on `CH2`. |
| `TLS-R1-06` | **MEDIUM** | `tls-attacker` | `crates/handshake/src/{client_hs,server_hs}.rt` | Handshake reader did not reject extra handshake bytes coalesced in the same record after `Finished` across the key-change boundary (RFC 8446 §5.1). | Rejected non-empty leftover `hs_buf` / `cli_buf` after `Finished` with `TlsError::UnexpectedMessage`. |
| `TLS-R1-07` | **LOW** | `x509-fuzzer` | `crates/x509/src/cert.rt` | Canonical DER edge cases: `parse_asn1_time` allowed trailing bytes beyond 13/15 chars, `Validity` did not check `na_t.next == validity.val_end`, `pathLenConstraint` did not reject negative DER integers, and `parse_pkcs8_ed25519_key` did not check `top.next == der.len()`. | Tightened all four canonical DER checks in `crates/x509/src/cert.rt`. |

## False positives filtered during Round 1 triage

- **`cryptanalyst` SHA-256 final block padding claim:** Claimed `sha256` mishandles `rem` in `120..127`. Independently disproved: the preceding block loop processes 64-byte chunks (`while off + 64 <= data.len()`), so `rem = data.len() - off` is strictly in `0..=63`.

## Round 2 verification results

Re-ran `tls-attacker`, `x509-fuzzer`, and `poc-generator` against the patched `rattle-tls v0.4.0` codebase:

- **Confirmed CRITICAL findings:** `0`
- **Confirmed HIGH findings:** `0`
- **Confirmed MEDIUM findings:** `0`
- **Low edge case caught and fixed (`TLS-R2-01`):** In `crates/handshake/src/client_hs.rt`, the testing-only `dangerous_skip_cert_verify` branch indexed `chain[0]` without checking `chain.is_empty()`. Added explicit `if chain.is_empty()` guard sending `ALERT_BAD_CERTIFICATE` and returning `TlsError::CertificateVerifyFailed`.
