# Benchmarking

`rattle-tls` prioritizes clear, branchless pure-Rattle cryptographic code over hand-written SIMD assembly. Because every primitive compiles through Rattle's native backend without AES-NI, ARMv8 Crypto Extensions, or AVX2 intrinsics, throughput is lower than OpenSSL or `aws-lc-rs`.

## What to measure

When evaluating `rattle-tls` on your target hardware, compare two separate costs:

1. **Handshake latency**: dominated by key exchange (`X25519`, `secp256r1`, or `X25519MLKEM768`) and signature verification (`Ed25519`, `ECDSA P-256/P-384`, `RSA-2048/4096`).
2. **Bulk record throughput**: dominated by software `AES-128-GCM`, `AES-256-GCM`, or `ChaCha20-Poly1305` (16 KiB TLS records). In pure software without hardware AES instructions, `ChaCha20-Poly1305` (`0x1303`) is typically faster than algebraic bit-sliced `AES-GCM`.

## Build flags matter

Always pass `--o3` (`-O3`) when measuring cryptographic latency or throughput. Unoptimized `dev` builds run algebraic AES S-boxes and CIOS Montgomery arithmetic roughly 5x to 15x slower than `-O3` builds.

## Latest end-to-end `-O3` handshake observations (`v0.5.0`)

Measured end-to-end wall clock (including live public DNS, TCP connect, WebPKI chain verification, TLS 1.3 handshake, and HTTP/1.1 response) on Apple Silicon (`arm64-macos`):

| Target | API mode | Negotiated cipher | Negotiated group | Wall clock |
| :--- | :--- | :--- | :--- | ---: |
| `example.com:443` | `rattle_tls::sync::TlsStream` | `TLS_AES_128_GCM_SHA256` | `X25519MLKEM768` | 172 ms |
| `api.github.com:443` | `rattle_tls::sync::TlsStream` | `TLS_AES_128_GCM_SHA256` | `X25519` | 113 ms |
| `example.com:443` | Async `TlsStream<AsyncTcpStream>` | `TLS_AES_128_GCM_SHA256` | `X25519MLKEM768` | 571 ms |

Wall-clock times include external network RTT and OS certificate bundle parsing; run against localhost OpenSSL (`scripts/test_openssl_interop.sh`) to isolate pure CPU handshake cost.

## Reproducing locally

```sh
# Build -O3 native Apple Silicon client and interop harness
python3 scripts/build.py examples/tls_client/src/main.rt \
  --target arm64-macos --o3 -o build/tls_client-arm64-macos-o3

# Time a live X25519MLKEM768 TLS 1.3 handshake + HTTPS GET
time ./build/tls_client-arm64-macos-o3 example.com 443 --path /

# Build -O3 Linux aarch64 static-PIE client and verify inside Docker
python3 scripts/build.py examples/tls_client/src/main.rt \
  --target aarch64-linux --o3 -o build/tls_client-aarch64-linux-o3
docker run --rm --platform linux/arm64 -v "$PWD/build:/b:ro" alpine:3.20 \
  /b/tls_client-aarch64-linux-o3 example.com 443 --path /
```
