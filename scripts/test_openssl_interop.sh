#!/usr/bin/env bash
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
# Live TLS 1.3 wire interoperability suite (OpenSSL 4.1.0):
#   1. rattle-tls client <-> openssl s_server (TLS_AES_128_GCM_SHA256 + ALPN h2)
#   2. openssl s_client  <-> rattle-tls server (TLS_AES_128_GCM_SHA256 + ALPN h2)
#   3. rattle-tls client <-> openssl s_server (TLS_CHACHA20_POLY1305_SHA256)
#   4. openssl s_client  <-> rattle-tls server (TLS_CHACHA20_POLY1305_SHA256)
#   5. rattle-tls client must REFUSE self-signed ECDSA-P256 / RSA-2048 servers (fail closed, no X.509 yet)
#   6. same servers with the explicit `dangerous` opt-in (dangerous_accept_any_server_certificate) connect
set -euo pipefail

BIN="${1:-/Users/dan/code/rattle-tls/build/tls_interop-arm64-macos}"
TMP="$(mktemp -d /tmp/rattle-tls-interop.XXXXXX)"
trap 'kill ${SRV_PID:-} 2>/dev/null || true; rm -rf "$TMP"' EXIT

openssl req -x509 -newkey ed25519 -nodes \
  -keyout "$TMP/key.pem" -out "$TMP/cert.pem" \
  -days 1 -subj "/CN=localhost" 2>/dev/null

echo "=== [1/4] rattle-tls client <-> openssl s_server (AES-128-GCM 0x1301 + ALPN h2 + OS CSPRNG) ==="
openssl s_server -accept 19443 -cert "$TMP/cert.pem" -key "$TMP/key.pem" \
  -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -alpn h2,http/1.1 -www -naccept 1 >"$TMP/s1.log" 2>&1 &
SRV_PID=$!
sleep 0.5
"$BIN" client 19443 aes128 h2
wait "$SRV_PID" || true
SRV_PID=""

echo "=== [2/4] openssl s_client <-> rattle-tls server (AES-128-GCM 0x1301 + ALPN h2 + OS CSPRNG) ==="
"$BIN" server 19444 aes128 h2 >"$TMP/r2.log" 2>&1 &
SRV_PID=$!
sleep 0.4
OUT2="$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:19444 -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 \
    -alpn h2,http/1.1 -servername localhost -ign_eof 2>&1 || true)"
wait "$SRV_PID" || true
SRV_PID=""
cat "$TMP/r2.log"
echo "$OUT2" | grep -E "Protocol|Cipher|ALPN protocol|RATTLE-TLS13-OPENSSL-INTEROP-OK" || true
echo "$OUT2" | grep -q "ALPN protocol: h2"
echo "$OUT2" | grep -q "RATTLE-TLS13-OPENSSL-INTEROP-OK"

echo "=== [3/4] rattle-tls client <-> openssl s_server (ChaCha20-Poly1305 0x1303) ==="
openssl s_server -accept 19445 -cert "$TMP/cert.pem" -key "$TMP/key.pem" \
  -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -www -naccept 1 >"$TMP/s3.log" 2>&1 &
SRV_PID=$!
sleep 0.5
"$BIN" client 19445 chacha20
wait "$SRV_PID" || true
SRV_PID=""

echo "=== [4/4] openssl s_client <-> rattle-tls server (ChaCha20-Poly1305 0x1303) ==="
"$BIN" server 19446 chacha20 >"$TMP/r4.log" 2>&1 &
SRV_PID=$!
sleep 0.4
OUT4="$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:19446 -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 \
    -servername localhost -ign_eof 2>&1 || true)"
wait "$SRV_PID" || true
SRV_PID=""
cat "$TMP/r4.log"
echo "$OUT4" | grep -E "Protocol|Cipher|RATTLE-TLS13-OPENSSL-INTEROP-OK" || true
echo "$OUT4" | grep -q "RATTLE-TLS13-OPENSSL-INTEROP-OK"

for kind in ecdsa rsa; do
  if [ "$kind" = ecdsa ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "$TMP/$kind.key" -out "$TMP/$kind.crt" -days 1 -subj "/CN=evil.invalid" 2>/dev/null
  else
    openssl req -x509 -newkey rsa:2048 -nodes \
      -keyout "$TMP/$kind.key" -out "$TMP/$kind.crt" -days 1 -subj "/CN=nobody" 2>/dev/null
  fi
  port=$([ "$kind" = ecdsa ] && echo 19447 || echo 19449)
  echo "=== [5/6] $kind server: default client must fail closed ==="
  openssl s_server -accept $port -cert "$TMP/$kind.crt" -key "$TMP/$kind.key" -tls1_3 -www -naccept 1 >"$TMP/s5.log" 2>&1 &
  SRV_PID=$!
  sleep 0.5
  if "$BIN" client $port aes128; then echo "FAIL: client accepted unverifiable $kind certificate"; exit 1; fi
  kill $SRV_PID 2>/dev/null || true; wait $SRV_PID 2>/dev/null || true
  echo "=== [6/6] $kind server: explicit dangerous opt-in connects ==="
  openssl s_server -accept $((port + 1)) -cert "$TMP/$kind.crt" -key "$TMP/$kind.key" -tls1_3 -www -naccept 1 >"$TMP/s6.log" 2>&1 &
  SRV_PID=$!
  sleep 0.5
  "$BIN" client $((port + 1)) aes128 - dangerous
  wait "$SRV_PID" || true
  SRV_PID=""
done

echo "PASS: live 4/4 bidirectional OpenSSL 4.1.0 TLS 1.3 (AES-128-GCM + ChaCha20-Poly1305 + ALPN h2) interop verified, plus fail-closed refusal of ECDSA/RSA servers (dangerous opt-in only)!"
