#!/usr/bin/env bash
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
# Live TLS 1.3 wire interoperability test:
#   1. rattle-tls client <-> openssl s_server -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256
#   2. openssl s_client -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 <-> rattle-tls server
set -euo pipefail

BIN="${1:-/Users/dan/code/rattle-tls/build/tls_interop-arm64-macos}"
TMP="$(mktemp -d /tmp/rattle-tls-interop.XXXXXX)"
trap 'kill ${SRV_PID:-} 2>/dev/null || true; rm -rf "$TMP"' EXIT

# Generate Ed25519 self-signed certificate for openssl s_server
openssl req -x509 -newkey ed25519 -nodes \
  -keyout "$TMP/key.pem" -out "$TMP/cert.pem" \
  -days 1 -subj "/CN=localhost" 2>/dev/null

PORT1=19443
PORT2=19444

echo "=== [1/2] rattle-tls client <-> openssl s_server (TLS 1.3 TLS_CHACHA20_POLY1305_SHA256) ==="
openssl s_server -accept "$PORT1" -cert "$TMP/cert.pem" -key "$TMP/key.pem" \
  -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -www -naccept 1 >"$TMP/s_server.log" 2>&1 &
SRV_PID=$!
sleep 0.5
"$BIN" client "$PORT1"
wait "$SRV_PID" || true
SRV_PID=""

echo "=== [2/2] openssl s_client <-> rattle-tls server (TLS 1.3 TLS_CHACHA20_POLY1305_SHA256) ==="
"$BIN" server "$PORT2" >"$TMP/r_server.log" 2>&1 &
SRV_PID=$!
sleep 0.4
OUT="$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
  openssl s_client -connect "127.0.0.1:$PORT2" -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 \
    -servername localhost -ign_eof 2>&1 || true)"
wait "$SRV_PID" || true
SRV_PID=""
cat "$TMP/r_server.log"
echo "$OUT" | grep -E "Protocol|Cipher|RATTLE-TLS13-OPENSSL-INTEROP-OK" || true
echo "$OUT" | grep -q "RATTLE-TLS13-OPENSSL-INTEROP-OK"
echo "PASS: live bidirectional OpenSSL 4.1.0 TLS 1.3 wire interoperability verified!"
