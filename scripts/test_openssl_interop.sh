#!/usr/bin/env bash
# Copyright 2026 Daniel Morris
# SPDX-License-Identifier: Apache-2.0
# TLS 1.3 OpenSSL loopback interoperability matrix (13 scenario groups):
#   1. 0x1301 AES-128-GCM + ALPN h2 (rattle client <-> openssl s_server, CA verified)
#   2. 0x1301 AES-128-GCM + ALPN h2 (openssl s_client <-> rattle server)
#   3. 0x1302 AES-256-GCM-SHA384    (rattle client <-> openssl s_server, CA verified)
#   4. 0x1302 AES-256-GCM-SHA384    (openssl s_client <-> rattle server)
#   5. 0x1303 ChaCha20-Poly1305     (rattle client <-> openssl s_server, CA verified)
#   6. 0x1303 ChaCha20-Poly1305     (openssl s_client <-> rattle server)
#   7. HelloRetryRequest + P-256 ECDHE 0x0017 (rattle client <-> openssl s_server -groups P-256)
#   8. Server-side ECDSA P-256 PEM  (openssl s_client -CAfile ca.pem <-> rattle server_p256)
#   9. Mutual TLS (mTLS) client     (rattle mTLS client <-> openssl s_server -Verify 1)
#  10. Mutual TLS (mTLS) server     (openssl s_client -cert/-key <-> rattle server_p256 + CA)
#  11. 1-RTT PSK session resumption (rattle client 2x <-> openssl s_server) + Fail-closed check
#  12–13. X25519MLKEM768 client and server.
set -euo pipefail
peer_version=$(openssl version)

BIN="${1:-/Users/dan/code/rattle-tls/build/tls_interop-arm64-macos}"
TMP="$(mktemp -d /tmp/rattle-tls-interop.XXXXXX)"
trap 'kill ${SRV_PID:-} 2>/dev/null || true; rm -rf "$TMP"' EXIT

# Generate a real CA + P-256 server cert (with SAN=DNS:localhost, KeyUsage, serverAuth) + P-256 client cert (clientAuth)
cat >"$TMP/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Rattle Test Root CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
EOF
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/ca.key" 2>/dev/null
openssl req -x509 -new -key "$TMP/ca.key" -out "$TMP/ca.pem" -days 30 -config "$TMP/ca.cnf" 2>/dev/null

cat >"$TMP/srv.ext" <<'EOF'
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost
EOF
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/srv.key" 2>/dev/null
openssl req -new -key "$TMP/srv.key" -subj "/CN=localhost" -out "$TMP/srv.csr" 2>/dev/null
openssl x509 -req -in "$TMP/srv.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" -CAcreateserial \
  -out "$TMP/srv.pem" -days 30 -extfile "$TMP/srv.ext" 2>/dev/null

cat >"$TMP/cli.ext" <<'EOF'
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
EOF
openssl ecparam -name prime256v1 -genkey -noout -out "$TMP/cli.key" 2>/dev/null
openssl req -new -key "$TMP/cli.key" -subj "/CN=rattle-client" -out "$TMP/cli.csr" 2>/dev/null
openssl x509 -req -in "$TMP/cli.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" -CAcreateserial \
  -out "$TMP/cli.pem" -days 30 -extfile "$TMP/cli.ext" 2>/dev/null

echo "=== [1/13] 0x1301 AES-128-GCM + ALPN h2 (rattle client <-> openssl s_server, CA verified) ==="
openssl s_server -accept 19443 -cert "$TMP/srv.pem" -key "$TMP/srv.key" \
  -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -alpn h2,http/1.1 -www -naccept 1 >"$TMP/s1.log" 2>&1 &
SRV_PID=$!; sleep 0.4
"$BIN" client 19443 aes128 "$TMP/ca.pem" h2
wait "$SRV_PID" || true; SRV_PID=""

echo "=== [2/13] 0x1301 AES-128-GCM + ALPN h2 (openssl s_client <-> rattle server) ==="
"$BIN" server 19444 aes128 h2 >"$TMP/r2.log" 2>&1 &
SRV_PID=$!; sleep 0.35
OUT2="$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:19444 -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 \
    -alpn h2,http/1.1 -servername localhost -ign_eof 2>&1 || true)"
wait "$SRV_PID" || true; SRV_PID=""
cat "$TMP/r2.log"
grep -q "ALPN protocol: h2" <<<"$OUT2"
grep -q "RATTLE-TLS13-OPENSSL-INTEROP-OK" <<<"$OUT2"

echo "=== [3/13] 0x1302 AES-256-GCM-SHA384 (rattle client <-> openssl s_server, CA verified) ==="
openssl s_server -accept 19445 -cert "$TMP/srv.pem" -key "$TMP/srv.key" \
  -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -www -naccept 1 >"$TMP/s3.log" 2>&1 &
SRV_PID=$!; sleep 0.4
"$BIN" client 19445 aes256 "$TMP/ca.pem"
wait "$SRV_PID" || true; SRV_PID=""

echo "=== [4/13] 0x1302 AES-256-GCM-SHA384 (openssl s_client <-> rattle server) ==="
"$BIN" server 19446 aes256 >"$TMP/r4.log" 2>&1 &
SRV_PID=$!; sleep 0.35
OUT4="$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:19446 -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 \
    -servername localhost -ign_eof 2>&1 || true)"
wait "$SRV_PID" || true; SRV_PID=""
cat "$TMP/r4.log"
grep -q "TLS_AES_256_GCM_SHA384" <<<"$OUT4"
grep -q "RATTLE-TLS13-OPENSSL-INTEROP-OK" <<<"$OUT4"

echo "=== [5/13] 0x1303 ChaCha20-Poly1305 (rattle client <-> openssl s_server, CA verified) ==="
openssl s_server -accept 19447 -cert "$TMP/srv.pem" -key "$TMP/srv.key" \
  -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -www -naccept 1 >"$TMP/s5.log" 2>&1 &
SRV_PID=$!; sleep 0.4
"$BIN" client 19447 chacha20 "$TMP/ca.pem"
wait "$SRV_PID" || true; SRV_PID=""

echo "=== [6/13] 0x1303 ChaCha20-Poly1305 (openssl s_client <-> rattle server) ==="
"$BIN" server 19448 chacha20 >"$TMP/r6.log" 2>&1 &
SRV_PID=$!; sleep 0.35
OUT6="$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:19448 -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 \
    -servername localhost -ign_eof 2>&1 || true)"
wait "$SRV_PID" || true; SRV_PID=""
cat "$TMP/r6.log"
grep -q "RATTLE-TLS13-OPENSSL-INTEROP-OK" <<<"$OUT6"

echo "=== [7/13] HelloRetryRequest + P-256 ECDHE 0x0017 (rattle client <-> openssl -groups P-256) ==="
openssl s_server -accept 19449 -cert "$TMP/srv.pem" -key "$TMP/srv.key" \
  -tls1_3 -groups P-256 -ciphersuites TLS_AES_128_GCM_SHA256 -www -naccept 1 >"$TMP/s7.log" 2>&1 &
SRV_PID=$!; sleep 0.4
"$BIN" client 19449 aes128 "$TMP/ca.pem" hrr
wait "$SRV_PID" || true; SRV_PID=""

echo "=== [8/13] Server-side ECDSA P-256 PEM (openssl s_client -CAfile ca.pem <-> rattle server_p256) ==="
"$BIN" server_p256 19450 "$TMP/srv.pem" "$TMP/srv.key" >"$TMP/r8.log" 2>&1 &
SRV_PID=$!; sleep 0.35
OUT8="$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:19450 -tls1_3 -CAfile "$TMP/ca.pem" -verify_return_error \
    -servername localhost -ign_eof 2>&1 || true)"
wait "$SRV_PID" || true; SRV_PID=""
cat "$TMP/r8.log"
grep -q "RATTLE-TLS13-P256-OK" <<<"$OUT8"

echo "=== [9/13] Mutual TLS client (rattle mTLS client <-> openssl s_server -Verify 1) ==="
openssl s_server -accept 19451 -cert "$TMP/srv.pem" -key "$TMP/srv.key" \
  -CAfile "$TMP/ca.pem" -Verify 1 -tls1_3 -www -naccept 1 >"$TMP/s9.log" 2>&1 &
SRV_PID=$!; sleep 0.4
"$BIN" mtls_client 19451 "$TMP/ca.pem" "$TMP/cli.pem" "$TMP/cli.key"
wait "$SRV_PID" || true; SRV_PID=""

echo "=== [10/13] Mutual TLS server (openssl s_client -cert/-key <-> rattle server_p256 + CA) ==="
"$BIN" server_p256 19452 "$TMP/srv.pem" "$TMP/srv.key" "$TMP/ca.pem" >"$TMP/r10.log" 2>&1 &
SRV_PID=$!; sleep 0.35
OUT10="$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:19452 -tls1_3 -CAfile "$TMP/ca.pem" -verify_return_error \
    -cert "$TMP/cli.pem" -key "$TMP/cli.key" -servername localhost -ign_eof 2>&1 || true)"
wait "$SRV_PID" || true; SRV_PID=""
cat "$TMP/r10.log"
grep -q "RATTLE-TLS13-P256-OK" <<<"$OUT10"

echo "=== [11/13] 1-RTT PSK session resumption + Fail-closed untrusted rejection ==="
openssl s_server -accept 19453 -cert "$TMP/srv.pem" -key "$TMP/srv.key" \
  -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -www -naccept 2 >"$TMP/s11.log" 2>&1 &
SRV_PID=$!; sleep 0.4
"$BIN" psk_client 19453 "$TMP/ca.pem"
wait "$SRV_PID" || true; SRV_PID=""

openssl s_server -accept 19454 -cert "$TMP/srv.pem" -key "$TMP/srv.key" \
  -tls1_3 -www -naccept 1 >"$TMP/s12.log" 2>&1 &
SRV_PID=$!; sleep 0.4
"$BIN" fail_closed 19454
wait "$SRV_PID" || true; SRV_PID=""

echo "=== [12/13] Post-quantum X25519MLKEM768 client (rattle client <-> openssl s_server -groups X25519MLKEM768) ==="
openssl s_server -accept 19455 -cert "$TMP/srv.pem" -key "$TMP/srv.key" \
  -tls1_3 -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 -www -naccept 1 >"$TMP/s13.log" 2>&1 &
SRV_PID=$!; sleep 0.4
"$BIN" client 19455 aes256 "$TMP/ca.pem" pq
wait "$SRV_PID" || true; SRV_PID=""

echo "=== [13/13] Post-quantum X25519MLKEM768 server (openssl s_client -groups X25519MLKEM768 <-> rattle server_p256) ==="
"$BIN" server_p256 19456 "$TMP/srv.pem" "$TMP/srv.key" >"$TMP/r13.log" 2>&1 &
SRV_PID=$!; sleep 0.35
OUT13="$(printf 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n' | \
  openssl s_client -connect 127.0.0.1:19456 -tls1_3 -groups X25519MLKEM768 -CAfile "$TMP/ca.pem" \
    -verify_return_error -servername localhost -ign_eof 2>&1 || true)"
wait "$SRV_PID" || true; SRV_PID=""
cat "$TMP/r13.log"
grep -q "X25519MLKEM768" <<<"$OUT13"
grep -q "RATTLE-TLS13-P256-OK" <<<"$OUT13"

echo "PASS: live 13/13 $peer_version TLS 1.3 matrix (0x1301 + 0x1302 + 0x1303 + ALPN h2 + HRR P-256 + ECDSA P-256 server + mTLS both ways + 1-RTT PSK + fail-closed + bidirectional X25519MLKEM768 PQ)!"
