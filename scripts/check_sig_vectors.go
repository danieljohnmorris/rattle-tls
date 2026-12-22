// Copyright 2026 Daniel Morris
// SPDX-License-Identifier: Apache-2.0

// Optional reference check for tests/test_sig.rt. No Rattle or private keys needed.
package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func check(dir string, fields []string) {
	if len(fields) != 7 || (fields[2] != "valid" && fields[2] != "invalid") {
		panic("malformed signature fixture")
	}
	id, profile, want := fields[0], fields[1], fields[2] == "valid"
	key, aux := must(hex.DecodeString(fields[3])), must(hex.DecodeString(fields[4]))
	msg, sig := must(hex.DecodeString(fields[5])), must(hex.DecodeString(fields[6]))
	hash := crypto.SHA256
	if strings.HasSuffix(profile, "384") {
		hash = crypto.SHA384
	}
	h := hash.New()
	h.Write(msg)
	digest := h.Sum(nil)
	keyPath, sigPath := filepath.Join(dir, "public.pem"), filepath.Join(dir, "sig")
	alg := fmt.Sprintf("sha%d", hash.Size()*8)
	args := []string{"dgst", "-" + alg, "-verify", keyPath, "-signature", sigPath}
	var public any
	var valid bool
	switch profile {
	case "p256", "p384":
		curve := elliptic.P256()
		if profile == "p384" {
			curve = elliptic.P384()
		}
		x, y := elliptic.Unmarshal(curve, key)
		if x == nil || !bytes.Equal(digest, aux) {
			panic(id + ": incorrect public point or digest")
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
		public, valid = pub, ecdsa.VerifyASN1(pub, digest, sig)
	case "pkcs1-256", "pkcs1-384", "pss256", "pss384":
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(key), E: int(new(big.Int).SetBytes(aux).Int64())}
		public = pub
		if strings.HasPrefix(profile, "pss") {
			valid = rsa.VerifyPSS(pub, hash, digest, sig, &rsa.PSSOptions{SaltLength: hash.Size()}) == nil
			args = append(args, "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_mgf1_md:"+alg,
				"-sigopt", fmt.Sprintf("rsa_pss_saltlen:%d", hash.Size()))
		} else {
			valid = rsa.VerifyPKCS1v15(pub, hash, digest, sig) == nil
		}
	default:
		panic(id + ": unknown profile")
	}
	if valid != want {
		panic(id + ": Go disagrees")
	}
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: must(x509.MarshalPKIXPublicKey(public))}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0600); err != nil {
		panic(err)
	}
	if err := os.WriteFile(sigPath, sig, 0600); err != nil {
		panic(err)
	}
	cmd := exec.Command("openssl", args...)
	cmd.Stdin = bytes.NewReader(msg)
	out, err := cmd.Output()
	// Loading errors and unavailable providers are not negative verdicts.
	if want && err == nil && strings.TrimSpace(string(out)) == "Verified OK" {
		return
	}
	if exit, ok := err.(*exec.ExitError); !want && ok && exit.ExitCode() == 1 && strings.EqualFold(strings.TrimSpace(string(out)), "Verification failure") {
		return
	}
	if exit, ok := err.(*exec.ExitError); ok {
		out = append(out, exit.Stderr...)
	}
	panic(fmt.Sprintf("%s: unexpected OpenSSL result: %v %s", id, err, out))
}

func main() {
	dir := must(os.MkdirTemp("", "sig-reference-"))
	defer os.RemoveAll(dir)
	data := must(os.ReadFile("tests/fixtures/signatures.txt"))
	if fmt.Sprintf("%x", sha256.Sum256(data)) != "2482b4fc47b9945a4903e1877c73bf0093f51859129e6b0620d7bcf04c70ca37" {
		panic("signature fixture differs from the pinned case set")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	count := 0
	for scanner.Scan() {
		check(dir, strings.Fields(scanner.Text()))
		count++
	}
	if scanner.Err() != nil || count != 33 {
		panic(fmt.Sprintf("read %d of 33 cases: %v", count, scanner.Err()))
	}
	fmt.Printf("PASS: Go and OpenSSL agree with all %d signature cases\n", count)
}
