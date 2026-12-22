// Copyright 2026 Daniel Morris
// SPDX-License-Identifier: Apache-2.0

// Run from the repository root: go run scripts/check_x509_profiles.go
// Offline certificate checks only. No TLS messages, OS trust roots or current time.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"time"
)

const (
	dir  = "tests/fixtures/x509/profiles/"
	dns  = "second.testserver.com"
	when = 1735689600 // 2025-01-01 UTC
)

type profile struct {
	name, cn string
	alg      x509.SignatureAlgorithm
	first    byte // First data octet of the public key (X for EC, modulus for RSA).
	tbs, sig int
}

func path(name string) string { return dir + name + ".pem" }

func checkKey(p profile, c *x509.Certificate) {
	switch p.alg {
	case x509.PureEd25519:
		key, ok := c.PublicKey.(ed25519.PublicKey)
		if !ok || len(key) != ed25519.PublicKeySize || key[0] != p.first {
			log.Fatal("expected Ed25519 public key")
		}
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384:
		curve := elliptic.P384()
		if p.alg == x509.ECDSAWithSHA256 {
			curve = elliptic.P256()
		}
		key, ok := c.PublicKey.(*ecdsa.PublicKey)
		if !ok || key.Curve != curve || key.X.Bytes()[0] != p.first {
			log.Fatalf("expected %s public key", curve.Params().Name)
		}
	default:
		key, ok := c.PublicKey.(*rsa.PublicKey)
		if !ok || c.PublicKeyAlgorithm != x509.RSA || key.Size() != p.sig || key.E != 65537 || key.N.Bytes()[0] != p.first {
			log.Fatalf("expected %d-bit RSAE key, e=65537", p.sig*8)
		}
	}
}

func checkFields(p profile, c, issuer *x509.Certificate) {
	if c.Subject.CommonName != p.cn || len(c.RawSubject) != len(p.cn)+13 || !bytes.Equal(c.RawIssuer, issuer.RawSubject) {
		log.Fatalf("unexpected subject %s or issuer %s", c.Subject, c.Issuer)
	}
	// Go only identifies these PSS profiles for matching MGF1 hashes, hash-sized
	// salts and the standard trailer. It also checks the inner/outer algorithms.
	if c.SignatureAlgorithm != p.alg || len(c.RawTBSCertificate) != p.tbs || len(c.Signature) != p.sig {
		log.Fatalf("got %s, TBS %d bytes, signature %d bytes", c.SignatureAlgorithm, len(c.RawTBSCertificate), len(c.Signature))
	}
	checkKey(p, c)
	leaf := p.name == "p384-leaf"
	p256 := p.name == "p256-root"
	pss := p.alg == x509.SHA256WithRSAPSS || p.alg == x509.SHA384WithRSAPSS
	start, end := int64(157766400), int64(67090118400)
	if p256 {
		start, end = 946684800, 4102444800
	} else if pss {
		start, end = -62167219200, 253402300799 // Go retains year 0000.
	}
	if c.NotBefore.Unix() != start || c.NotAfter.Unix() != end {
		log.Fatalf("unexpected validity %s to %s", c.NotBefore, c.NotAfter)
	}
	if c.IsCA != (!leaf && !pss) || c.MaxPathLenZero != p256 || c.MaxPathLen > 0 {
		log.Fatalf("unexpected CA=%t pathLen=%d explicitZero=%t", c.IsCA, c.MaxPathLen, c.MaxPathLenZero)
	}
	var names []string
	var ku x509.KeyUsage
	var eku []x509.ExtKeyUsage
	if leaf {
		names = []string{"testserver.com", dns, "localhost"}
		ku = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
	} else if !p256 && !pss {
		ku = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment |
			x509.KeyUsageDataEncipherment | x509.KeyUsageKeyAgreement | x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	if !slices.Equal(c.DNSNames, names) || c.KeyUsage != ku || !slices.Equal(c.ExtKeyUsage, eku) || len(c.UnknownExtKeyUsage) != 0 {
		log.Fatalf("unexpected DNS SANs %q, KU %v or EKU %v", c.DNSNames, c.KeyUsage, c.ExtKeyUsage)
	}
}

func openssl(name string) {
	// -trusted uses only the fixture. Explicitly check the final self-signature,
	// which ordinary trust-anchor verification would otherwise skip.
	args := []string{"verify", "-no-CAfile", "-no-CApath", "-no-CAstore", "-check_ss_sig", "-attime", strconv.Itoa(when)}
	switch name {
	case "p384-leaf":
		args = append(args, "-trusted", path("p384-root"), "-untrusted", path("p384-intermediate"),
			"-purpose", "sslserver", "-verify_hostname", dns)
	case "p384-intermediate":
		args = append(args, "-trusted", path("p384-root"))
	default:
		args = append(args, "-trusted", path(name))
	}
	out, err := exec.Command("openssl", append(args, path(name))...).CombinedOutput()
	if err != nil || string(bytes.TrimSpace(out)) != path(name)+": OK" {
		log.Fatalf("openssl verify: %v: %s", err, out)
	}
}

type inventory map[string]bool

func (remaining inventory) check(p profile, issuer *x509.Certificate) *x509.Certificate {
	log.SetPrefix(p.name + ": ")
	if !remaining[path(p.name)] {
		log.Fatal("missing or repeated profile")
	}
	delete(remaining, path(p.name))
	data, err := os.ReadFile(path(p.name))
	if err != nil {
		log.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || !bytes.Equal(data, pem.EncodeToMemory(block)) {
		log.Fatal("expected exactly one canonical CERTIFICATE block")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Fatal(err)
	}
	if issuer == nil {
		issuer = c
	}
	checkFields(p, c, issuer)
	// CheckSignature, not Verify, checks the signature even for a self-signed
	// non-CA certificate such as the BoringSSL PSS vectors.
	if err := issuer.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature); err != nil {
		log.Fatalf("certificate signature: %v", err)
	}
	c.Signature[p.sig-1] ^= 1
	if issuer.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil {
		log.Fatal("accepted changed signature")
	}
	c.Signature[p.sig-1] ^= 1
	openssl(p.name)
	fmt.Printf("%s: %s OK (Go + OpenSSL)\n", p.name, c.SignatureAlgorithm)
	return c
}

func main() {
	log.SetFlags(0)
	files, err := filepath.Glob(dir + "*.pem")
	if err != nil {
		log.Fatal(err)
	}
	remaining := inventory{}
	for _, file := range files {
		remaining[file] = true
	}
	check := remaining.check
	check(profile{"ed25519-root", "ponytown EdDSA CA", x509.PureEd25519, 0x12, 291, 64}, nil)
	check(profile{"p256-root", "Basic Constraints", x509.ECDSAWithSHA256, 0x91, 264, 71}, nil)
	check(profile{"pkcs1-sha256", "ponytown RSA 2048 CA", x509.SHA256WithRSA, 0xb2, 555, 256}, nil)
	check(profile{"pkcs1-sha384", "ponytown RSA 3072 CA", x509.SHA384WithRSA, 0xb9, 683, 384}, nil)
	// Valid in both references; deliberately unsupported by rattle_tls_x509.
	check(profile{"pkcs1-sha512", "ponytown RSA 4096 CA", x509.SHA512WithRSA, 0xd2, 811, 512}, nil)
	check(profile{"pss-sha256", "BoringSSL", x509.SHA256WithRSAPSS, 0xba, 453, 256}, nil)
	check(profile{"pss-sha384", "BoringSSL", x509.SHA384WithRSAPSS, 0xba, 453, 256}, nil)
	root := check(profile{"p384-root", "ponytown ECDSA p384 CA", x509.ECDSAWithSHA384, 0x69, 382, 102}, nil)
	ca := check(profile{"p384-intermediate", "ponytown ECDSA p384 level 2 intermediate", x509.ECDSAWithSHA384, 0x13, 400, 103}, root)
	leaf := check(profile{"p384-leaf", "testserver.com", x509.ECDSAWithSHA384, 0x0d, 398, 102}, ca)
	if len(remaining) != 0 {
		log.Fatalf("unchecked profiles: %v", remaining)
	}
	opts := x509.VerifyOptions{
		Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(),
		CurrentTime: time.Unix(when, 0), DNSName: dns,
	}
	opts.Roots.AddCert(root)
	opts.Intermediates.AddCert(ca)
	if _, err := leaf.Verify(opts); err != nil {
		log.Fatalf("DNS chain: %v", err)
	}
	fmt.Println("PASS: 10 certificate signatures (including SHA-512 control) and P-384 DNS chain")
}
