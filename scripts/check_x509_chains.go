// Copyright 2026 Daniel Morris
// SPDX-License-Identifier: Apache-2.0

// Run from the repository root: go run scripts/check_x509_chains.go
// The expected outcomes are fixed, not inferred from agreement between tools.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type chain struct {
	root, leaf string
	peers      []string // untrusted issuers, never additional anchors
}

type test struct {
	id string
	chain
	name string // empty only for sslclient
	at   int64
	want string // Go verifier result
	code int    // OpenSSL X509_V_ERR_*, zero for success
}

func path(name string) string { return "tests/fixtures/x509/" + name + ".pem" }

func cert(name string) *x509.Certificate {
	file := path(name)
	data, err := os.ReadFile(file)
	if err != nil {
		log.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		log.Fatalf("%s: expected one PEM certificate", file)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		log.Fatalf("%s: %v", file, err)
	}
	return c
}

func goVerify(t test) {
	usage := x509.ExtKeyUsageServerAuth
	if t.name == "" {
		usage = x509.ExtKeyUsageClientAuth
	}
	opts := x509.VerifyOptions{
		Roots:         x509.NewCertPool(),
		Intermediates: x509.NewCertPool(),
		CurrentTime:   time.Unix(t.at, 0),
		DNSName:       t.name,
		KeyUsages:     []x509.ExtKeyUsage{usage},
	}
	opts.Roots.AddCert(cert(t.root))
	for _, peer := range t.peers {
		opts.Intermediates.AddCert(cert(peer))
	}
	_, err := cert(t.leaf).Verify(opts)
	got := "unexpected failure"
	switch e := err.(type) {
	case nil:
		got = "valid"
	case x509.HostnameError:
		got = "hostname"
	case x509.UnknownAuthorityError:
		got = "issuer"
	case x509.CertificateInvalidError:
		switch e.Reason {
		case x509.Expired:
			got = "time"
		case x509.IncompatibleUsage:
			got = "purpose"
		case x509.TooManyIntermediates:
			got = "path length"
		}
	}
	if got != t.want {
		log.Fatalf("%s: Go expected %s, got %s (%v)", t.id, t.want, got, err)
	}
}

func opensslVerify(t test) {
	args := []string{"verify", "-no-CAfile", "-no-CApath", "-no-CAstore",
		"-trusted", path(t.root), "-attime", strconv.FormatInt(t.at, 10), "-purpose"}
	if t.name == "" {
		args = append(args, "sslclient")
	} else if net.ParseIP(t.name) != nil {
		args = append(args, "sslserver", "-verify_ip", t.name)
	} else {
		args = append(args, "sslserver", "-verify_hostname", t.name)
	}
	for _, peer := range t.peers {
		args = append(args, "-untrusted", path(peer))
	}
	leaf := path(t.leaf)
	out, err := exec.Command("openssl", append(args, leaf)...).CombinedOutput()
	text := strings.TrimSpace(string(out))
	if t.code == 0 {
		if err == nil && text == leaf+": OK" {
			return
		}
	} else if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 2 {
		// Require a verifier diagnostic for this leaf, not just a nonzero exit.
		if strings.Contains(text, fmt.Sprintf("error %d at ", t.code)) &&
			strings.Contains(text, "error "+leaf+": verification failed") {
			return
		}
	}
	log.Fatalf("%s: openssl %v expected verification code %d, got %v\n%s", t.id, args, t.code, err, text)
}

func main() {
	const now = 1710460800
	const dns = "example.com"
	wild := chain{"chains/wildcard-root", "chains/wildcard", nil}
	client := chain{"chains/client-root", "chains/client", nil}
	server := chain{"chains/server-root", "chains/server", []string{"chains/intermediate"}}
	window := chain{"chains/window-root", "chains/window", []string{"chains/window-ca"}}
	limited := chain{"chains/pathlen-root", "chains/pathlen", []string{"chains/pathlen-lower", "chains/pathlen-upper"}}
	nonCA := chain{"chains/nonca-root", "chains/nonca", []string{"chains/nonca-issuer"}}
	p384 := chain{"profiles/p384-root", "profiles/p384-leaf", []string{"profiles/p384-intermediate"}}
	tests := []test{
		{"direct", wild, "api.example.com", now, "valid", 0},
		{"ASCII case", wild, "API.EXAMPLE.COM", now, "valid", 0},
		{"SAN overrides CN", wild, dns, now, "hostname", 62},
		{"wildcard depth", wild, "a.b.example.com", now, "hostname", 62},
		{"other domain", wild, "api.example.org", now, "hostname", 62},
		{"clientAuth", client, "", now, "valid", 0},
		{"client as server", client, dns, now, "purpose", 26},
		{"server as client", wild, "", now, "purpose", 26},
		{"pathLen=0 issuing leaf", server, dns, now, "valid", 0},
		{"missing issuer", chain{server.root, server.leaf, nil}, dns, now, "issuer", 20},
		{"same name, wrong anchor key", chain{wild.root, server.leaf, server.peers}, dns, now, "issuer", 20},
		{"peer root is not trust", chain{wild.root, server.leaf, []string{"chains/intermediate", server.root}}, dns, now, "issuer", 19},
		{"CA=false", nonCA, dns, now, "issuer", 79},
		{"pathLen=0 issuing CA", limited, dns, now, "path length", 25},
		{"one second early", window, dns, 1514764799, "time", 9},
		{"notBefore", window, dns, 1514764800, "valid", 0},
		{"one second late", window, dns, 1609459201, "time", 10},
		{"P-384 server", p384, "second.testserver.com", now, "valid", 0},
		{"P-384 client without EKU", p384, "", now, "valid", 0},
		// Both external tools support IP SANs. The Rattle DNS check rejects this identity.
		{"IP SAN", p384, "198.51.100.1", now, "valid", 0},
	}
	for _, t := range tests {
		goVerify(t)
		opensslVerify(t)
	}
	fmt.Printf("PASS: Go crypto/x509 and OpenSSL verified %d explicit-trust cases (including IP SAN policy contrast)\n", len(tests))
}
