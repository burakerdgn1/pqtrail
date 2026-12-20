package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDemo writes the demo into $PQTRAIL_DEMO (which holds context.json) with
// the signing keys in $PQTRAIL_DEMO_KEYS. It scans a copy of
// $PQTRAIL_DEMO_TARGET (unpacked third-party packages), to which certificate and
// key files made for this run are added; no private key is kept.
func TestDemo(t *testing.T) {
	dir, keys, target := os.Getenv("PQTRAIL_DEMO"), os.Getenv("PQTRAIL_DEMO_KEYS"), os.Getenv("PQTRAIL_DEMO_TARGET")
	if dir == "" || keys == "" || target == "" {
		t.Skip("PQTRAIL_DEMO, PQTRAIL_DEMO_KEYS and PQTRAIL_DEMO_TARGET not set")
	}
	abs := func(p string) string {
		a, err := filepath.Abs(p)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	dir, keys, target = abs(dir), abs(keys), abs(target)
	root := t.TempDir()
	wd, _ := os.Getwd()
	e := &env{t: t, root: root, repo: filepath.Join(root, filepath.Base(target)), keys: keys,
		log: filepath.Join(dir, "log"), out: filepath.Join(dir, "out"), policyRoot: filepath.Join(wd, "..", "..", "policy")}
	// A copy: the target itself is only read.
	if err := os.CopyFS(e.repo, os.DirFS(target)); err != nil {
		t.Fatal(err)
	}
	demoKeyFiles(t, filepath.Join(e.repo, "certs"))
	t.Setenv("PQTRAIL_SCANNER_JSTS", filepath.Join(wd, "..", "..", "scanners", "jsts", "dist", "cli.js"))
	// --include-generated: jose ships its JavaScript under dist/ only.
	code, out, errs := e.run("scan", e.repo, "--log", e.log, "--out", e.out, "--keys", e.keys, "--policy-root", e.policyRoot,
		"--policy", "tr-02102-1@2026-01", "--policy", "bafin-am-11-2026@2026-12-07", "--policy", "nis-cg-roadmap@2025-06",
		"--context", filepath.Join(dir, "context.json"), "--keyfiles", "--include-generated", "--date", "2026-12-17")
	if code != 0 {
		t.Fatalf("scan: %s", errs)
	}
	record := out
	for _, extra := range [][]string{nil, {"--reevaluate"}} {
		vcode, vout, verrs := e.verify(e.bundlePath(), extra...)
		if vcode != 0 {
			t.Fatalf("verify %v: %s", extra, verrs)
		}
		record += vout
	}
	if err := os.WriteFile(filepath.Join(dir, "verify.txt"), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
}

// demoKeyFiles writes a synthetic CA, a server certificate and three private
// keys into dir.
func demoKeyFiles(t *testing.T, dir string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, kind string, der []byte) {
		t.Helper()
		must(os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600))
	}
	writeKey := func(name string, key any) {
		t.Helper()
		der, err := x509.MarshalPKCS8PrivateKey(key)
		must(err)
		write(name, "PRIVATE KEY", der)
	}
	must(os.MkdirAll(dir, 0o700))
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(err)
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	_, signKey, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pqtrail demo CA"},
		NotBefore: time.Unix(1_790_000_000, 0), NotAfter: time.Unix(2_100_000_000, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	must(err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "demo.invalid"},
		DNSNames: []string{"demo.invalid"}, NotBefore: ca.NotBefore, NotAfter: time.Unix(1_900_000_000, 0)}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &serverKey.PublicKey, caKey)
	must(err)
	write("ca.crt", "CERTIFICATE", caDER)
	write("server.crt", "CERTIFICATE", leafDER)
	writeKey("ca.key", caKey)
	writeKey("server.key", serverKey)
	writeKey("signing.key", signKey)
}
