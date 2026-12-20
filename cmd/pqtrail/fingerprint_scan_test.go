package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"pqtrail/internal/cbom"
	"pqtrail/internal/fingerprint"
)

var snippetToken = regexp.MustCompile(`pqtrail:snippet=sha256:[0-9a-f]{64}`)

// TestFingerprintScan runs a real scan and checks that the published CBOM
// carries finding fingerprints computed from the policy files and the
// component locations, without replacing snippet hashes.
func TestFingerprintScan(t *testing.T) {
	e := newEnv(t)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	scanner := filepath.Join(wd, "..", "..", "scanners", "jsts", "dist", "cli.js")
	if _, err := os.Stat(scanner); err != nil {
		t.Fatalf("js/ts scanner not built (%s); run make build-scanner", scanner)
	}
	t.Setenv("PQTRAIL_SCANNER_JSTS", scanner)

	src := "const crypto = require('crypto');\ncrypto.createHash('md5');\n"
	if err := os.WriteFile(filepath.Join(e.repo, "src", "hash.js"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.repo, "server.crt"), testCertPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}

	code, _, errs := e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--keyfiles",
		"--log", e.log, "--out", e.out, "--keys", e.keys, "--date", "2026-12-15", "--policy-root", e.policyRoot)
	if code != 0 {
		t.Fatalf("scan: %s", errs)
	}
	raw, err := os.ReadFile(filepath.Join(e.out, "cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !snippetToken.Match(raw) {
		t.Fatalf("cbom has no pqtrail:snippet=sha256:<64 hex> token:\n%s", raw)
	}
	bom, err := cbom.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}

	files, err := policyDirFiles(e.policyRoot, "tr-02102-1")
	if err != nil {
		t.Fatal(err)
	}

	if !hashableKeyfile(t, bom) {
		t.Fatal("no keyfile asset with a path and a cert or SPKI fingerprint")
	}
	if !stampedFinding(t, bom, files) {
		t.Fatal("no finding component carries a recomputed fingerprint")
	}
	if code, _, errs := e.verify(e.bundlePath(), "--reevaluate"); code != 0 {
		t.Fatalf("verify: %s", errs)
	}
}

func testCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "pqtrail-fingerprint"},
		NotBefore:    time.Unix(1_700_000_000, 0),
		NotAfter:     time.Unix(2_000_000_000, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// policyDirFiles reads one pack the way a scan hashes it: top-level files,
// keyed "<policy>/<filename>".
func policyDirFiles(root, name string) (map[string][]byte, error) {
	entries, err := os.ReadDir(filepath.Join(root, name))
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, name, e.Name())) // #nosec G304 -- name is a policy pack under the test policy root.
		if err != nil {
			return nil, err
		}
		out[name+"/"+e.Name()] = b
	}
	return out, nil
}

func hashableKeyfile(t *testing.T, bom *cbom.BOM) bool {
	t.Helper()
	for _, c := range cbom.CryptoAssets(bom) {
		if c.Prop(cbom.PropSource) != "keyfile" && c.Prop(cbom.PropSource) != "tls" && c.Prop(cbom.PropSource) != "image" {
			continue
		}
		if _, err := fingerprint.FromComponent(c); err == nil {
			return true
		}
	}
	return false
}

func stampedFinding(t *testing.T, bom *cbom.BOM, files map[string][]byte) bool {
	t.Helper()
	found := false
	for _, c := range cbom.CryptoAssets(bom) {
		for _, p := range c.Properties {
			if p.Name != "pqtrail:findingFingerprint" {
				continue
			}
			ruleID, fp, ok := cutFinding(p.Value)
			if !ok {
				t.Fatalf("malformed fingerprint %q on %s", p.Value, c.BOMRef)
			}
			content, ok := ruleContent(c, ruleID)
			if !ok {
				t.Fatalf("%s has no rule content for %s", c.BOMRef, ruleID)
			}
			wantContent, err := fingerprint.ContentHash(files, ruleID)
			if err != nil {
				t.Fatal(err)
			}
			if content != wantContent {
				t.Fatalf("%s %s content %s, want %s", c.BOMRef, ruleID, content, wantContent)
			}
			locs, err := fingerprint.FromComponent(c)
			if err != nil {
				t.Fatal(err)
			}
			want, err := fingerprint.Fingerprint(c.BOMRef, ruleID, content, locs)
			if err != nil {
				t.Fatal(err)
			}
			if fp != want {
				t.Fatalf("%s %s fingerprint %s, want %s", c.BOMRef, ruleID, fp, want)
			}
			found = true
		}
	}
	return found
}

func cutFinding(v string) (ruleID, fp string, ok bool) {
	for i := 0; i < len(v); i++ {
		if v[i] == ' ' {
			return v[:i], v[i+1:], v[:i] != "" && v[i+1:] != ""
		}
	}
	return "", "", false
}

func ruleContent(c cbom.Component, ruleID string) (string, bool) {
	specific := "pqtrail:ruleContent." + ruleID
	for _, p := range c.Properties {
		if p.Name == specific || p.Name == "pqtrail:ruleContent" {
			return p.Value, p.Value != ""
		}
	}
	return "", false
}
