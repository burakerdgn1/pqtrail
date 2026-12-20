package main

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/cbom"
)

func testCertificate(t *testing.T) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "pqtrail-e2e"},
		NotBefore: time.Unix(1_700_000_000, 0), NotAfter: time.Unix(2_000_000_000, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

// dockerSave builds a "docker save" archive of one layer with the given files.
func dockerSave(t *testing.T, path string, files map[string][]byte) {
	t.Helper()
	tarOf := func(files map[string][]byte) []byte {
		var buf bytes.Buffer
		w := tar.NewWriter(&buf)
		names := make([]string, 0, len(files))
		for n := range files {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			if err := w.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(files[n]); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	layer := tarOf(files)
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	config := []byte(`{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["sha256:` + sum(layer) + `"]}}`)
	manifest, err := json.Marshal([]map[string]any{{"Config": sum(config) + ".json", "RepoTags": []string{"e2e:latest"}, "Layers": []string{"layer/layer.tar"}}})
	if err != nil {
		t.Fatal(err)
	}
	all := tarOf(map[string][]byte{"manifest.json": manifest, sum(config) + ".json": config, "layer/layer.tar": layer})
	if err := os.WriteFile(path, all, 0o600); err != nil {
		t.Fatal(err)
	}
}

// inputs adds one input of every kind to e and returns the scan arguments. The
// only server contacted is one of this process on 127.0.0.1.
func inputs(t *testing.T, e *env) []string {
	t.Helper()
	der, key := testCertificate(t)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(e.repo, "server.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	img := filepath.Join(e.root, "app.tar")
	dockerSave(t, img, map[string][]byte{"etc/ssl/app.crt": certPEM})

	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(30 * time.Second))
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	targets := filepath.Join(e.root, "targets.json")
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(targets, []byte(`{"version":"pqtrail-targets/v0.1","authorization":"test server of this process",
"targets":[{"host":"127.0.0.1","port":`+port+`}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	imported := filepath.Join(wd, "..", "..", "internal", "importer", "testdata", "cbomkit-style.cdx16.json")
	return []string{"--keyfiles", "--image", img, "--tls-targets", targets, "--import", imported}
}

// Code, key files, a container image, a TLS server and an imported CBOM end up
// in one inventory and one evidence chain.
func TestAllSourcesOneInventoryOneEvidenceChain(t *testing.T) {
	e := newEnv(t)
	args := inputs(t, e)
	e.scan(args...)

	raw, err := os.ReadFile(filepath.Join(e.out, "cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Validate(raw); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("key material in CBOM")
	}
	b, err := cbom.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	refs := map[string]bool{}
	sources := map[string]bool{}
	var shared []string // sources of the one certificate, seen three times
	for _, c := range cbom.CryptoAssets(b) {
		if refs[c.BOMRef] {
			t.Fatalf("duplicate asset %s", c.BOMRef)
		}
		refs[c.BOMRef] = true
		var own []string
		for _, p := range c.Properties {
			if p.Name == cbom.PropSource {
				own = append(own, p.Value)
				sources[p.Value] = true
			}
		}
		if len(own) == 0 {
			t.Errorf("%s has no source", c.Name)
		}
		if c.Name == "X.509 ECDSA-SHA-256" && c.CryptoProperties.AssetType == "certificate" && len(own) == 3 {
			shared = own
			if n := len(c.Evidence.Occurrences); n < 3 {
				t.Errorf("certificate has %d occurrences", n)
			}
		}
	}
	for _, s := range []string{"jsts", "keyfile", "image", "tls", "import"} {
		if !sources[s] {
			t.Errorf("no asset from %s", s)
		}
	}
	slices.Sort(shared)
	if !slices.Equal(shared, []string{"image", "keyfile", "tls"}) {
		t.Errorf("certificate not merged across sources: %v", shared)
	}

	code, out, errs := e.verify(e.bundlePath(), "--reevaluate")
	if code != 0 {
		t.Fatalf("verify: %s", errs)
	}
	for _, want := range []string{"Ed25519", "ML-DSA-65", "OK log", "OK reevaluate"} {
		if !strings.Contains(out, want) {
			t.Fatalf("verify output missing %q:\n%s", want, out)
		}
	}
	rep, _ := os.ReadFile(filepath.Join(e.out, "report.md"))
	for _, want := range []string{"src/a.ts", "server.crt", "app.tar", "127.0.0.1:", "test server of this process"} {
		if !bytes.Contains(rep, []byte(want)) {
			t.Errorf("report missing %q", want)
		}
	}

	// A location without a line has no ":0".
	if bytes.Contains(rep, []byte(":0,")) || bytes.Contains(rep, []byte(":0 |")) {
		t.Error("report shows line 0")
	}

	// The same inputs give the same inventory and report.
	first := map[string][]byte{"cbom.json": raw, "report.md": rep}
	e.out = filepath.Join(e.root, "out2")
	e.scan(args...)
	for f, want := range first {
		if got, _ := os.ReadFile(filepath.Join(e.out, f)); !bytes.Equal(got, want) {
			t.Errorf("%s differs between two scans", f)
		}
	}
}

func TestScanWithoutRepository(t *testing.T) {
	e := newEnv(t)
	args := inputs(t, e)[1:] // without --keyfiles
	code, _, errs := e.run(append([]string{"scan", "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--policy-root", e.policyRoot, "--date", "2026-12-15"}, args...)...)
	if code != 0 {
		t.Fatalf("scan: %s", errs)
	}
	if code, _, errs := e.verify(e.bundlePath(), "--reevaluate"); code != 0 {
		t.Fatalf("verify: %s", errs)
	}
}

func TestSourceArgumentsRefused(t *testing.T) {
	e := newEnv(t)
	base := []string{"--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out, "--keys", e.keys, "--policy-root", e.policyRoot}
	inRepo := filepath.Join(e.repo, "targets.json")
	if err := os.WriteFile(inRepo, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(e.root, "link.json")
	if err := os.Symlink(inRepo, link); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"nothing to scan":       {nil, "need <repo>"},
		"keyfiles without repo": {[]string{"--keyfiles", "--import", inRepo}, "--keyfiles needs"},
		"targets in repo":       {[]string{e.repo, "--tls-targets", inRepo}, "inside the scanned repository"},
		"targets linked":        {[]string{e.repo, "--tls-targets", link}, "inside the scanned repository"},
		"bad allowlist":         {[]string{"--tls-targets", inRepo}, "tlsscan"},
	} {
		code, _, errs := e.run(append(append([]string{"scan"}, c.args...), base...)...)
		if code == 0 || !strings.Contains(errs, c.want) {
			t.Errorf("%s: code %d, %q", name, code, errs)
		}
	}
	if _, err := os.Stat(e.out); err == nil {
		t.Error("output written")
	}
}

func TestImagesWithSameNameRefused(t *testing.T) {
	e := newEnv(t)
	code, _, errs := e.run("scan", "--image", filepath.Join(e.root, "prod", "app.tar"), "--image", filepath.Join(e.root, "staging", "app.tar"),
		"--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out, "--keys", e.keys, "--policy-root", e.policyRoot)
	if code != 2 || !strings.Contains(errs, "same file name") {
		t.Fatalf("code %d, %q", code, errs)
	}
}

func TestUnreadImageLayerIsReported(t *testing.T) {
	e := newEnv(t)
	img := filepath.Join(e.root, "zstd.tar")
	layer := []byte{0x28, 0xb5, 0x2f, 0xfd, 0}
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	config := []byte(`{"rootfs":{"type":"layers","diff_ids":["sha256:` + sum(layer) + `"]}}`)
	manifest := []byte(`[{"Config":"` + sum(config) + `.json","Layers":["layer.tar"]}]`)
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for name, data := range map[string][]byte{"manifest.json": manifest, sum(config) + ".json": config, "layer.tar": layer} {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(img, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := e.run("scan", "--image", img, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--policy-root", e.policyRoot, "--date", "2026-12-15")
	if code != 0 || !strings.Contains(errs, "warning: unread container image layers: 1;") {
		t.Fatalf("code %d, %q", code, errs)
	}
	rep, err := os.ReadFile(filepath.Join(e.out, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"WARNING: unread container image layers: 1", "zstd, bzip2 and xz layers are not read"} {
		if !bytes.Contains(rep, []byte(want)) {
			t.Errorf("report missing %q", want)
		}
	}
	if code, _, errs := e.verify(e.bundlePath(), "--reevaluate"); code != 0 {
		t.Fatalf("verify: %s", errs)
	}
}
