package keyfiles

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"pqtrail/internal/cbom"
)

func write(t testing.TB, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// scanDir scans root and checks schema validity and that normalisation is a
// no-op on the result.
func scanDir(t testing.TB, root string, o Options) (*cbom.BOM, []byte) {
	t.Helper()
	b, err := ScanDir(context.Background(), root, o)
	if err != nil {
		t.Fatal(err)
	}
	raw := must(cbom.Marshal(b))
	if err := cbom.Validate(raw); err != nil {
		t.Fatal(err)
	}
	again := must(cbom.Parse(raw))
	if err := cbom.Normalize(again); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, must(cbom.Marshal(again))) {
		t.Error("result is not normalised")
	}
	return b, raw
}

func meta(t testing.TB, b *cbom.BOM) (counts map[string]string, paths []string) {
	t.Helper()
	var props []struct{ Name, Value string }
	if err := json.Unmarshal(b.Metadata.Extra["properties"], &props); err != nil {
		t.Fatal(err)
	}
	counts = map[string]string{}
	for _, p := range props {
		if p.Name == propSkipPath {
			paths = append(paths, p.Value)
		} else {
			counts[strings.TrimPrefix(p.Name, propSkipped)] = p.Value
		}
	}
	return counts, paths
}

func TestScanDir(t *testing.T) {
	root := filepath.Join(t.TempDir(), "repo")
	outside := filepath.Join(t.TempDir(), "outside.pem")
	key := pemOf("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(ecKey())))
	if err := os.WriteFile(outside, key, 0o600); err != nil {
		t.Fatal(err)
	}
	cert := certFor(ecKey(), 0)
	write(t, root, "a/server.crt", cert)
	write(t, root, "test/server.crt", cert)
	write(t, root, "noname", key)
	write(t, root, "main.go", []byte("package main"))
	write(t, root, "bad.pem", []byte("junk"))
	write(t, root, "big.bin", make([]byte, 5000))
	write(t, root, ".git/objects/aa/bb", key)
	write(t, root, "mirror/HEAD", []byte("ref: refs/heads/main"))
	write(t, root, "mirror/refs/heads/main", nil)
	write(t, root, "mirror/objects/pack/x.pem", key)
	write(t, root, "src/objects/real.pem", key)
	for link, target := range map[string]string{"link.pem": outside, "linkdir": filepath.Dir(outside), "loop": "."} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(root, "pipe.pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	write(t, root, "noperm.key", key)
	if err := os.Chmod(filepath.Join(root, "noperm.key"), 0); err != nil {
		t.Fatal(err)
	}

	b, raw := scanDir(t, root, Options{MaxFileBytes: 4096})
	var files []string
	for _, c := range b.Components {
		if c.Type == cbom.TypeFile {
			files = append(files, c.Name)
		}
	}
	if want := []string{"a/server.crt", "noname", "src/objects/real.pem", "test/server.crt"}; !slices.Equal(files, want) {
		t.Errorf("files %q, want %q", files, want)
	}
	counts, paths := meta(t, b)
	want := map[string]string{"gitDirs": "2", "symlink": "3", "special": "1", "tooLarge": "1", "unrecognized": "1", "unreadable": "1"}
	if os.Getuid() == 0 {
		want["unreadable"] = "0"
	}
	for _, r := range skipCounters {
		w := want[r]
		if w == "" {
			w = "0"
		}
		if counts[r] != w {
			t.Errorf("skipped.%s = %q, want %s", r, counts[r], w)
		}
	}
	for _, p := range []string{"bad.pem", "big.bin", "link.pem", "pipe.pem", ".git", "mirror/objects"} {
		if !slices.Contains(paths, p) {
			t.Errorf("skipped path %s is not listed in %q", p, paths)
		}
	}
	for _, c := range b.Components {
		if c.Evidence == nil {
			continue
		}
		for _, o := range c.Evidence.Occurrences {
			if marked := strings.HasSuffix(o.AdditionalContext, " pqtrail:context=test"); marked != strings.HasPrefix(o.Location, "test/") {
				t.Errorf("%s: wrong test marker: %q", o.Location, o.AdditionalContext)
			}
		}
	}
	if b.Metadata.Component.Name != "repo" {
		t.Error("root name")
	}
	if strings.Contains(string(raw), filepath.Dir(root)) {
		t.Error("absolute path in output")
	}
	if _, second := scanDir(t, root, Options{MaxFileBytes: 4096}); !bytes.Equal(raw, second) {
		t.Error("two scans differ")
	}
}

func TestScanDirLimits(t *testing.T) {
	root := t.TempDir()
	for i := range 60 {
		write(t, root, fmt.Sprintf("f%02d.pem", i), []byte("x"))
	}
	b, _ := scanDir(t, root, Options{MaxFiles: 5})
	counts, paths := meta(t, b)
	if counts["fileCap"] != "55" || counts["unrecognized"] != "5" || counts[propFiles] != "5" {
		t.Errorf("counts %v", counts)
	}
	if len(paths) != 50 || paths[0] != "f00.pem" {
		t.Errorf("%d paths, first %q", len(paths), paths[0])
	}

	deep := t.TempDir()
	write(t, deep, strings.Repeat("d/", maxDirDepth+1)+"k.pem", pemOf("PUBLIC KEY", spkiOf(&ecKey().PublicKey)))
	b, _ = scanDir(t, deep, Options{})
	if counts, _ := meta(t, b); counts["tooDeep"] != "1" {
		t.Errorf("counts %v", counts)
	}

	for _, o := range []Options{{MaxFileBytes: -1}, {MaxFiles: -1}, {MaxFileBytes: MaxDataBytes + 1}} {
		if _, err := ScanDir(context.Background(), root, o); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	if _, err := ScanDir(context.Background(), filepath.Join(root, "missing"), Options{}); err == nil {
		t.Error("missing root accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if b, err := ScanDir(ctx, root, Options{}); !errors.Is(err, context.Canceled) || b != nil {
		t.Errorf("cancelled scan: %v %v", b, err)
	}
	b, _ = scanDir(t, t.TempDir(), Options{})
	if len(b.Components) != 0 {
		t.Error("components from an empty directory")
	}
}

func TestOutputCap(t *testing.T) {
	s := &scanner{counts: map[string]int{}, paths: map[string][]string{}, bom: &cbom.BOM{}, output: maxOutputBytes, ctx: context.Background()}
	dir := t.TempDir()
	write(t, dir, "a.der", spkiOf(&ecKey().PublicKey))
	s.root = must(os.OpenRoot(dir))
	defer func() { _ = s.root.Close() }()
	s.opts = Options{MaxFileBytes: 1 << 20, MaxFiles: 1}
	s.file("a.der")
	if s.counts["outputCap"] != 1 || len(s.bom.Components) != 0 {
		t.Errorf("counts %v", s.counts)
	}
}

// secretNeedles returns 24-byte windows of secret in the encodings that could
// show up in text. Short windows also catch partial leaks.
func secretNeedles(secret []byte) [][]byte {
	const w = 24
	var out [][]byte
	for i := 0; i+w <= len(secret); i += 8 {
		p := secret[i : i+w]
		out = append(out, bytes.Clone(p), []byte(hex.EncodeToString(p)), []byte(strings.ToUpper(hex.EncodeToString(p))))
	}
	for shift := range 3 { // base64 of the secret at any alignment
		for i := shift; i+w <= len(secret); i += 24 {
			out = append(out, []byte(base64.RawStdEncoding.EncodeToString(secret[i:i+w])), []byte(base64.RawURLEncoding.EncodeToString(secret[i:i+w])))
		}
	}
	return out
}

// No private key material may appear in output or errors, whatever the
// encoding, also for damaged and mislabelled files.
func TestNoSecretsInOutput(t *testing.T) {
	root := t.TempDir()
	var secrets [][]byte
	var errs bytes.Buffer
	n := 0
	add := func(data []byte, private ...[]byte) {
		write(t, root, fmt.Sprintf("k%03d.key", n), data)
		n++
		secrets = append(secrets, private...)
		for _, cut := range [][]byte{data, data[:len(data)*2/3], data[len(data)/3:], append(bytes.Clone(data), "tail"...)} {
			if _, err := ScanBytes("loc", cut); err != nil {
				errs.WriteString(err.Error() + "\n")
			}
		}
	}
	for i := range 12 {
		rk := rsaKey()
		if i > 0 && i < 3 {
			rk = must(generateRSA())
		}
		p1 := x509.MarshalPKCS1PrivateKey(rk)
		rs := [][]byte{rk.D.Bytes(), rk.Primes[0].Bytes(), rk.Primes[1].Bytes(), rk.Precomputed.Dp.Bytes(), rk.Precomputed.Dq.Bytes(), rk.Precomputed.Qinv.Bytes()}
		ek := must(generateEC())
		scalar := must(ek.Bytes())
		_, ed, _ := ed25519.GenerateKey(rand.Reader)
		ml := mldsaKey(mldsa.MLDSA44())
		p8rsa, p8ec := must(x509.MarshalPKCS8PrivateKey(rk)), must(x509.MarshalPKCS8PrivateKey(ek))
		p8ed, p8ml := must(x509.MarshalPKCS8PrivateKey(ed)), must(x509.MarshalPKCS8PrivateKey(ml))
		for _, d := range [][]byte{p1, p8rsa, pemOf("RSA PRIVATE KEY", p1), pemOf("PRIVATE KEY", p8rsa), pemOf("CERTIFICATE", p8rsa), pemOf("PUBLIC KEY", p1), pemOf("RSA PUBLIC KEY", p1), pemOf("DH PARAMETERS", p1[4:])} {
			add(d, rs...)
		}
		for _, d := range [][]byte{p8ec, pemOf("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(ek))), pemOf("CERTIFICATE REQUEST", p8ec)} {
			add(d, scalar)
		}
		add(p8ed, ed.Seed())
		add(pemOf("PRIVATE KEY", p8ml), ml.Bytes())
		priv := append(make([]byte, 8), sshStr([]byte("ssh-ed25519"), ed[32:], ed)...)
		add(pemOf("OPENSSH PRIVATE KEY", opensshKey("none", "none", sshEdBlob(ed.Public().(ed25519.PublicKey)), priv)), ed.Seed())
		add(pfx(macSHA256(), dataInfo(derSeq(bag(oidKeyBag, p8ec)))), scalar)
		add(keystoreBytes(magicJKS, jksEntry{tag: 1, key: p8ec}), scalar)
		add(must(json.Marshal(map[string]string{"key": string(pemOf("PRIVATE KEY", p8ec))})), scalar)
		//nolint:staticcheck // legacy format under test
		enc := must(x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", p1, []byte("hunter2-password"), x509.PEMCipherAES128))
		add(pem.EncodeToMemory(enc), append(rs, []byte("hunter2-password-hunter2"))...)
	}
	b, raw := scanDir(t, root, Options{})
	found := 0
	for _, c := range b.Components {
		if strings.HasPrefix(c.Name, "private-key") {
			found += len(c.Evidence.Occurrences)
			if c.CryptoProperties.RelatedCryptoMaterialProperties.Value != nil {
				t.Error("value is set")
			}
		}
	}
	if found < n/2 {
		t.Fatalf("only %d keys found in %d files; the test proves nothing", found, n)
	}
	if errs.Len() == 0 {
		t.Fatal("no error was produced; the test proves nothing")
	}
	checked := 0
	for i, s := range secrets {
		for _, needle := range secretNeedles(s) {
			checked++
			if bytes.Contains(raw, needle) || bytes.Contains(errs.Bytes(), needle) {
				t.Fatalf("private material of key %d appears in the output", i) // never print it
			}
		}
	}
	t.Logf("%d files, %d private key occurrences, %d needles", n, found, checked)
}

func TestLargeTreeCost(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	root := t.TempDir()
	text := bytes.Repeat([]byte("const x = require('crypto');\n"), 300) // 8.7 KB
	for i := range 5000 {
		write(t, root, fmt.Sprintf("d%02d/f%04d.js", i%50, i), text)
	}
	start := time.Now()
	scanDir(t, root, Options{})
	t.Logf("5000 files, %d MB: %v", 5000*len(text)>>20, time.Since(start))
}

// TestRealTree measures a directory of choice:
// PQTRAIL_KEYFILES_TREE=$(go env GOROOT) go test -run RealTree -v .
func TestRealTree(t *testing.T) {
	root := os.Getenv("PQTRAIL_KEYFILES_TREE")
	if root == "" {
		t.Skip("PQTRAIL_KEYFILES_TREE is not set")
	}
	start := time.Now()
	b, raw := scanDir(t, root, Options{})
	counts, paths := meta(t, b)
	t.Logf("%v, %d components, %d bytes, %v", time.Since(start), len(b.Components), len(raw), counts)
	t.Logf("skipped: %q", paths)
}
