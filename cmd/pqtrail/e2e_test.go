package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/evidence"
)

// env sets up a target repo, keys, a fake scanner and the real policy tree.
type env struct {
	t                          *testing.T
	root, repo, keys, log, out string
	policyRoot                 string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed") // make check fails earlier on missing node (tools target)
	}
	root := t.TempDir()
	e := &env{t: t, root: root, repo: filepath.Join(root, "target"), keys: filepath.Join(root, "keys"),
		log: filepath.Join(root, "log"), out: filepath.Join(root, "out")}
	if err := os.MkdirAll(filepath.Join(e.repo, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.repo, "src", "a.ts"), []byte("// placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	t.Setenv("PQTRAIL_SCANNER_JSTS", filepath.Join(wd, "testdata", "fake-scanner.mjs"))
	e.policyRoot = filepath.Join(wd, "..", "..", "policy")
	if code, _, errs := e.run("keygen", "--keys", e.keys); code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	return e
}

func (e *env) run(args ...string) (int, string, string) {
	var o, er bytes.Buffer
	code := run(args, &o, &er)
	return code, o.String(), er.String()
}

func (e *env) scan(extra ...string) {
	e.t.Helper()
	args := append([]string{"scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--date", "2026-12-15", "--policy-root", e.policyRoot}, extra...)
	if code, _, errs := e.run(args...); code != 0 {
		e.t.Fatalf("scan: %s", errs)
	}
}

func (e *env) verify(bundle string, extra ...string) (int, string, string) {
	args := append([]string{"verify", bundle, "--log", e.log, "--keys", e.keys, "--policy-root", e.policyRoot}, extra...)
	return e.run(args...)
}

func (e *env) bundlePath() string { return filepath.Join(e.out, "bundle.json") }

func mustFail(t *testing.T, name string, code int, stderr, want string) {
	t.Helper()
	if code == 0 {
		t.Fatalf("%s: verification passed, want failure", name)
	}
	if !strings.Contains(stderr, "FAILED") || !strings.Contains(stderr, want) {
		t.Fatalf("%s: stderr %q does not contain %q", name, stderr, want)
	}
}

func TestRejectedAPINameIsReported(t *testing.T) {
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
	src := "const s = require('libsodium-wrappers');\ns['crypto_aead_aes256gcm_encrypt pqtrail:context=test']();\n"
	if err := os.WriteFile(filepath.Join(e.repo, "src", "a.js"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--date", "2026-12-15", "--policy-root", e.policyRoot)
	if code != 0 {
		t.Fatalf("scan: %s", errs)
	}
	const want = "rejected API name at src/a.js:2:1: libsodium-wrappers.crypto_aead_aes256gcm_encrypt pqtrail:context=test"
	if !strings.Contains(errs, "warning: "+want) {
		t.Fatalf("stderr missing the warning:\n%s", errs)
	}
	rep, err := os.ReadFile(filepath.Join(e.out, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	// The report escapes "_" so the name cannot become Markdown emphasis.
	const reported = "WARNING: rejected API name at src/a.js:2:1: libsodium-wrappers.crypto\\_aead\\_aes256gcm\\_encrypt pqtrail:context=test."
	if !bytes.Contains(rep, []byte(reported)) {
		t.Fatalf("report missing the warning:\n%s", rep)
	}
	cb, err := os.ReadFile(filepath.Join(e.out, "cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cb, []byte("pqtrail:warning.unsafeApi")) {
		t.Fatal("cbom missing the warning property")
	}
	if bytes.Contains(cb, []byte(`"additionalContext":"libsodium-wrappers.crypto_aead_aes256gcm_encrypt pqtrail:context=test`)) {
		t.Fatalf("rejected API was recorded as an occurrence:\n%s", cb)
	}
	if code, _, errs := e.verify(e.bundlePath(), "--reevaluate"); code != 0 {
		t.Fatalf("verify: %s", errs)
	}
}

func TestScanVerifyReevaluate(t *testing.T) {
	e := newEnv(t)
	e.scan()
	for _, f := range []string{"cbom.json", "evaluation.json", "report.md", "bundle.json"} {
		if _, err := os.Stat(filepath.Join(e.out, f)); err != nil {
			t.Fatal(err)
		}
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
	for _, want := range []string{"TR02102-1-MD5", "TR02102-1-ECB", "Unresolved usages", "src/a.ts"} {
		if !bytes.Contains(rep, []byte(want)) {
			t.Fatalf("report missing %q", want)
		}
	}
}

func TestScanIsReproducible(t *testing.T) {
	e := newEnv(t)
	e.scan()
	first := map[string][]byte{}
	for _, f := range []string{"cbom.json", "evaluation.json", "report.md"} {
		first[f], _ = os.ReadFile(filepath.Join(e.out, f))
	}
	e.out = filepath.Join(e.root, "out2")
	e.scan()
	for f, want := range first {
		got, _ := os.ReadFile(filepath.Join(e.out, f))
		if !bytes.Equal(got, want) {
			t.Fatalf("%s differs between two scans of the same input", f)
		}
	}
	// Both bundles verify against the shared, grown log.
	if code, _, errs := e.verify(e.bundlePath()); code != 0 {
		t.Fatalf("second bundle: %s", errs)
	}
	if code, _, errs := e.verify(filepath.Join(e.root, "out", "bundle.json")); code != 0 {
		t.Fatalf("first bundle against grown log: %s", errs)
	}
}

func TestRefusesToWriteIntoTarget(t *testing.T) {
	e := newEnv(t)
	code, _, errs := e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log,
		"--out", filepath.Join(e.repo, "out"), "--keys", e.keys, "--policy-root", e.policyRoot)
	mustFail(t, "out inside target", code, errs, "inside the scanned repository")
}

func TestVerifyNegative(t *testing.T) {
	e := newEnv(t)
	e.scan()
	orig, err := os.ReadFile(e.bundlePath())
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		p := filepath.Join(e.root, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("single byte change", func(t *testing.T) {
		step := len(orig) / 97
		if step == 0 {
			step = 1
		}
		for i := 0; i < len(orig); i += step {
			mut := append([]byte(nil), orig...)
			mut[i] ^= 0x01
			code, _, errs := e.verify(write("flip.json", mut))
			if code == 0 {
				t.Fatalf("byte %d flipped: verification passed", i)
			}
			if !strings.Contains(errs, "FAILED") {
				t.Fatalf("byte %d: no clear error: %q", i, errs)
			}
		}
	})

	// Structural tampering is done on the parsed bundle and re-encoded with
	// the canonical encoder, as an attacker would.
	parsed := func() *evidence.Bundle {
		b, err := evidence.ParseBundle(orig)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	encode := func(b *evidence.Bundle) []byte {
		out, err := b.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if !bytes.Equal(encode(parsed()), orig) {
		t.Fatal("re-encoding is not canonical; structural negative tests would be vacuous")
	}

	t.Run("envelope swapped", func(t *testing.T) {
		b := parsed()
		b.Entries[0].Envelope, b.Entries[1].Envelope = b.Entries[1].Envelope, b.Entries[0].Envelope
		code, _, errs := e.verify(write("swap.json", encode(b)))
		mustFail(t, "swap", code, errs, "unexpected predicate type")
	})

	for _, alg := range []string{"ed25519:", "mldsa65:"} {
		t.Run("signature removed "+alg, func(t *testing.T) {
			b := parsed()
			env := &b.Entries[0].Envelope
			var kept []evidence.Signature
			for _, s := range env.Signatures {
				if !strings.HasPrefix(s.KeyID, alg) {
					kept = append(kept, s)
				}
			}
			if len(kept) != len(env.Signatures)-1 {
				t.Fatalf("expected exactly one %s signature", alg)
			}
			env.Signatures = kept
			code, _, errs := e.verify(write("nosig.json", encode(b)))
			mustFail(t, "signature removed", code, errs, "signature")
		})
	}

	t.Run("different policy version on reevaluate", func(t *testing.T) {
		code, _, errs := e.verify(e.bundlePath(), "--reevaluate", "--policy", "tr-02102-1@2025-01")
		mustFail(t, "policy version", code, errs, "different policy version")
	})

	t.Run("modified policy content on reevaluate", func(t *testing.T) {
		alt := filepath.Join(e.root, "policy-alt")
		copyDir(t, e.policyRoot, alt)
		p := filepath.Join(alt, "tr-02102-1", "rules.rego")
		b, _ := os.ReadFile(p)
		if err := os.WriteFile(p, append(b, []byte("\n# tampered\n")...), 0o600); err != nil {
			t.Fatal(err)
		}
		code, _, errs := run2(e, "verify", e.bundlePath(), "--log", e.log, "--keys", e.keys, "--reevaluate", "--policy-root", alt)
		mustFail(t, "policy content", code, errs, "policy content differs")
	})

	// The current entry bundle of a 3-entry log is tile/entries/000.p/3; the
	// partial bundles .../1 and .../2 are left over from earlier sizes.
	entryBundle := filepath.Join(e.log, "tile", "entries", "000.p", "3")
	if _, err := os.Stat(entryBundle); err != nil {
		t.Fatalf("expected log layout: %v", err)
	}
	tamperLog := func(t *testing.T, name string, mutate func()) {
		bak := filepath.Join(e.root, "log-backup-"+strings.ReplaceAll(name, " ", "-"))
		copyDir(t, e.log, bak)
		defer copyDir(t, bak, e.log) // restore by copying back (no deletion)
		mutate()
		code, _, errs := e.verify(e.bundlePath())
		mustFail(t, name, code, errs, "log entry does not match envelope")
	}
	t.Run("last entry removed from log", func(t *testing.T) {
		tamperLog(t, "entry removed", func() {
			two, err := os.ReadFile(filepath.Join(e.log, "tile", "entries", "000.p", "2"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(entryBundle, two, 0o600); err != nil {
				t.Fatal(err)
			}
		})
	})
	t.Run("entry bundle truncated", func(t *testing.T) {
		tamperLog(t, "entry truncated", func() {
			if err := os.WriteFile(entryBundle, []byte{}, 0o600); err != nil {
				t.Fatal(err)
			}
		})
	})
}

func run2(_ *env, args ...string) (int, string, string) {
	var o, er bytes.Buffer
	code := run(args, &o, &er)
	return code, o.String(), er.String()
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}
