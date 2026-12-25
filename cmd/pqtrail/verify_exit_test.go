package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/verify"
)

// A failed check is a failed verification: exit 1, whichever check it is.
func TestVerifyExitsOneWhenDecisionExpired(t *testing.T) {
	e := newEnv(t)
	day := func(d int) time.Time { return time.Date(2026, 3, d, 12, 0, 0, 0, time.UTC) }
	vkey, root, args, _ := decisionScan(t, e, []time.Time{day(1), day(5), day(5)}, "2026-03-02")
	if code, _, errs := e.run(args...); code != 1 || !strings.Contains(errs, "decision-validity (expired)") {
		t.Fatalf("scan: exit %d, want 1: %s", code, errs)
	}
	dir := filepath.Join(e.root, "extracted")
	code, out, errs := e.verify(e.bundlePath(), "--reevaluate", "--witness", vkey, "--trust-root", root, "--extract", dir)
	assertDecisionFailure(t, code, out, errs, "expired")
	assertNothingExtracted(t, dir)
}

func TestVerifyExtractWritesNothingWhenRevoked(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	demo := filepath.Join(root, "demo", "f4-uctan-uca-2026-12-18")
	wasm := filepath.Join(root, "demo", "wasm-verify")
	keys := t.TempDir()
	copyPub(t, filepath.Join(wasm, "f4-ed25519.pub"), filepath.Join(keys, "ed25519.pub"))
	copyPub(t, filepath.Join(wasm, "f4-mldsa65.pub"), filepath.Join(keys, "mldsa65.pub"))
	copyPub(t, filepath.Join(wasm, "f4-checkpoint.vkey"), filepath.Join(keys, "checkpoint.vkey"))
	dir := filepath.Join(t.TempDir(), "extracted")
	code, out, errs := runCmd(t,
		"verify", filepath.Join(demo, "after-revoke", "bundle.json"),
		"--log", filepath.Join(demo, "log"), "--keys", keys,
		"--witness", filepath.Join(wasm, "f4-witness.vkey"),
		"--trust-root", strings.TrimSpace(readPub(t, filepath.Join(demo, "trust-root"))),
		"--policy-root", filepath.Join(root, "policy"), "--extract", dir)
	assertDecisionFailure(t, code, out, errs, "revoked")
	assertNothingExtracted(t, dir)
}

// The re-evaluation is part of the verification, so it runs before any file
// is written.
func TestVerifyExtractWritesNothingWhenReevaluationFails(t *testing.T) {
	e := newEnv(t)
	e.scan()
	dir := filepath.Join(e.root, "extracted")
	code, _, errs := e.verify(e.bundlePath(), "--reevaluate", "--policy", "nis-cg-roadmap@2025-06", "--extract", dir)
	if code != 1 || !strings.Contains(errs, "reevaluate:") {
		t.Fatalf("exit %d, want 1 from the re-evaluation:\n%s", code, errs)
	}
	assertNothingExtracted(t, dir)
}

func TestFailedChecksNamesEveryFailedCheck(t *testing.T) {
	for _, tc := range []struct {
		name   string
		checks []verify.Check
		want   []string
	}{
		{"none", []verify.Check{{Name: "ed25519", Result: verify.CheckPassed}, {Name: "witness-time", Result: verify.CheckUnchecked}}, nil},
		{"any check", []verify.Check{{Name: "witness-time", Result: verify.CheckFailed}}, []string{"witness-time"}},
		{"several", []verify.Check{
			{Name: "ed25519", Result: verify.CheckFailed, Code: "bad"},
			{Name: "decision-validity", Result: verify.CheckFailed, Code: "revoked"},
		}, []string{"ed25519 (bad)", "decision-validity (revoked)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := failedChecks(tc.checks)
			if (err != nil) != (len(tc.want) > 0) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%v does not name %q", err, w)
				}
			}
		})
	}
}

func assertDecisionFailure(t *testing.T, code int, out, errs, status string) {
	t.Helper()
	if code != 1 {
		t.Errorf("exit %d, want 1\n%s\n%s", code, errs, out)
	}
	if !strings.Contains(out, "check decision-validity failed") {
		t.Errorf("no failed decision-validity line:\n%s", out)
	}
	if !strings.Contains(errs, "decision-validity ("+status+")") {
		t.Errorf("stderr does not name the failed check and %q:\n%s", status, errs)
	}
}

func assertNothingExtracted(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("failed verification left %s behind: %v", dir, err)
	}
}
