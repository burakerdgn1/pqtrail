package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/witness"
)

func TestScanAndVerifyWithWitness(t *testing.T) {
	e := newEnv(t)
	wdir := filepath.Join(e.root, "witness")
	if code, _, errs := e.run("witness", "keygen", "--dir", wdir, "--name", "witness.example/w1"); code != 0 {
		t.Fatalf("witness keygen: %s", errs)
	}
	vkey := filepath.Join(wdir, witness.VKeyFile)
	key, err := witness.LoadKey(wdir)
	if err != nil {
		t.Fatal(err)
	}
	logVer, err := evidence.LoadVerifier(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	srv, err := witness.NewServer(witness.Config{Key: key, Logs: []*evidence.Verifier{logVer},
		StatePath: filepath.Join(wdir, "state.json"), Init: true, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()

	e.scan("--witness-url", hs.URL, "--witness", vkey)
	code, out, errs := e.verify(e.bundlePath(), "--witness", vkey, "--max-age", "1h", "--reevaluate")
	if code != 0 || !strings.Contains(out, "OK time: witness witness.example/w1") || !strings.Contains(out, "valid as of ") {
		t.Fatalf("verify: %d %s %s", code, out, errs)
	}
	code, _, errs = e.verify(e.bundlePath())
	mustFail(t, "cosigned bundle without --witness", code, errs, "pass --witness")

	// A witness that is behind refuses to go back in time: the scan fails.
	wall := now
	now = wall.Add(-48 * time.Hour)
	code, _, errs = e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out, "--keys", e.keys,
		"--policy-root", e.policyRoot, "--witness-url", hs.URL, "--witness", vkey)
	mustFail(t, "witness clock set back", code, errs, "status 503")
	now = wall.Add(time.Second)

	// Without a witness the bundle verifies, and says so.
	e.scan()
	code, out, errs = e.verify(e.bundlePath())
	if code != 0 || !strings.Contains(out, "no trusted time") || !strings.Contains(out, "no independent witness") {
		t.Fatalf("verify without witness: %d %s %s", code, out, errs)
	}
	code, _, errs = e.verify(e.bundlePath(), "--witness", vkey)
	mustFail(t, "no cosignature", code, errs, "no cosignature by a trusted witness")

	for name, args := range map[string][]string{
		"max-age without witness": {"verify", e.bundlePath(), "--log", e.log, "--max-age", "1h"},
		"url without key":         {"scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out, "--witness-url", hs.URL},
		"serve without state":     {"witness", "serve", "--dir", wdir, "--log-keys", e.keys},
		"unknown subcommand":      {"witness", "sign"},
	} {
		if code, _, _ := e.run(args...); code != 2 {
			t.Errorf("%s: exit %d, want usage error", name, code)
		}
	}
}

func TestMaxAgeRejectsOldWitnessTime(t *testing.T) {
	e := newEnv(t)
	wdir := filepath.Join(e.root, "witness")
	if code, _, errs := e.run("witness", "keygen", "--dir", wdir, "--name", "witness.example/w1"); code != 0 {
		t.Fatalf("witness keygen: %s", errs)
	}
	key, err := witness.LoadKey(wdir)
	if err != nil {
		t.Fatal(err)
	}
	logVer, err := evidence.LoadVerifier(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := witness.NewServer(witness.Config{Key: key, Logs: []*evidence.Verifier{logVer},
		StatePath: filepath.Join(wdir, "state.json"), Init: true, Now: func() time.Time { return time.Now().Add(-2 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()
	vkey := filepath.Join(wdir, witness.VKeyFile)
	e.scan("--witness-url", hs.URL, "--witness", vkey)
	code, _, errs := e.verify(e.bundlePath(), "--witness", vkey, "--max-age", "1h")
	mustFail(t, "old witness time", code, errs, "older than --max-age")
}

// The committed demo was made before F4 (v0.1, Ed25519-only checkpoint).
func TestLegacyBundleNeedsAllowLegacy(t *testing.T) {
	demo := filepath.Join("..", "..", "demo", "npm-2026-12-17")
	if _, err := os.Stat(demo); err != nil {
		t.Fatal(err)
	}
	args := []string{"verify", filepath.Join(demo, "out", "bundle.json"), "--log", filepath.Join(demo, "log"),
		"--keys", filepath.Join(demo, "trusted-keys")}
	e := &env{t: t}
	code, _, errs := e.run(args...)
	mustFail(t, "legacy by default", code, errs, "--allow-legacy")
	code, out, errs := e.run(append(args, "--allow-legacy")...)
	if code != 0 || !strings.Contains(out, "LEGACY v0.1") || !strings.Contains(out, "no trusted time") {
		t.Fatalf("legacy verify: %d %s %s", code, out, errs)
	}
}
