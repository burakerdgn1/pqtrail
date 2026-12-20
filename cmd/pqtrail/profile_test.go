package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/evalset"
)

func TestScanWithProfile(t *testing.T) {
	e := newEnv(t)
	code, _, errs := e.run("scan", e.repo, "--log", e.log, "--out", e.out, "--keys", e.keys, "--policy-root", e.policyRoot,
		"--profile", "de-finance", "--date", "2026-12-17")
	if code != 0 {
		t.Fatalf("scan: %s", errs)
	}
	raw, err := os.ReadFile(filepath.Join(e.out, "evaluation.json"))
	if err != nil {
		t.Fatal(err)
	}
	set, err := evalset.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	want, _, err := evalset.LoadProfile(e.policyRoot, "de-finance@2026-12")
	if err != nil {
		t.Fatal(err)
	}
	if set.Version != evalset.VersionProfile || set.Profile == nil || *set.Profile != *want {
		t.Fatalf("set %s, profile %+v, want %+v", set.Version, set.Profile, want)
	}
	var names []string
	for _, r := range set.Results {
		names = append(names, r.Policy)
	}
	if got := strings.Join(names, " "); got != "bafin-am-11-2026 ietf-tls-baseline nis-cg-roadmap tr-02102-1 tr-02102-2" {
		t.Fatalf("policies %s", got)
	}
	report, err := os.ReadFile(filepath.Join(e.out, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(report), want.Digest) {
		t.Error("the report does not state the profile digest")
	}
	code, out, errs := e.verify(e.bundlePath(), "--reevaluate")
	if code != 0 {
		t.Fatalf("verify: %s", errs)
	}
	for _, s := range []string{"profile de-finance@2026-12 (" + want.Digest + ")", "OK reevaluate", "OK report"} {
		if !strings.Contains(out, s) {
			t.Errorf("verify output missing %q:\n%s", s, out)
		}
	}

	// A changed profile file no longer reproduces the evidence.
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS(e.policyRoot)); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "profiles", "de-finance", "profile.json")
	src, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(src), "\"ietf-tls-baseline@2022-11\",", "", 1)
	if err := os.WriteFile(p, []byte(changed), 0o600); err != nil {
		t.Fatal(err)
	}
	e.policyRoot = root
	if code, _, errs := e.verify(e.bundlePath(), "--reevaluate"); code == 0 || !strings.Contains(errs, "profile de-finance") {
		t.Fatalf("changed profile accepted: %d %s", code, errs)
	}
}

func TestProfileExcludesPolicy(t *testing.T) {
	e := newEnv(t)
	code, _, errs := e.run("scan", e.repo, "--log", e.log, "--out", e.out, "--keys", e.keys, "--policy-root", e.policyRoot,
		"--profile", "de-finance", "--policy", "tr-02102-1@2026-01")
	if code == 0 || !strings.Contains(errs, "exclude each other") {
		t.Fatalf("code %d: %s", code, errs)
	}
}
