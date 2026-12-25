package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/evalset"
	"pqtrail/internal/fingerprint"
	"pqtrail/internal/policy"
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

// The later profile version is used only when it is named, and its evidence
// reproduces next to the older one's.
func TestScanWithLaterProfileVersion(t *testing.T) {
	e := newEnv(t)
	for _, tc := range []struct{ profile, version, packs string }{
		{"de-finance@2026-12", evalset.VersionProfile,
			"bafin-am-11-2026@2026-12-07 ietf-tls-baseline@2022-11 nis-cg-roadmap@2025-06 tr-02102-1@2026-01 tr-02102-2@2026-01"},
		{"de-finance@2027-01", evalset.VersionAllAssets,
			"bafin-am-11-2026@2026-12-07.2 bsi-ecc-hinweis@2026-12-18.1 ietf-tls-baseline@2022-11 pqc-leitlinie-de@2026-09-11.1 tr-02102-1@2026-01.2 tr-02102-2@2026-01.1"},
	} {
		e.out = filepath.Join(e.root, tc.profile)
		if code, _, errs := e.run("scan", e.repo, "--log", e.log, "--out", e.out, "--keys", e.keys, "--policy-root", e.policyRoot,
			"--profile", tc.profile, "--date", "2026-12-24"); code != 0 {
			t.Fatalf("%s: scan: %s", tc.profile, errs)
		}
		set, err := evalset.Parse(mustRead(t, filepath.Join(e.out, "evaluation.json")))
		if err != nil {
			t.Fatal(err)
		}
		var packs []string
		for _, r := range set.Refs() {
			packs = append(packs, r.String())
		}
		if got := strings.Join(packs, " "); got != tc.packs || set.Version != tc.version {
			t.Errorf("%s: set %s with %s, want %s with %s", tc.profile, set.Version, got, tc.version, tc.packs)
		}
		code, out, errs := e.verify(e.bundlePath(), "--reevaluate")
		if code != 0 || !strings.Contains(out, "OK reevaluate") || !strings.Contains(out, "OK report") {
			t.Errorf("%s: verify exits %d\n%s\n%s", tc.profile, code, errs, out)
		}
	}

	// What the new rules changed is not presented as a change of the code.
	diffOut := filepath.Join(e.root, "diff")
	code, _, errs := e.run("rescan", "--prev", filepath.Join(e.root, "de-finance@2026-12"), "--next", e.out, "--log", e.log, "--keys", e.keys, "--out", diffOut)
	if code != 1 || !strings.Contains(errs, "evaluated with different policies") {
		t.Errorf("rescan across two profile versions: exit %d\n%s", code, errs)
	}
	if _, err := os.Stat(diffOut); !os.IsNotExist(err) {
		t.Errorf("a diff was written: %v", err)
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

// A pack version that is not there is a content mismatch with a stable code; the
// version published first does not take its place.
func TestMissingPackVersionIsAContentMismatch(t *testing.T) {
	err := matchRecordedPolicy("../../policy", []*policy.Result{{Policy: "tr-02102-1", PolicyVersion: "2099-01"}})
	if !errors.Is(err, fingerprint.ErrPolicyContent) || !strings.Contains(err.Error(), "not available") {
		t.Errorf("%v", err)
	}
	if got := decisionErrorCode(err); got != fingerprint.ErrPolicyContent.Error() {
		t.Errorf("code %q", got)
	}
}
