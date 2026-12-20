package report

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func sample() Data {
	return Data{
		Target: "demo", Commit: "abc123", ScannerVersion: "pqtrail-scanner-jsts 0.1.0",
		CBOMDigest: "sha256:aa", Policies: []Policy{{"tr-02102-1", "2026-01", "sha256:bb"}}, ContextDigest: "sha256:dd",
		Engine: "opa", EngineVersion: "1.23.2", EvaluationDate: "2026-12-15", ResultDigest: "sha256:cc",
		Assets: []Asset{
			{Ref: "crypto:1", Name: "MD5", Primitive: "hash", Resolved: true, Locations: []Location{{File: "a.js", Line: 3}}},
			{Ref: "crypto:2", Name: "UNRESOLVED", Primitive: "hash", API: "node:crypto.createHash", Locations: []Location{{File: "b.js", Line: 7}}},
			{Ref: "crypto:3", Name: "Ed25519", Primitive: "signature", Resolved: true, Locations: []Location{{File: "c.js", Line: 1}}},
		},
		Findings: []Finding{
			{RuleID: "R-SIG", Severity: "medium", Deadline: "2035-12-31", AssetRef: "crypto:3", AssetName: "Ed25519", Message: "classic | signature"},
			{RuleID: "R-MD5", Severity: "critical", AssetRef: "crypto:1", AssetName: "MD5", Criticality: "high", Message: "MD5 broken", Locations: []Location{{File: "a.js", Line: 3}}},
			{RuleID: "R-KA", Severity: "medium", Deadline: "2031-12-31", AssetRef: "crypto:4", AssetName: "X25519"},
		},
		Limits: []string{"Static analysis only."},
	}
}

func TestRenderGolden(t *testing.T) {
	got := Render(sample())
	golden := filepath.Join("testdata", "report.golden.md")
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("report differs from golden:\n%s", got)
	}
}

func TestRenderOrderAndEscaping(t *testing.T) {
	s := string(Render(sample()))
	iMD5 := strings.Index(s, "R-MD5")
	iKA := strings.Index(s, "R-KA")
	iSIG := strings.Index(s, "R-SIG")
	if iMD5 < 0 || iMD5 >= iKA || iKA >= iSIG {
		t.Fatalf("findings not ordered by severity then deadline: %d %d %d", iMD5, iKA, iSIG)
	}
	if !strings.Contains(s, `classic \| signature`) {
		t.Fatal("pipe not escaped")
	}
	if !strings.Contains(s, "| b.js:7 | node:crypto.createHash | hash |") {
		t.Fatal("unresolved usage missing")
	}
	if strings.Contains(strings.SplitN(s, "## Inventory", 2)[1], "UNRESOLVED") {
		t.Fatal("unresolved asset listed in inventory")
	}
}

func TestRenderDeterministic(t *testing.T) {
	a := Render(sample())
	for i := 0; i < 10; i++ {
		if !bytes.Equal(a, Render(sample())) {
			t.Fatal("non-deterministic output")
		}
	}
}

func TestRenderEmpty(t *testing.T) {
	s := string(Render(Data{Target: "x"}))
	for _, want := range []string{"No findings.", "None.", "None stated."} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q", want)
		}
	}
}

func TestRenderNeutralisesActiveContent(t *testing.T) {
	d := Data{Target: "x", Assets: []Asset{{Name: "MD5", Resolved: true, Locations: []Location{{File: "<img src=x onerror=alert(1)>[a](javascript:x).js", Line: 1}}}}}
	s := string(Render(d))
	if regexp.MustCompile(`(^|[^\\])(<img|\]\(javascript)`).MatchString(s) {
		t.Fatalf("active content not neutralised:\n%s", s)
	}
}

func TestRenderPoliciesDateAndRoadmap(t *testing.T) {
	d := sample()
	d.Policies = append(d.Policies, Policy{"bafin-am-11-2026", "2026-12-07", "sha256:ee"})
	d.DateOverridden = true
	d.Roadmap = []byte("## Roadmap\n\nbody\n")
	s := string(Render(d))
	for _, want := range []string{"| Policy | tr-02102-1@2026-01 |", "| Policy | bafin-am-11-2026@2026-12-07 |", "sha256:ee",
		"2026-12-15 \\(set with --date; not the day of the scan\\)", "\n## Roadmap\n\nbody\n\n## Unresolved usages"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Contains(string(Render(sample())), "not the day of the scan") {
		t.Error("date marked as overridden without being so")
	}
}

func TestUnresolvedShowsAPIPerOccurrence(t *testing.T) {
	d := Data{Assets: []Asset{{Name: "UNRESOLVED", API: "first", Locations: []Location{
		{File: "a.ts", Line: 1, API: "node:crypto.sign"}, {File: "t.test.ts", Line: 2, API: "node:crypto.verify", Test: true}, {File: "c.ts", Line: 3}}}}}
	s := string(Render(d))
	for _, want := range []string{"| a.ts:1 | node:crypto.sign |", "| t.test.ts:2 (test code) | node:crypto.verify |", "| c.ts:3 | first |"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
}
