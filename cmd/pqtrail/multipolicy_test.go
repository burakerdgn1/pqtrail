package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/evalset"
	"pqtrail/internal/evidence"
)

const testContext = `{"version":"pqtrail-context/v0.1","quantumThreatYear":2030,
 "organization":{"sector":"finance","protectionNeed":"very-high"},
 "rules":[{"glob":"src/**","criticality":"critical","dataShelfLifeYears":15}]}`

func (e *env) writeFile(dir, name, content string) string {
	e.t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestScanMultiplePoliciesWithContext(t *testing.T) {
	e := newEnv(t)
	ctxFile := e.writeFile(e.root, "ctx.json", testContext)
	e.scan("--policy", "nis-cg-roadmap@2025-06", "--policy", "bafin-am-11-2026@2026-12-07", "--context", ctxFile)

	raw, err := os.ReadFile(filepath.Join(e.out, "evaluation.json"))
	if err != nil {
		t.Fatal(err)
	}
	set, err := evalset.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range set.Results {
		names = append(names, r.Policy)
		if r.ProtectionNeed != "very-high" {
			t.Errorf("%s: protection need %q not taken from the context", r.Policy, r.ProtectionNeed)
		}
	}
	if got := strings.Join(names, " "); got != "bafin-am-11-2026 nis-cg-roadmap tr-02102-1" {
		t.Fatalf("policies %s", got)
	}

	code, out, errs := e.verify(e.bundlePath(), "--reevaluate")
	if code != 0 {
		t.Fatalf("verify: %s", errs)
	}
	for _, want := range []string{"OK reevaluate", "policy bafin-am-11-2026@2026-12-07", "policy nis-cg-roadmap@2025-06", "policy tr-02102-1@2026-01", set.ContextDigest} {
		if !strings.Contains(out, want) {
			t.Errorf("verify output missing %q:\n%s", want, out)
		}
	}
	// The order of --policy does not matter; a missing one does.
	if code, _, errs := e.verify(e.bundlePath(), "--reevaluate", "--policy", "tr-02102-1@2026-01", "--policy", "nis-cg-roadmap@2025-06", "--policy", "bafin-am-11-2026@2026-12-07"); code != 0 {
		t.Errorf("same policies, other order: %s", errs)
	}
	code, _, errs = e.verify(e.bundlePath(), "--reevaluate", "--policy", "tr-02102-1@2026-01")
	mustFail(t, "subset of policies", code, errs, "is not comparable")
}

func TestContextInsideTargetRefused(t *testing.T) {
	e := newEnv(t)
	inner := e.writeFile(e.repo, "ctx.json", testContext)
	link := filepath.Join(e.root, "link.json")
	if err := os.Symlink(inner, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{inner, link} {
		code, _, errs := e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
			"--keys", e.keys, "--policy-root", e.policyRoot, "--context", p)
		mustFail(t, p, code, errs, "inside the scanned repository")
	}
	if _, err := os.Stat(e.out); err == nil {
		t.Error("output written although the scan was refused")
	}
}

func TestInvalidContextRefused(t *testing.T) {
	e := newEnv(t)
	p := e.writeFile(e.root, "ctx.json", `{"version":"pqtrail-context/v0.1","rulez":[]}`)
	code, _, errs := e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--policy-root", e.policyRoot, "--context", p)
	mustFail(t, "unknown member", code, errs, "rulez")
}

func TestDateOverrideIsSigned(t *testing.T) {
	e := newEnv(t)
	today := time.Now().UTC().Format("2006-01-02")
	const marker = "not the day of the scan"
	e.scan("--date", "2031-01-01")
	_, out, _ := e.verify(e.bundlePath())
	rep, _ := os.ReadFile(filepath.Join(e.out, "report.md"))
	if !strings.Contains(out, marker) || !bytes.Contains(rep, []byte(marker)) {
		t.Fatalf("overridden date not visible in verify output or report:\n%s", out)
	}
	e.out = filepath.Join(e.root, "out-today")
	e.scan("--date", today)
	_, out, _ = e.verify(e.bundlePath())
	if time.Now().UTC().Format("2006-01-02") == today && strings.Contains(out, marker) {
		t.Fatalf("today's date reported as overridden:\n%s", out)
	}
}

// checkSet must notice every difference between the artifact and the signed
// predicate, even though both are covered by digests and signatures.
func TestCheckSetDetectsDisagreement(t *testing.T) {
	e := newEnv(t)
	e.scan()
	v, err := evidence.LoadVerifier(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(e.bundlePath())
	ver, err := evidence.VerifyBundle(t.Context(), raw, e.log, v)
	if err != nil {
		t.Fatal(err)
	}
	set, err := evalset.Parse(ver.Artifacts["evaluation"])
	if err != nil {
		t.Fatal(err)
	}
	load := func() *evidence.EvaluationPredicate {
		var p evidence.EvaluationPredicate
		if err := ver.Statements["evaluation"].DecodePredicate(&p); err != nil {
			t.Fatal(err)
		}
		return &p
	}
	if err := checkSet(set, load()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*evidence.EvaluationPredicate){
		"engine version": func(p *evidence.EvaluationPredicate) { p.EngineVersion = "0" },
		"date":           func(p *evidence.EvaluationPredicate) { p.EvaluationDate = "2020-01-01" },
		"context":        func(p *evidence.EvaluationPredicate) { p.ContextDigest = "" },
		"no policies":    func(p *evidence.EvaluationPredicate) { p.Evaluations = nil },
		"policy digest":  func(p *evidence.EvaluationPredicate) { p.Evaluations[0].PolicyDigest = "sha256:0" },
		"result digest":  func(p *evidence.EvaluationPredicate) { p.Evaluations[0].ResultDigest = "sha256:0" },
		"finding counts": func(p *evidence.EvaluationPredicate) { p.Evaluations[0].FindingCounts["high"]++ },
	} {
		p := load()
		mutate(p)
		if err := checkSet(set, p); err == nil {
			t.Errorf("%s: disagreement not detected", name)
		}
	}
}

func TestVerifyExpectations(t *testing.T) {
	e := newEnv(t)
	e.scan()
	if code, _, errs := e.verify(e.bundlePath(), "--expect-target", "target"); code != 0 {
		t.Fatalf("correct target: %s", errs)
	}
	code, _, errs := e.verify(e.bundlePath(), "--expect-target", "other")
	mustFail(t, "wrong target", code, errs, `expected "other"`)
	code, _, errs = e.verify(e.bundlePath(), "--expect-commit", strings.Repeat("a", 40))
	mustFail(t, "commit of a non-git target", code, errs, "is about commit")
}

func TestRoadmapWrittenAndInSignedReport(t *testing.T) {
	e := newEnv(t)
	const milestone = "2027-06-30" // BaFin AM 11/2026: first roadmap
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(e.out, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	e.scan()
	if strings.Contains(read("roadmap.md"), milestone) {
		t.Error("BaFin milestone shown although the BaFin policy was not evaluated")
	}
	e.out = filepath.Join(e.root, "out-bafin")
	e.scan("--policy", "bafin-am-11-2026@2026-12-07")
	for _, f := range []string{"roadmap.md", "roadmap.json"} {
		if !strings.Contains(read(f), milestone) {
			t.Errorf("%s lacks the BaFin milestone", f)
		}
	}
	dir := filepath.Join(e.root, "extracted")
	if code, _, errs := e.verify(e.bundlePath(), "--extract", dir); code != 0 {
		t.Fatal(errs)
	}
	rep, err := os.ReadFile(filepath.Join(dir, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rep, []byte("## Roadmap")) || !bytes.Contains(rep, []byte(milestone)) {
		t.Error("signed report does not contain the roadmap")
	}
}

func TestExportCBOMkit(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Join(e.root, "export")
	args := []string{"export", "cbomkit", "--policy", "tr-02102-1@2026-01", "--date", "2026-12-15", "--policy-root", e.policyRoot, "--out", dir}
	if code, _, errs := e.run(args...); code != 0 {
		t.Fatal(errs)
	}
	if fs, err := os.ReadDir(dir); err != nil || len(fs) == 0 {
		t.Fatalf("nothing exported: %v", err)
	}
	code, _, errs := e.run(args...)
	mustFail(t, "non-empty directory", code, errs, "empty")
	if code, _, _ := e.run("export", "themis", "--policy", "tr-02102-1@2026-01", "--out", dir); code != 2 {
		t.Errorf("unknown format: exit %d, want 2", code)
	}
}

// useCBOM replaces the fake scanner's output by one ECDH asset, used at the
// given locations; locations below a test folder get the scanner's mark.
func (e *env) useCBOM(locations ...string) {
	var occ []string
	for i, l := range locations {
		ctx := "node:crypto.createECDH"
		if strings.Contains(l, "test/") || strings.Contains(l, "fixtures/") {
			ctx += " pqtrail:context=test"
		}
		occ = append(occ, fmt.Sprintf(`{"location":%q,"line":%d,"additionalContext":%q}`, l, i+1, ctx))
	}
	bom := `{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"type":"cryptographic-asset","bom-ref":"crypto:ecdh","name":"ECDH-P-256",
		"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"key-agree","algorithmFamily":"ECDH"}},
		"evidence":{"occurrences":[` + strings.Join(occ, ",") + `]},"properties":[{"name":"pqtrail:resolution","value":"resolved"}]}]}`
	e.writeFile(e.root, "bom.json", bom)
	e.t.Setenv("PQTRAIL_SCANNER_JSTS", e.writeFile(e.root, "scanner.mjs",
		"import fs from 'node:fs';\nprocess.stdout.write(fs.readFileSync(new URL('./bom.json', import.meta.url)));\n"))
}

// section returns the part of the signed report below the heading title.
func (e *env) section(title string) string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.out, "report.md"))
	if err != nil {
		e.t.Fatal(err)
	}
	_, s, ok := strings.Cut(string(b), "\n## "+title+"\n")
	if !ok {
		e.t.Errorf("report has no section %q", title)
	}
	s, _, _ = strings.Cut(s, "\n## ")
	return s
}

func wantAll(t *testing.T, name, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("%s: missing %q in\n%s", name, w, s)
		}
	}
}

// Review F2 C3/A4: the repository must not lower its own criticality through
// folder names, and the signed report has to show what the names did.
func TestTestCodeByPath(t *testing.T) {
	e := newEnv(t)
	e.useCBOM("src/fixtures/payments/vault.js", "src/fixtures/b.js")
	const strict = `{"version":"pqtrail-context/v0.1","defaults":{"criticality":"critical","dataShelfLifeYears":15}%s}`
	pol := []string{"--policy", "bafin-am-11-2026@2026-12-07"}

	e.scan(append(pol, "--context", e.writeFile(e.root, "a.json", fmt.Sprintf(strict, "")))...)
	f := e.section("Findings")
	wantAll(t, "strict findings", f, "BAFIN-AM-PRIORITY", "src/fixtures/payments/vault.js:1 (test code)")
	if strings.Contains(f, "BAFIN-AM-NONE") {
		t.Errorf("folder name lowered the criticality:\n%s", f)
	}
	wantAll(t, "strict", e.section("Test code by path"), "2 uses", "as production code", "| src/fixtures/payments/vault.js:1 | ECDH-P-256 | production code |")
	wantAll(t, "roadmap", e.section("Roadmap"), "src/fixtures/payments/vault.js:1 (test code)")

	e.scan(append(pol, "--context", e.writeFile(e.root, "b.json", fmt.Sprintf(strict, `,"testCode":"none"`)))...)
	wantAll(t, "opt-in findings", e.section("Findings"), "BAFIN-AM-NONE")
	wantAll(t, "opt-in", e.section("Test code by path"), "2 treated as test code", "derived from the path", `"testCode": "none"`)

	e.scan(pol...)
	wantAll(t, "no file", e.section("Test code by path"), "2 treated as test code", "neither a default nor a statement by the operator", "No context file")
	wantAll(t, "no file limits", e.section("Measurement limits"), "Test code by path")

	if code, _, errs := e.verify(e.bundlePath(), "--reevaluate"); code != 0 {
		t.Errorf("not reproducible: %s", errs)
	}
}

// Review F2 A5: the report shows the context, not only its digest.
func TestReportShowsEvaluationContext(t *testing.T) {
	e := newEnv(t)
	e.useCBOM("src/a.js", "test/b.js")
	e.scan("--policy", "bafin-am-11-2026@2026-12-07", "--context", e.writeFile(e.root, "c.json",
		`{"version":"pqtrail-context/v0.1","quantumThreatYear":2034,"rules":[{"glob":"**","criticality":"none"},{"glob":"Src/**","criticality":"critical","dataShelfLifeYears":15}]}`))
	wantAll(t, "context", e.section("Evaluation context"), "2034", "| 1 | \\*\\*", "| none | — | — | 2 |", "| 2 | Src/\\*\\* | critical | 15 | — | 0 (no match) |",
		"1 of 2 rules match no use", "1 asset has criticality none", "operator rule")

	e.scan()
	wantAll(t, "defaults", e.section("Evaluation context"), "No context file", "2030")
}

// Review F2 A6: a rule that matches nothing is reported, not ignored.
func TestUnmatchedRuleWarns(t *testing.T) {
	e := newEnv(t)
	e.useCBOM("src/a.js")
	f, err := bomcontext.Parse([]byte(`{"version":"pqtrail-context/v0.1","rules":[{"glob":"src","criticality":"critical"},{"glob":"src/**"},{"glob":"a\u001b[8m/**"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var warn bytes.Buffer
	ref, err := evalset.ParseRefs([]string{"tr-02102-1@2026-01"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := scanConfig{repo: e.repo, policies: ref, policyRoot: e.policyRoot, scanner: locateScanner(), date: "2026-12-15", context: f, warn: &warn}
	if _, err := Produce(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "warning", warn.String(), `warning: context rule 1 (glob "src") matches no`, "warning: context rule 3")
	if strings.Contains(warn.String(), "rule 2") || strings.Contains(warn.String(), "\x1b") {
		t.Errorf("warnings: %q", warn.String())
	}
}
