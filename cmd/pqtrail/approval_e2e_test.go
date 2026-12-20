package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pqtrail/internal/cbom"
	"pqtrail/internal/evalset"
	"pqtrail/internal/evidence"
	"pqtrail/internal/witness"
)

// TestApprovalFlow is the server-less path: scan, request, one approval
// (critical still needs a second), a second approval, the report says
// "kabul edildi", verify reproduces it, then a revocation removes it.
// The evaluation digest stays the same throughout.
func TestApprovalFlow(t *testing.T) {
	e := newEnv(t)
	when := time.Now().UTC().Truncate(time.Second)
	expires := when.AddDate(0, 0, 30).Format("2006-01-02")
	vkey, url := startWitness(t, e, when)
	trustFile, root := signTrust(t, e, vkey)

	useSnippetCBOM(t)
	base, _ := e.scanOut("--witness-url", url, "--witness", vkey)
	digest := resultLine(t, base)
	fp := md5Fingerprint(t, e)

	common := []string{"--log", e.log, "--log-keys", e.keys, "--trust", trustFile, "--trust-root", root}
	ada := filepath.Join(e.root, "ada")
	bela := filepath.Join(e.root, "bela")
	cem := filepath.Join(e.root, "cem")
	req := filepath.Join(e.root, "request.json")
	if code, out, errs := e.run(append([]string{"request"}, append(common, "--keys", ada, "--out", req,
		"--witness-url", url, "--witness", vkey, "--kind", "risk-acceptance", "--severity", "critical",
		"--expires", expires, "--reason", "legacy digest still in a test fixture", "--fingerprint", fp)...)...); code != 0 {
		t.Fatalf("request: %s", errs)
	} else if !strings.Contains(out, "request logged") || !strings.Contains(errs, "operator's log key") {
		t.Fatalf("request out %q err %q", out, errs)
	}

	belaEnv := filepath.Join(e.root, "bela.json")
	cemEnv := filepath.Join(e.root, "cem.json")
	signDecision(t, e, "approve", common, bela, req, belaEnv)

	one, oneErr := e.scanOut("--witness-url", url, "--witness", vkey,
		"--decision", req, "--decision", belaEnv, "--trust", trustFile, "--trust-root", root)
	if resultLine(t, one) != digest {
		t.Fatalf("evaluation changed after one approval: %s", resultLine(t, one))
	}
	rep := readReport(t, e)
	if strings.Contains(rep, "kabul edildi") || strings.Contains(rep, "| Acceptance |") {
		t.Fatalf("one critical approver was accepted:\n%s", rep)
	}
	if !strings.Contains(oneErr, "insufficient") {
		t.Fatalf("stderr missing insufficient:\n%s", oneErr)
	}

	signDecision(t, e, "approve", common, cem, req, cemEnv)
	two, _ := e.scanOut("--witness-url", url, "--witness", vkey,
		"--decision", req, "--decision", belaEnv, "--decision", cemEnv,
		"--trust", trustFile, "--trust-root", root)
	if resultLine(t, two) != digest {
		t.Fatalf("evaluation changed after acceptance: %s", resultLine(t, two))
	}
	rep = readReport(t, e)
	for _, want := range []string{"kabul edildi", "bela", "cem", expires} {
		if !strings.Contains(rep, want) {
			t.Fatalf("report missing %q:\n%s", want, rep)
		}
	}
	accepted := filepath.Join(e.root, "accepted-bundle.json")
	copyFile(t, e.bundlePath(), accepted)
	if code, out, errs := e.verify(accepted, "--reevaluate", "--witness", vkey, "--trust-root", root, "--max-age", "1h"); code != 0 {
		t.Fatalf("verify accepted: %s\n%s", errs, out)
	} else if !strings.Contains(out, "OK report:") || !strings.Contains(out, "decision entries are in the log") {
		t.Fatalf("verify accepted stdout:\n%s", out)
	}

	rev := filepath.Join(e.root, "revoke.json")
	signDecision(t, e, "revoke", common, ada, req, rev)
	three, threeErr := e.scanOut("--witness-url", url, "--witness", vkey,
		"--decision", req, "--decision", belaEnv, "--decision", cemEnv, "--decision", rev,
		"--trust", trustFile, "--trust-root", root)
	if resultLine(t, three) != digest {
		t.Fatalf("evaluation changed after revocation: %s", resultLine(t, three))
	}
	if !strings.Contains(threeErr, "revoked") {
		t.Fatalf("stderr missing revoked:\n%s", threeErr)
	}
	rep = readReport(t, e)
	if strings.Contains(rep, "kabul edildi") {
		t.Fatalf("revoked finding still accepted:\n%s", rep)
	}
	if code, out, errs := e.verify(e.bundlePath(), "--reevaluate", "--witness", vkey, "--trust-root", root, "--max-age", "1h"); code != 0 {
		t.Fatalf("verify revoked: %s\n%s", errs, out)
	}
}

// TestReevaluateKeepsReportAcrossMidnight checks that a second witness
// cosignature, taken while the bundle checkpoint is built and falling on the
// next UTC day, does not change the signed report. Acceptance was decided at
// the earlier evidence time; --reevaluate must use that recorded time.
func TestReevaluateKeepsReportAcrossMidnight(t *testing.T) {
	e := newEnv(t)
	issuedAt := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	reportAt := time.Date(2026, 3, 1, 23, 50, 0, 0, time.UTC)
	bundleAt := time.Date(2026, 3, 2, 0, 10, 0, 0, time.UTC)
	expires := "2026-03-01"
	var mu sync.Mutex
	var calls int
	vkey, url := startWitnessAt(t, e, func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		calls++
		switch calls {
		case 1:
			return issuedAt
		case 2:
			return reportAt
		case 3:
			return bundleAt
		default:
			return time.Time{}
		}
	})
	trustFile, root := signTrust(t, e, vkey)

	useSnippetCBOM(t)
	e.scanOut()
	fp := md5Fingerprint(t, e)

	common := []string{"--log", e.log, "--log-keys", e.keys, "--trust", trustFile, "--trust-root", root}
	ada := filepath.Join(e.root, "ada")
	bela := filepath.Join(e.root, "bela")
	cem := filepath.Join(e.root, "cem")
	req := filepath.Join(e.root, "request.json")
	if code, _, errs := e.run(append([]string{"request"}, append(common, "--keys", ada, "--out", req,
		"--witness-url", url, "--witness", vkey, "--kind", "risk-acceptance", "--severity", "critical",
		"--expires", expires, "--reason", "legacy digest still in a test fixture", "--fingerprint", fp)...)...); code != 0 {
		t.Fatalf("request: %s", errs)
	}
	belaEnv := filepath.Join(e.root, "bela.json")
	cemEnv := filepath.Join(e.root, "cem.json")
	signDecision(t, e, "approve", common, bela, req, belaEnv)
	signDecision(t, e, "approve", common, cem, req, cemEnv)

	if _, errs := e.scanOut("--witness-url", url, "--witness", vkey,
		"--decision", req, "--decision", belaEnv, "--decision", cemEnv,
		"--trust", trustFile, "--trust-root", root); errs != "" && !strings.Contains(errs, "warning:") {
		t.Fatalf("scan stderr:\n%s", errs)
	}
	rep := readReport(t, e)
	if !strings.Contains(rep, "kabul edildi") || !strings.Contains(rep, expires) {
		t.Fatalf("report was not accepted at the pre-midnight evidence time:\n%s", rep)
	}
	code, out, errs := e.verify(e.bundlePath(), "--reevaluate", "--witness", vkey, "--trust-root", root)
	if code != 0 {
		t.Fatalf("verify --reevaluate: %s\n%s", errs, out)
	}
	if !strings.Contains(out, "2026-03-02T00:10:00Z") {
		t.Fatalf("bundle checkpoint is missing the post-midnight cosignature:\n%s", out)
	}
	if !strings.Contains(out, "OK report:") {
		t.Fatalf("report was not reproduced:\n%s", out)
	}
	mu.Lock()
	got := calls
	mu.Unlock()
	if got != 3 {
		t.Fatalf("witness clock ran %d times, want 3 (request, report time, bundle cosignature)", got)
	}
}

// startWitness runs a witness whose clock stays at when, so the request's
// issued date and the later evidence time stay on the same civil date.
func startWitness(t *testing.T, e *env, when time.Time) (vkey, url string) {
	t.Helper()
	return startWitnessAt(t, e, func() time.Time { return when })
}

func startWitnessAt(t *testing.T, e *env, now func() time.Time) (vkey, url string) {
	t.Helper()
	dir := filepath.Join(e.root, "witness")
	if code, _, errs := e.run("witness", "keygen", "--dir", dir, "--name", "witness.example/w1"); code != 0 {
		t.Fatalf("witness keygen: %s", errs)
	}
	vkey = filepath.Join(dir, witness.VKeyFile)
	key, err := witness.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	logVer, err := evidence.LoadVerifier(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := witness.NewServer(witness.Config{Key: key, Logs: []*evidence.Verifier{logVer},
		StatePath: filepath.Join(dir, "state.json"), Init: true, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		hs.Close()
		_ = srv.Close()
	})
	return vkey, hs.URL
}

func signTrust(t *testing.T, e *env, witnessVKey string) (signed, root string) {
	t.Helper()
	names := []string{"ada", "bela", "cem"}
	dirs := make([]string, len(names))
	for i, name := range names {
		dirs[i] = approverDir(t, e.root, name)
	}
	logVKey := filepath.Join(e.keys, evidence.CheckpointVKey)
	payload := filepath.Join(e.root, "trust-v1.json")
	args := []string{"trust", "init", "--out", payload, "--log-origin", evidence.DefaultOrigin,
		"--log-vkey", logVKey, "--time-source", witnessVKey, "--critical-approvers", "2", "--max-days", "90"}
	for i := range dirs {
		args = append(args, "--approver", dirs[i], "--id", names[i], "--issuer", "https://idp.example/realms/pq",
			"--subject", names[i], "--max-severity", "critical")
	}
	code, out, errs := e.run(args...)
	if code != 0 {
		t.Fatalf("trust init: %s", errs)
	}
	root = trustRootLine(t, out)
	cur := payload
	signed = filepath.Join(e.root, "trust.json")
	for i, name := range names {
		next := filepath.Join(e.root, "trust-"+name+".json")
		if i == len(names)-1 {
			next = signed
		}
		if code, _, errs := e.run("trust", "sign", "--in", cur, "--out", next, "--keys", dirs[i]); code != 0 {
			t.Fatalf("trust sign %s: %s", name, errs)
		}
		cur = next
	}
	if code, _, errs := e.run("trust", "verify", "--trust-root", root, signed); code != 0 {
		t.Fatalf("trust verify: %s", errs)
	}
	return signed, root
}

func useSnippetCBOM(t *testing.T) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(wd, "testdata", "fake.cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	const old = `"location": "src/a.ts", "line": 5, "offset": 1`
	const snippet = "node:crypto.createHash pqtrail:snippet=sha256:" +
		"abababababababababababababababababababababababababababababababab"
	neu := `"location": "src/a.ts", "line": 5, "offset": 1, "additionalContext": "` + snippet + `"`
	text := strings.Replace(string(raw), old, neu, 1)
	const prop = `{ "name": "pqtrail:resolution", "value": "resolved" }`
	anchor := neu + ` } ] },
      "properties": [ ` + prop + ` ]`
	if !strings.Contains(text, anchor) {
		t.Fatal("fake CBOM no longer has the MD5 occurrence shape")
	}
	text = strings.Replace(text, anchor, neu+` } ] },
      "properties": [ `+prop+`, { "name": "pqtrail:source", "value": "jsts" } ]`, 1)
	dir := t.TempDir()
	cbomPath := filepath.Join(dir, "cbom.json")
	if err := os.WriteFile(cbomPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := filepath.Join(dir, "scanner.mjs")
	script := "import fs from 'node:fs';\n" +
		"if (process.argv[2] !== 'scan' || !process.argv[3]) { process.stderr.write('usage: scan <root>\\n'); process.exit(2); }\n" +
		"const p = process.env.PQTRAIL_TEST_CBOM;\n" +
		"if (!p) { process.stderr.write('PQTRAIL_TEST_CBOM is unset\\n'); process.exit(1); }\n" +
		"process.stdout.write(fs.readFileSync(p));\n"
	if err := os.WriteFile(scanner, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PQTRAIL_SCANNER_JSTS", scanner)
	t.Setenv("PQTRAIL_TEST_CBOM", cbomPath)
}

func (e *env) scanOut(extra ...string) (string, string) {
	e.t.Helper()
	args := append([]string{"scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--date", "2026-12-15", "--policy-root", e.policyRoot}, extra...)
	code, out, errs := e.run(args...)
	if code != 0 {
		e.t.Fatalf("scan: %s", errs)
	}
	return out, errs
}

func md5Fingerprint(t *testing.T, e *env) string {
	t.Helper()
	bomRaw, err := os.ReadFile(filepath.Join(e.out, "cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	bom, err := cbom.Parse(bomRaw)
	if err != nil {
		t.Fatal(err)
	}
	evalRaw, err := os.ReadFile(filepath.Join(e.out, "evaluation.json"))
	if err != nil {
		t.Fatal(err)
	}
	set, err := evalset.Parse(evalRaw)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := findingKeys(e.policyRoot, bom, set.Results)
	if err != nil {
		t.Fatal(err)
	}
	i := 0
	var fp string
	for _, r := range set.Results {
		for _, f := range r.Findings {
			if i >= len(keys) {
				t.Fatalf("finding %s has no key", f.RuleID)
			}
			if f.RuleID == "TR02102-1-MD5" {
				if keys[i].fp == "" {
					t.Fatalf("MD5 is unhashable: %s", keys[i].unhashed)
				}
				if fp != "" {
					t.Fatalf("two MD5 findings, second asset %s", f.AssetRef)
				}
				fp = keys[i].fp
			}
			i++
		}
	}
	if fp == "" {
		t.Fatal("TR02102-1-MD5 was not produced")
	}
	if i != len(keys) {
		t.Fatalf("findings %d, keys %d", i, len(keys))
	}
	return fp
}

func signDecision(t *testing.T, e *env, sub string, common []string, keys, request, out string) {
	t.Helper()
	args := append([]string{sub}, append(common, "--keys", keys, "--request", request, "--out", out)...)
	code, stdout, errs := e.run(args...)
	if code != 0 {
		t.Fatalf("%s: %s", sub, errs)
	}
	if !strings.Contains(stdout, sub+" logged") {
		t.Fatalf("%s stdout %q", sub, stdout)
	}
}

func resultLine(t *testing.T, out string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "result "); ok && strings.HasPrefix(rest, "sha256:") {
			return rest
		}
	}
	t.Fatalf("no result digest in:\n%s", out)
	return ""
}

func trustRootLine(t *testing.T, out string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, "root "); ok && strings.HasPrefix(rest, "sha256:") {
			return rest
		}
	}
	t.Fatalf("no trust root in:\n%s", out)
	return ""
}

func readReport(t *testing.T, e *env) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(e.out, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
