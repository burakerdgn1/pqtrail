package main

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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

	one, oneErr := e.scanExit(1, "--witness-url", url, "--witness", vkey,
		"--decision", req, "--decision", belaEnv, "--trust", trustFile, "--trust-root", root)
	if resultLine(t, one) != digest {
		t.Fatalf("evaluation changed after one approval: %s", resultLine(t, one))
	}
	rep := readReport(t, e)
	if strings.Contains(rep, "kabul edildi") || strings.Contains(rep, "| Acceptance |") {
		t.Fatalf("one critical approver was accepted:\n%s", rep)
	}
	if !strings.Contains(oneErr, "decision-validity (insufficient)") {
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
	signDecision(t, e, "revoke", append(slices.Clone(common), "--witness-url", url, "--witness", vkey), ada, req, rev)
	three, threeErr := e.scanExit(1, "--witness-url", url, "--witness", vkey,
		"--decision", req, "--decision", belaEnv, "--decision", cemEnv, "--decision", rev,
		"--trust", trustFile, "--trust-root", root)
	if resultLine(t, three) != digest {
		t.Fatalf("evaluation changed after revocation: %s", resultLine(t, three))
	}
	if !strings.Contains(threeErr, "decision-validity (revoked)") {
		t.Fatalf("stderr missing revoked:\n%s", threeErr)
	}
	rep = readReport(t, e)
	if strings.Contains(rep, "kabul edildi") {
		t.Fatalf("revoked finding still accepted:\n%s", rep)
	}
	if code, out, errs := e.verify(e.bundlePath(), "--reevaluate", "--witness", vkey, "--trust-root", root, "--max-age", "1h"); code != 1 || !strings.Contains(errs, "decision-validity (revoked)") || !strings.Contains(out, "OK report:") {
		t.Fatalf("verify revoked: exit %d, want 1: %s\n%s", code, errs, out)
	}
}

// midnightScan prepares an accepted finding whose report is rendered at
// 23:50 and whose bundle checkpoint is cosigned at 00:10 on the next UTC day.
// It returns the witness key file, the trust root, the arguments of the scan
// that carries the decisions, and the number of witness calls so far. action
// replaces the risk acceptance by the request flags of an action.
func midnightScan(t *testing.T, e *env, expires string, action ...string) (vkey, root string, args []string, calls func() int) {
	t.Helper()
	return decisionScan(t, e, []time.Time{
		time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC),
		time.Date(2026, 3, 1, 23, 50, 0, 0, time.UTC),
		time.Date(2026, 3, 2, 0, 10, 0, 0, time.UTC),
	}, expires, action...)
}

// decisionScan is midnightScan with chosen witness times, one per witness call:
// the request, whatever the test does before the scan, the report, the bundle
// checkpoint.
func decisionScan(t *testing.T, e *env, at []time.Time, expires string, action ...string) (vkey, root string, args []string, calls func() int) {
	t.Helper()
	var mu sync.Mutex
	var n int
	vkey, url := startWitnessAt(t, e, func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		n++
		if n > len(at) {
			return time.Time{}
		}
		return at[n-1]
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
	what := []string{"--kind", "risk-acceptance", "--fingerprint", fp}
	if len(action) > 0 {
		what = action
	}
	if code, _, errs := e.run(append(append([]string{"request"}, append(common, "--keys", ada, "--out", req,
		"--witness-url", url, "--witness", vkey, "--severity", "critical",
		"--expires", expires, "--reason", "legacy digest still in a test fixture")...), what...)...); code != 0 {
		t.Fatalf("request: %s", errs)
	}
	belaEnv := filepath.Join(e.root, "bela.json")
	cemEnv := filepath.Join(e.root, "cem.json")
	signDecision(t, e, "approve", common, bela, req, belaEnv)
	signDecision(t, e, "approve", common, cem, req, cemEnv)
	args = []string{"scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--date", "2026-12-15", "--policy-root", e.policyRoot,
		"--witness-url", url, "--witness", vkey,
		"--decision", req, "--decision", belaEnv, "--decision", cemEnv,
		"--trust", trustFile, "--trust-root", root}
	return vkey, root, args, func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

// TestReevaluateKeepsReportAcrossMidnight checks a bundle checkpoint that is
// cosigned on the UTC day after the report was rendered. While the acceptance
// is valid on both days, --reevaluate reproduces the signed report. When it
// ended on the report's day, it is expired at the witness time and the scan
// hands out nothing (İ1-01).
func TestReevaluateKeepsReportAcrossMidnight(t *testing.T) {
	t.Run("valid on both days", func(t *testing.T) {
		e := newEnv(t)
		expires := "2026-03-02"
		vkey, root, args, calls := midnightScan(t, e, expires)
		if code, _, errs := e.run(args...); code != 0 {
			t.Fatalf("scan: %s", errs)
		} else if errs != "" && !strings.Contains(errs, "warning:") {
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
		if got := calls(); got != 3 {
			t.Fatalf("witness clock ran %d times, want 3 (request, report time, bundle cosignature)", got)
		}
	})
	t.Run("ended on the report day", func(t *testing.T) {
		e := newEnv(t)
		_, _, args, calls := midnightScan(t, e, "2026-03-01")
		code, _, errs := e.run(args...)
		if code == 0 || !strings.Contains(errs, "expired") {
			t.Fatalf("exit %d, want an expired acceptance:\n%s", code, errs)
		}
		if got := calls(); got != 3 {
			t.Fatalf("witness clock ran %d times, want 3 (request, report time, bundle cosignature)", got)
		}
	})
}

// revokeMidnight logs ada's revocation of the request made by midnightScan.
func revokeMidnight(t *testing.T, e *env, args []string) {
	t.Helper()
	value := func(name string) string {
		for i := range args {
			if args[i] == name {
				return args[i+1]
			}
		}
		t.Fatalf("no %s in %q", name, args)
		return ""
	}
	common := []string{"--log", e.log, "--log-keys", e.keys, "--trust", value("--trust"), "--trust-root", value("--trust-root"),
		"--witness-url", value("--witness-url"), "--witness", value("--witness")}
	signDecision(t, e, "revoke", common, filepath.Join(e.root, "ada"), value("--decision"), filepath.Join(e.root, "revoke.json"))
}

// A status change between the report time and T leaves no package behind.
func TestScanWritesNothingWhenAcceptanceExpiresBeforeCosignature(t *testing.T) {
	for _, tc := range []struct {
		name, expires, want string
		extra, action       []string
		revoke              bool
	}{
		{name: "acceptance expired", expires: "2026-03-01", want: "scan again"},
		// An action never shows in the report text (review-A0 R1-M1).
		{name: "action expired", expires: "2026-03-01", want: "scan again", action: []string{"--kind", "action",
			"--action-type", "migrate-apply", "--target", "x", "--parameters-digest", "sha256:" + strings.Repeat("a", 64)}},
		{name: "report older than the limit", expires: "2026-03-10", want: "evidence time older than max skew",
			extra: []string{"--max-evidence-skew", "19m59s"}},
		{name: "logged revocation not passed", expires: "2026-03-10", want: "revoked in log", revoke: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			var args []string
			if tc.revoke {
				_, _, args, _ = decisionScan(t, e, []time.Time{ // midnightScan with the revocation
					time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC),
					time.Date(2026, 3, 1, 13, 0, 0, 0, time.UTC),
					time.Date(2026, 3, 1, 23, 50, 0, 0, time.UTC),
					time.Date(2026, 3, 2, 0, 10, 0, 0, time.UTC),
				}, tc.expires, tc.action...)
				revokeMidnight(t, e, args)
			} else {
				_, _, args, _ = midnightScan(t, e, tc.expires, tc.action...)
			}
			fresh := filepath.Join(e.root, "fresh-out")
			for i := range args {
				if args[i] == e.out {
					args[i] = fresh
				}
			}
			code, out, errs := e.run(append(args, tc.extra...)...)
			if code == 0 || !strings.Contains(errs, tc.want) {
				t.Fatalf("exit %d, want a failure that says %q:\n%s", code, tc.want, errs)
			}
			if strings.Contains(out, "wrote ") {
				t.Fatalf("scan reported output:\n%s", out)
			}
			if _, err := os.Stat(fresh); !os.IsNotExist(err) {
				t.Fatalf("scan left %s behind: %v", fresh, err)
			}
		})
	}
}

const useA = "00112233445566778899aabbccddeeff"

// The log holds two records of one consumption, as after a retried request. They
// state the same thing and count once; the operator is told. Whether both, one
// or none is passed makes no difference.
func TestScanCountsARepeatedConsumptionOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pass  int // how many of the two records the scan gets
		useID string
		note  string
	}{
		{"one record passed", 1, useA, "logged 2 times with the same statement and use id and counts once"},
		{"both records passed", 2, useA, "logged 2 times with the same statement and use id and counts once"},
		{"old format", 1, "", "the log does not show whether the approval was used again"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			params := "sha256:" + strings.Repeat("a", 64)
			vkey, root, args, _ := midnightScan(t, e, "2026-03-10", "--kind", "action", "--action-type", "migrate-apply", "--target", "x", "--parameters-digest", params)
			for i := range 2 {
				record := logUse(t, e, root, params, tc.useID)
				if i < tc.pass {
					kept := filepath.Join(e.root, fmt.Sprintf("record-%d.json", i))
					if err := os.Rename(record, kept); err != nil {
						t.Fatal(err)
					}
					args = append(args, "--decision", kept)
				}
			}
			const legacy = "warning: legacy consumption without useID"
			says := func(out string) bool {
				return strings.Contains(out, tc.note) && strings.Contains(out, legacy) == (tc.useID == "")
			}
			if code, out, errs := e.run(args...); code != 0 || !says(out+errs) {
				t.Fatalf("scan: exit %d, want 0 with %q:\n%s\n%s", code, tc.note, errs, out)
			}
			if code, out, errs := e.verify(e.bundlePath(), "--witness", vkey, "--trust-root", root); code != 0 || !says(out+errs) {
				t.Errorf("verify: exit %d, want 0 with %q:\n%s\n%s", code, tc.note, errs, out)
			}
		})
	}
}

// A second use of the same approval has the same digests and another use id.
// It fails, whether the second record is passed or left out.
func TestScanRejectsASecondUse(t *testing.T) {
	const useB = "ffeeddccbbaa99887766554433221100"
	e := newEnv(t)
	params := "sha256:" + strings.Repeat("a", 64)
	at := []time.Time{time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	for i := range 6 { // three scans
		at = append(at, time.Date(2026, 3, 1, 23, 10*i, 0, 0, time.UTC))
	}
	vkey, root, args, _ := decisionScan(t, e, at, "2026-03-10", "--kind", "action", "--action-type", "migrate-apply", "--target", "x", "--parameters-digest", params)
	first := filepath.Join(e.root, "first.json")
	if err := os.Rename(logUse(t, e, root, params, useA), first); err != nil {
		t.Fatal(err)
	}
	args = append(args, "--decision", first)
	if code, out, errs := e.run(args...); code != 0 || strings.Contains(out+errs, "logged 2 times") {
		t.Fatalf("one use: exit %d\n%s\n%s", code, errs, out)
	}
	if code, out, errs := e.verify(e.bundlePath(), "--witness", vkey, "--trust-root", root); code != 0 {
		t.Fatalf("verify one use: exit %d\n%s\n%s", code, errs, out)
	}
	second := logUse(t, e, root, params, useB)
	args[slices.Index(args, "--out")+1] = filepath.Join(e.root, "fresh-out")
	for _, extra := range [][]string{nil, {"--decision", second}} {
		code, out, errs := e.run(append(slices.Clone(args), extra...)...)
		if code == 0 || !strings.Contains(errs, "multiple consumptions") || strings.Contains(out, "wrote ") {
			t.Errorf("second use, %v: exit %d, want multiple consumptions\n%s\n%s", extra, code, errs, out)
		}
	}
}

// The log holds two consumptions of one action that say different things. The
// second record alone would pass. The log owner could spoil the signature of
// the other one to hide it: a badly signed one counts like any other.
func TestScanFindsAConsumptionThatIsNotPassed(t *testing.T) {
	spoil := func(env *evidence.Envelope) {
		for _, sig := range env.Signatures {
			sig.Sig[0] ^= 1
		}
	}
	for name, change := range map[string][]func(*evidence.Envelope){"well signed": nil, "badly signed": {spoil}} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			params := "sha256:" + strings.Repeat("a", 64)
			_, root, args, _ := midnightScan(t, e, "2026-03-10", "--kind", "action", "--action-type", "migrate-apply", "--target", "x", "--parameters-digest", params)
			logConsumption(t, e, root, "sha256:"+strings.Repeat("b", 64), change...)
			good := logConsumption(t, e, root, params)
			args[slices.Index(args, "--out")+1] = filepath.Join(e.root, "fresh-out")
			code, out, errs := e.run(append(args, "--decision", good)...)
			if code == 0 || !strings.Contains(errs, "nothing was written") || !strings.Contains(errs, "multiple consumptions") {
				t.Errorf("exit %d, want multiple consumptions:\n%s", code, errs)
			}
			if _, err := os.Stat(filepath.Join(e.root, "fresh-out")); !os.IsNotExist(err) || strings.Contains(out, "wrote ") {
				t.Errorf("scan left output behind: %v\n%s", err, out)
			}
		})
	}
}

func TestMaxEvidenceSkewRejectsNegative(t *testing.T) {
	e := newEnv(t)
	for _, args := range [][]string{
		{"scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out, "--keys", e.keys, "--policy-root", e.policyRoot},
		{"verify", e.bundlePath(), "--log", e.log, "--keys", e.keys},
	} {
		code, _, errs := e.run(append(args, "--max-evidence-skew", "-1s")...)
		if code != 2 || !strings.Contains(errs, "--max-evidence-skew must not be negative") {
			t.Fatalf("%s: exit %d %s", args[0], code, errs)
		}
	}
}

// A bundle without decisions does not need a witness (rule 4 is for decisions).
func TestUnwitnessedBundleWithoutDecisionsStillVerifies(t *testing.T) {
	e := newEnv(t)
	e.scan()
	code, out, errs := e.verify(e.bundlePath())
	if code != 0 || !strings.Contains(out, "check decision-validity unchecked") || !strings.Contains(out, "check witness-time unchecked") {
		t.Fatalf("exit %d\n%s\n%s", code, errs, out)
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
	return e.scanExit(0, extra...)
}

func (e *env) scanExit(want int, extra ...string) (string, string) {
	e.t.Helper()
	args := append([]string{"scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--date", "2026-12-15", "--policy-root", e.policyRoot}, extra...)
	code, out, errs := e.run(args...)
	if code != want {
		e.t.Fatalf("scan: exit %d, want %d: %s", code, want, errs)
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
