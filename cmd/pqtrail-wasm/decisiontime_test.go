package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/verify"
)

// timedPackage builds an accepted critical finding whose report claims
// evidenceAt and whose checkpoint is cosigned once per witness time.
func timedPackage(t *testing.T, issued, expires, evidenceAt string, stamps ...time.Time) (packed, []string) {
	t.Helper()
	w := newScenario(t)
	w.issued, w.expires, w.evidenceAt = issued, expires, evidenceAt
	fp := w.useCriticalMD5(t)
	req := w.requestFor(t, w.cara, fp, "critical")
	decisions := []*evidence.Envelope{req, w.approve(t, w.ada, req), w.approve(t, w.bela, req)}
	var cosigners []evidence.Cosigner
	var vkeys []string
	for _, at := range stamps {
		cos, vkey, stop := startWitnessAt(t, w.verifier, at)
		t.Cleanup(stop)
		cosigners = append(cosigners, cos)
		vkeys = append(vkeys, vkey)
	}
	return w.packCosigned(t, decisions, cosigners, vkeys), vkeys
}

// cliVerify runs the built CLI on the package's bundle and log.
func cliVerify(t *testing.T, bin string, pkg packed, vkeys []string, extra ...string) (code int, stdout, stderr string) {
	t.Helper()
	args := []string{"verify", pkg.bundle, "--log", pkg.logDir, "--keys", pkg.keyDir, "--trust-root", pkg.root, "--policy-root", pkg.policy}
	for _, vkey := range vkeys {
		path := filepath.Join(t.TempDir(), "witness.vkey")
		if err := os.WriteFile(path, []byte(vkey+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--witness", path)
	}
	cmd := exec.Command(bin, append(args, extra...)...) // #nosec G204 -- bin is built by this test.
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	_ = cmd.Run()
	return cmd.ProcessState.ExitCode(), o.String(), e.String()
}

func wantWASMDecision(t *testing.T, raw []byte, valid bool, reason string) {
	t.Helper()
	got := decodeOut(t, raw)
	if !got.OK || len(got.DecisionResults) != 1 {
		t.Fatalf("result %s", raw)
	}
	d := got.DecisionResults[0]
	if d.Valid != valid || d.Reason != reason {
		t.Fatalf("decision %+v, want valid %v reason %q", d, valid, reason)
	}
	c := checkByName(t, got, verify.CheckDecisionValidity)
	want := verify.CheckFailed
	if valid {
		want = verify.CheckPassed
	}
	if c.Result != want || c.Code != reason {
		t.Fatalf("check %+v, want %s %q", c, want, reason)
	}
}

func wantCLIRejects(t *testing.T, bin string, pkg packed, vkeys []string, reason string, extra ...string) {
	t.Helper()
	code, out, errs := cliVerify(t, bin, pkg, vkeys, extra...)
	if code == 0 || !strings.Contains(errs, reason) {
		t.Fatalf("exit %d, want a failure that says %q\n%s\n%s", code, reason, errs, out)
	}
	line := "check decision-validity failed"
	if !strings.Contains(out, line) || !strings.Contains(out, "code="+reason) {
		t.Fatalf("missing %q with code %q:\n%s", line, reason, out)
	}
}

const (
	afterWitness = "evidence time after witness time"
	tooOld       = "evidence time older than max skew"
	notWitnessed = "decision time not witnessed"
)

// Audit finding İ1-01: the acceptance ends on 2026-12-01, the log key holder
// writes 2026-11-30 into a new report and gets a fresh cosignature on 12-02.
func backdatedPackage(t *testing.T) (packed, []string) {
	t.Helper()
	return timedPackage(t, "2026-11-20", "2026-12-01", "2026-11-30T12:00:00Z", time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC))
}

func TestWASMRejectsBackdatedReportAfterExpiry(t *testing.T) {
	native, wasm := verifierBins(t)
	pkg, _ := backdatedPackage(t)
	out, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
	wantWASMDecision(t, out, false, tooOld)
}

func TestCLIRejectsBackdatedReportAfterExpiry(t *testing.T) {
	pkg, vkeys := backdatedPackage(t)
	cli := buildPQTrail(t)
	wantCLIRejects(t, cli, pkg, vkeys, tooOld)
	// A wider limit does not revive the acceptance: the day comes from T.
	_, out, _ := cliVerify(t, cli, pkg, vkeys, "--max-evidence-skew", "100h")
	if !strings.Contains(out, "check decision-validity failed") || !strings.Contains(out, "code=expired") {
		t.Fatalf("wide skew accepted an expired decision:\n%s", out)
	}
}

func TestEvidenceTimeAgainstWitnessTime(t *testing.T) {
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	at := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		report time.Time
		reason string
	}{
		{"one second after", at.Add(time.Second), afterWitness},
		{"one hour one second before", at.Add(-time.Hour - time.Second), tooOld},
		{"one hour before", at.Add(-time.Hour), ""},
		{"59 minutes before", at.Add(-59 * time.Minute), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg, vkeys := timedPackage(t, "2026-06-01", "2026-06-20", tc.report.Format(time.RFC3339), at)
			out, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
			wantWASMDecision(t, out, tc.reason == "", tc.reason)
			if tc.reason != "" {
				wantCLIRejects(t, cli, pkg, vkeys, tc.reason)
				return
			}
			code, stdout, stderr := cliVerify(t, cli, pkg, vkeys)
			if code != 0 || !strings.Contains(stdout, "check decision-validity passed") {
				t.Fatalf("exit %d\n%s\n%s", code, stderr, stdout)
			}
		})
	}
}

// A cosignature added after midnight must not move the decision day.
func TestLaterCosignatureDoesNotMoveDecisionTime(t *testing.T) {
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	first := time.Date(2026, 3, 1, 23, 50, 0, 0, time.UTC)
	second := time.Date(2026, 3, 2, 0, 10, 0, 0, time.UTC)
	for name, stamps := range map[string][]time.Time{
		"first only":     {first},
		"second added":   {first, second},
		"listed earlier": {second, first},
	} {
		t.Run(name, func(t *testing.T) {
			pkg, vkeys := timedPackage(t, "2026-03-01", "2026-03-01", "2026-03-01T23:50:00Z", stamps...)
			out, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
			wantWASMDecision(t, out, true, "")
			code, stdout, stderr := cliVerify(t, cli, pkg, vkeys)
			if code != 0 || !strings.Contains(stdout, "check decision-validity passed") {
				t.Fatalf("exit %d\n%s\n%s", code, stderr, stdout)
			}
		})
	}
}

func TestUnwitnessedDecisionIsRejected(t *testing.T) {
	native, wasm := verifierBins(t)
	pkg, _ := timedPackage(t, "2026-06-01", "2026-06-20", "2026-06-10T08:00:00Z")
	out, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
	wantWASMDecision(t, out, false, notWitnessed)
	wantCLIRejects(t, buildPQTrail(t), pkg, nil, notWitnessed)
}
