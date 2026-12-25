package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/verify"
)

const (
	consumedNote  = "consumed: action already applied"
	unmatchedNote = "unmatched: finding not in this scan"
)

// scan and verify give the same verdict on the same bundle: the exit code,
// the failed check and the information line.
func TestScanAndVerifyAgreeOnDecisionStatus(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 3, d, 12, 0, 0, 0, time.UTC) }
	params := evidence.DigestOf([]byte("parameters"))
	action := []string{"--kind", "action", "--action-type", "rotate-tls", "--parameters-digest", params, "--target", "server.crt"}
	elsewhere := []string{"--kind", "risk-acceptance", "--fingerprint", evidence.DigestOf([]byte("a finding of another scan"))}
	for _, tc := range []struct {
		name    string
		expires string
		what    []string
		consume bool
		revoke  bool
		code    int
		status  string
		note    string
	}{
		{name: "accepted", expires: "2026-03-20"},
		{name: "accepted action", expires: "2026-03-20", what: action},
		{name: "consumed", expires: "2026-03-20", what: action, consume: true, note: consumedNote},
		{name: "unmatched", expires: "2026-03-20", what: elsewhere, note: unmatchedNote},
		{name: "consumed and revoked", expires: "2026-03-20", what: action, consume: true, revoke: true, code: 1, status: "revoked"},
		{name: "unmatched and revoked", expires: "2026-03-20", what: elsewhere, revoke: true, code: 1, status: "revoked"},
		{name: "unmatched and expired", expires: "2026-03-02", what: elsewhere, note: unmatchedNote},
		{name: "expired", expires: "2026-03-02", code: 1, status: "expired"},
		{name: "expired action", expires: "2026-03-02", what: action, code: 1, status: "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			at := []time.Time{day(1), day(5), day(5)}
			if tc.revoke {
				at = append(at, day(5)) // the witness sees the revocation too
			}
			vkey, root, args, _ := decisionScan(t, e, at, tc.expires, tc.what...)
			if tc.consume {
				args = append(args, "--decision", logConsumption(t, e, root, params))
			}
			if tc.revoke {
				trustFile := args[slices.Index(args, "--trust")+1]
				revocation := filepath.Join(e.root, "revocation.json")
				signDecision(t, e, "revoke", []string{"--log", e.log, "--log-keys", e.keys, "--trust", trustFile, "--trust-root", root,
					"--witness-url", args[slices.Index(args, "--witness-url")+1], "--witness", vkey},
					filepath.Join(e.root, "bela"), filepath.Join(e.root, "request.json"), revocation)
				args = append(args, "--decision", revocation)
			}
			scanCode, scanOut, scanErrs := e.run(args...)
			verifyCode, verifyOut, verifyErrs := e.verify(e.bundlePath(), "--reevaluate", "--witness", vkey, "--trust-root", root)
			if scanCode != tc.code || verifyCode != tc.code {
				t.Errorf("scan exits %d, verify exits %d, want %d\nscan: %s\nverify: %s", scanCode, verifyCode, tc.code, scanErrs, verifyErrs)
			}
			if tc.code == 0 {
				if !strings.Contains(verifyOut, "check decision-validity passed") {
					t.Errorf("no passed decision-validity line:\n%s", verifyOut)
				}
			} else {
				assertDecisionFailure(t, verifyCode, verifyOut, verifyErrs, tc.status)
				if !strings.Contains(scanErrs, "decision-validity ("+tc.status+")") {
					t.Errorf("scan does not name the failed check:\n%s", scanErrs)
				}
			}
			for _, note := range []string{consumedNote, unmatchedNote} {
				want := 0
				if note == tc.note {
					want = 1
				}
				if got := strings.Count(scanOut, note); got != want {
					t.Errorf("scan prints %q %d times, want %d:\n%s", note, got, want, scanOut)
				}
				if got := strings.Count(verifyOut, note); got != want {
					t.Errorf("verify prints %q %d times, want %d:\n%s", note, got, want, verifyOut)
				}
			}
			if strings.Contains(scanErrs, "warning: request") != (tc.code != 0 && !slices.Contains(tc.what, "action")) {
				t.Errorf("scan warnings:\n%s", scanErrs)
			}
		})
	}
}

// logConsumption appends the consumption of the request in e to the log, after
// spoil has changed the signed envelope.
func logConsumption(t *testing.T, e *env, trustDigest, params string, spoil ...func(*evidence.Envelope)) string {
	t.Helper()
	return logUse(t, e, trustDigest, params, "00112233445566778899aabbccddeeff", spoil...)
}

// logUse is logConsumption with the given use id, "" for the old format.
func logUse(t *testing.T, e *env, trustDigest, params, useID string, spoil ...func(*evidence.Envelope)) string {
	t.Helper()
	req, err := evidence.ParseEnvelope(mustRead(t, filepath.Join(e.root, "request.json")))
	if err != nil {
		t.Fatal(err)
	}
	st, err := approval.NewConsumption(approval.Consumption{
		RequestDigest: evidence.DigestOf(req.Payload), ParametersDigest: params, TrustDigest: trustDigest, UseID: useID,
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadSigner(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	env, err := evidence.Sign(signer, st)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range spoil {
		change(env)
	}
	lg, err := evidence.OpenLog(t.Context(), e.log, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lg.AppendEnvelope(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if err := lg.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(e.root, "consumption.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A status nobody listed as passing fails the check and exits 1.
func TestDecisionVerdictFailsClosed(t *testing.T) {
	pass := []approval.Outcome{{Status: approval.StatusAccepted}, {Status: approval.StatusConsumed}, {Status: approval.StatusUnmatched}}
	reason, notes := decisionVerdict(pass)
	if reason != "" || len(notes) != 2 {
		t.Fatalf("passing statuses: reason %q, notes %q", reason, notes)
	}
	for _, o := range pass {
		o.Revoked = true
		if reason, notes := decisionVerdict([]approval.Outcome{o}); reason != "revoked" || len(notes) != 0 {
			t.Errorf("%s and revoked: reason %q, notes %q", o.Status, reason, notes)
		}
	}
	for _, status := range []approval.Status{
		approval.StatusExpired, approval.StatusRevoked, approval.StatusInsufficient, approval.StatusNotYet, approval.StatusNoTime,
		"superseded", "Accepted", "",
	} {
		reason, _ := decisionVerdict(append(pass, approval.Outcome{Status: status}))
		if reason == "" {
			t.Errorf("status %q passes", status)
			continue
		}
		err := failedChecks([]verify.Check{{Name: verify.CheckDecisionValidity, Result: verify.CheckFailed, Code: reason}})
		var usage usageError
		if err == nil || errors.As(err, &usage) {
			t.Errorf("status %q: %v is not an exit 1", status, err)
		}
	}
}
