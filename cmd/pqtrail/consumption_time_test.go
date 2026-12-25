package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/witness"
)

// A consumed action is judged at the time of its consumption, which is the
// earliest cosigned checkpoint that holds the consumption, and not at the time
// of a later scan.
func TestConsumedActionIsJudgedAtConsumptionTime(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 3, d, 12, 0, 0, 0, time.UTC) }
	params := evidence.DigestOf([]byte("parameters"))
	for _, tc := range []struct {
		name     string
		expires  string
		stamp    bool // the log was cosigned on day 5, after the consumption
		revoke   bool
		scanFail string // the scan writes no bundle
		status   string // the bundle fails with this status
	}{
		{name: "approval expired after the consumption", expires: "2026-03-10", stamp: true},
		{name: "approval expired on the day of the consumption", expires: "2026-03-05", stamp: true},
		{name: "approval expired before the consumption", expires: "2026-03-04", stamp: true, scanFail: "consumption without an accepted approval"},
		{name: "consumption first witnessed after the expiry", expires: "2026-03-10", scanFail: "consumption without an accepted approval"},
		{name: "revoked, and the approval expired later", expires: "2026-03-10", stamp: true, revoke: true, status: "revoked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			at := []time.Time{day(1), day(15), day(15)}
			if tc.stamp {
				at = []time.Time{day(1), day(5), day(15), day(15)}
			}
			if tc.revoke {
				at = append(at, day(15)) // the witness sees the revocation too
			}
			vkey, root, args, _ := decisionScan(t, e, at, tc.expires,
				"--kind", "action", "--action-type", "rotate-tls", "--parameters-digest", params, "--target", "server.crt")
			args = append(args, "--decision", logConsumption(t, e, root, params))
			if tc.stamp {
				keepCosigned(t, e.log, e.keys, vkey, args[slices.Index(args, "--witness-url")+1])
			}
			if tc.revoke {
				trustFile := args[slices.Index(args, "--trust")+1]
				revocation := filepath.Join(e.root, "revocation.json")
				signDecision(t, e, "revoke", []string{"--log", e.log, "--log-keys", e.keys, "--trust", trustFile, "--trust-root", root,
					"--witness-url", args[slices.Index(args, "--witness-url")+1], "--witness", vkey},
					filepath.Join(e.root, "bela"), filepath.Join(e.root, "request.json"), revocation)
				args = append(args, "--decision", revocation)
			}
			if err := os.Remove(e.bundlePath()); err != nil { // of the scan without decisions
				t.Fatal(err)
			}
			scanCode, scanOut, scanErrs := e.run(args...)
			if tc.scanFail != "" {
				mustFail(t, tc.name, scanCode, scanErrs, tc.scanFail)
				if _, err := os.Stat(e.bundlePath()); !os.IsNotExist(err) {
					t.Errorf("the refused scan wrote a bundle: %v", err)
				}
				return
			}
			want := 0
			if tc.status != "" {
				want = 1
			}
			if scanCode != want {
				t.Fatalf("scan exits %d, want %d: %s", scanCode, want, scanErrs)
			}
			code, out, errs := e.verify(e.bundlePath(), "--reevaluate", "--witness", vkey, "--trust-root", root)
			if tc.status != "" {
				assertDecisionFailure(t, code, out, errs, tc.status)
				return
			}
			if code != 0 || !strings.Contains(out, consumedNote) || !strings.Contains(scanOut, consumedNote) {
				t.Errorf("verify exits %d, want 0 and %q\n%s\n%s", code, consumedNote, errs, out)
			}
		})
	}
}

// keepCosigned does what the server does after a consumption: it lets the
// witness cosign the log and keeps the checkpoint in the log directory. It
// writes the file itself, so that the file format is tested too.
func keepCosigned(t *testing.T, logDir, keys, vkeyFile, url string) *evidence.Checkpoint {
	t.Helper()
	vkey := strings.TrimSpace(string(mustRead(t, vkeyFile)))
	signer, err := evidence.LoadSigner(keys)
	if err != nil {
		t.Fatal(err)
	}
	v, err := signer.Verifier().WithWitness(vkey)
	if err != nil {
		t.Fatal(err)
	}
	client, err := witness.NewClient(url, vkey)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := evidence.OpenLog(t.Context(), logDir, signer)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := evidence.WitnessCheckpointPolicy(t.Context(), lg, v, 1, []string{vkey}, evidence.WitnessAttempt{VKey: vkey, Cosigner: client})
	if err != nil {
		t.Fatal(err)
	}
	if err := lg.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(logDir, "witnessed")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%d-%d-%x", cp.Size, cp.Time().Unix(), sha256.Sum256([]byte(vkey)))
	if err := os.WriteFile(filepath.Join(dir, name[:len(name)-48]), cp.Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return cp
}

// scan judges the order in the log, not the order of the --decision flags.
func TestDateConsumptionsKeepsLogIndexes(t *testing.T) {
	keys := filepath.Join(t.TempDir(), "keys")
	if err := evidence.GenerateKeys(keys); err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadSigner(keys)
	if err != nil {
		t.Fatal(err)
	}
	digest := evidence.DigestOf([]byte("x"))
	appr, err := approval.NewApproval(approval.Approval{RequestDigest: digest, TrustDigest: digest,
		Approver: approval.Identity{ID: "ada", Issuer: "https://idp.example", Subject: "ada"}})
	if err != nil {
		t.Fatal(err)
	}
	cons, err := approval.NewConsumption(approval.Consumption{RequestDigest: digest, ParametersDigest: digest, TrustDigest: digest})
	if err != nil {
		t.Fatal(err)
	}
	var envs []*evidence.Envelope
	for _, st := range []*evidence.Statement{appr, cons, appr} {
		env, err := evidence.Sign(signer, st)
		if err != nil {
			t.Fatal(err)
		}
		envs = append(envs, env)
	}
	got, err := dateConsumptions(t.TempDir(), signer.Verifier(), 10, envs, []uint64{7, 5, 3})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.approvals, []uint64{7, 3}) || !slices.Equal(got.consumptions, []uint64{5}) || len(got.times) != 1 || !got.times[0].IsZero() {
		t.Errorf("got %+v", got)
	}
}

// A kept checkpoint of a longer log than the bundle's is no proof the bundle
// can carry: its entry checkpoints must be consistent with its own checkpoint.
func TestDateConsumptionsStaysWithinTheBundle(t *testing.T) {
	e := newEnv(t)
	vkeyFile, url := startWitness(t, e, time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC))
	signer, err := evidence.LoadSigner(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	digest := evidence.DigestOf([]byte("x"))
	st, err := approval.NewConsumption(approval.Consumption{RequestDigest: digest, ParametersDigest: digest, TrustDigest: digest})
	if err != nil {
		t.Fatal(err)
	}
	env, err := evidence.Sign(signer, st)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := evidence.OpenLog(t.Context(), e.log, signer)
	if err != nil {
		t.Fatal(err)
	}
	var idx uint64
	for range 3 {
		if idx, err = lg.AppendEnvelope(t.Context(), env); err != nil {
			t.Fatal(err)
		}
	}
	if err := lg.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	cp := keepCosigned(t, e.log, e.keys, vkeyFile, url)
	v, err := signer.Verifier().WithWitness(strings.TrimSpace(string(mustRead(t, vkeyFile))))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		size uint64
		used bool
	}{{cp.Size, true}, {cp.Size + 1, true}, {cp.Size - 1, false}} {
		got, err := dateConsumptions(e.log, v, tc.size, []*evidence.Envelope{env}, []uint64{idx - 2})
		if err != nil {
			t.Fatal(err)
		}
		if used := got.older[0] != nil; used != tc.used || got.times[0].IsZero() == tc.used {
			t.Errorf("bundle of size %d, kept checkpoint of size %d: used %t at %v, want %t", tc.size, cp.Size, used, got.times[0], tc.used)
		}
	}
}
