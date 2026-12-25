package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/verify"
)

func (w *scenario) revoke(t *testing.T, who testApprover, req *evidence.Envelope, trustDigest string) *evidence.Envelope {
	t.Helper()
	st, err := approval.NewRevocation(approval.Revocation{
		RequestDigest: evidence.DigestOf(req.Payload), TrustDigest: trustDigest, Approver: who.identity(),
	})
	if err != nil {
		t.Fatal(err)
	}
	env, err := approval.SignStatement(who.sign, st)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func warningsOf(t *testing.T, raw []byte) []string {
	t.Helper()
	var got struct {
		Warnings *[]string `json:"warnings"`
	}
	if err := json.Unmarshal(raw, &got); err != nil || got.Warnings == nil {
		t.Fatalf("result has no warnings list (%v): %s", err, raw)
	}
	return *got.Warnings
}

// Audit finding İ1-02: the log holds a revocation the bundle does not carry.
// Positions: 0-2 decisions, 3-4 unrelated requests, 5 the revocation, 6-8 the
// scan; the bundle checkpoint has size 9.
func TestLoggedRevocationMissingFromPackage(t *testing.T) {
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	const revoked = "revoked in log"
	for _, tc := range []struct {
		name   string
		revoke func(w *scenario, req, other *evidence.Envelope) *evidence.Envelope
		want   string
	}{
		{"by an approver", func(w *scenario, req, _ *evidence.Envelope) *evidence.Envelope {
			return w.revoke(t, w.ada, req, w.trustRoot)
		}, revoked},
		{"by the requester", func(w *scenario, req, _ *evidence.Envelope) *evidence.Envelope {
			return w.revoke(t, w.cara, req, w.trustRoot)
		}, revoked},
		// The package's trust file cannot judge this one, so it counts.
		{"under another trust version", func(w *scenario, req, _ *evidence.Envelope) *evidence.Envelope {
			return w.revoke(t, w.dora, req, evidence.DigestOf([]byte("trust version 2")))
		}, revoked},
		{"without a post-quantum signature", func(w *scenario, req, _ *evidence.Envelope) *evidence.Envelope {
			return dropMLDSA(t, w.revoke(t, w.ada, req, w.trustRoot))
		}, revoked},
		// An approver whose maximum severity is too low cannot revoke.
		{"by an under-powered approver", func(w *scenario, req, _ *evidence.Envelope) *evidence.Envelope {
			return w.revoke(t, w.dora, req, w.trustRoot)
		}, ""},
		{"of another request", func(w *scenario, _, other *evidence.Envelope) *evidence.Envelope {
			return w.revoke(t, w.ada, other, w.trustRoot)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newScenario(t)
			w.issued, w.expires, w.evidenceAt = "2026-06-01", "2026-06-20", "2026-06-10T08:00:00Z"
			fp := w.useCriticalMD5(t)
			req := w.requestFor(t, w.cara, fp, "critical")
			other := w.requestFor(t, w.bela, evidence.DigestOf([]byte("other finding")), "high")
			third := w.requestFor(t, w.bela, evidence.DigestOf([]byte("third finding")), "high")
			w.unpackaged = []*evidence.Envelope{other, third, tc.revoke(w, req, other)}
			cos, vkey, stop := startWitnessAt(t, w.verifier, time.Date(2026, 6, 10, 8, 0, 0, 0, time.UTC))
			t.Cleanup(stop)
			pkg := w.pack(t, []*evidence.Envelope{req, w.approve(t, w.ada, req), w.approve(t, w.bela, req)}, cos, vkey)

			code, out, errs := cliVerify(t, cli, pkg, []string{vkey})
			if !strings.Contains(out, "leafIndex=6 treeSize=9") {
				t.Fatalf("the scan is not at positions 6-8 of 9:\n%s", out)
			}
			if tc.want != "" {
				wantCLIRejects(t, cli, pkg, []string{vkey}, tc.want)
			} else if code != 0 || !strings.Contains(out, "check decision-validity passed") {
				t.Fatalf("exit %d\n%s\n%s", code, errs, out)
			}

			// The browser has no log, so it cannot see any of this and says so.
			raw, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
			wantWASMDecision(t, raw, true, "")
			if got := warningsOf(t, raw); len(got) != 1 || got[0] != "revocation not checked: no log" {
				t.Fatalf("warnings %q", got)
			}
		})
	}
}

// Replacing the logged revocation with other bytes must not hide it: the
// scanned entries have to hash to the checkpoint root.
func TestAlteredLogEntryIsNotSkipped(t *testing.T) {
	cli := buildPQTrail(t)
	w := newScenario(t)
	w.issued, w.expires, w.evidenceAt = "2026-06-01", "2026-06-20", "2026-06-10T08:00:00Z"
	fp := w.useCriticalMD5(t)
	req := w.requestFor(t, w.cara, fp, "critical")
	rev := w.revoke(t, w.ada, req, w.trustRoot)
	w.unpackaged = []*evidence.Envelope{rev}
	cos, vkey, stop := startWitnessAt(t, w.verifier, time.Date(2026, 6, 10, 8, 0, 0, 0, time.UTC))
	t.Cleanup(stop)
	pkg := w.pack(t, []*evidence.Envelope{req, w.approve(t, w.ada, req), w.approve(t, w.bela, req)}, cos, vkey)

	needle := []byte(base64.StdEncoding.EncodeToString(rev.Payload)[:40])
	sig := []byte(base64.StdEncoding.EncodeToString(rev.Signatures[0].Sig))
	changed := 0
	err := filepath.WalkDir(filepath.Join(pkg.logDir, "tile", "entries"), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b := readFile(t, path)
		at := bytes.Index(b, sig)
		if at < 0 || !bytes.Contains(b, needle) {
			return nil
		}
		// Break the payload that belongs to this signature, keeping its length.
		full := []byte(base64.StdEncoding.EncodeToString(rev.Payload))
		p := bytes.Index(b, full)
		if p < 0 {
			t.Fatal("revocation payload not found in the entry tile")
		}
		b[p] ^= 1
		changed++
		if err := os.Chmod(path, 0o600); err != nil {
			return err
		}
		return os.WriteFile(path, b, 0o600)
	})
	if err != nil || changed == 0 {
		t.Fatalf("changed %d tiles: %v", changed, err)
	}
	code, out, errs := cliVerify(t, cli, pkg, []string{vkey})
	if code == 0 || !strings.Contains(errs, "log entry") || strings.Contains(out, "check decision-validity passed") {
		t.Fatalf("exit %d, want a log entry mismatch\n%s\n%s", code, errs, out)
	}
}

func TestNoWarningWithoutDecisions(t *testing.T) {
	native, wasm := verifierBins(t)
	w := newScenario(t)
	ctx := t.Context()
	logDir := filepath.Join(t.TempDir(), "log")
	log, err := evidence.OpenLog(ctx, logDir, w.signer)
	if err != nil {
		t.Fatal(err)
	}
	st, err := evidence.NewReportStatement(evidence.DigestOf(w.reportArt), evidence.DigestOf(w.evalArt), evidence.ReportPredicate{
		Generator: evidence.Tool{Name: "pqtrail", Version: "0.1.0"}, Format: "markdown",
	})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := evidence.Sign(w.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	var in []evidence.BundleInput
	for i, env := range []*evidence.Envelope{w.cbomEnv, w.evalEnv, rep} {
		idx, err := log.AppendEnvelope(ctx, env)
		if err != nil {
			t.Fatal(err)
		}
		in = append(in, evidence.BundleInput{Name: []string{evidence.EntryCBOM, evidence.EntryEvaluation, evidence.EntryReport}[i], Envelope: env, LogIndex: idx})
	}
	bundle, err := evidence.BuildBundle(ctx, log, in, map[string][]byte{
		evidence.EntryCBOM: w.cbomArt, evidence.EntryEvaluation: w.evalArt, evidence.EntryReport: w.reportArt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(ctx); err != nil {
		t.Fatal(err)
	}
	seen := map[string]struct{}{}
	if _, err := verify.Verify(ctx, bundle, dirReader{root: logDir, seen: seen}, w.verifier); err != nil {
		t.Fatal(err)
	}
	var tiles []verify.Tile
	for path := range seen {
		tiles = append(tiles, verify.Tile{Path: path, Bytes: readFile(t, filepath.Join(logDir, filepath.FromSlash(path)))})
	}
	pkg, err := verify.BuildPackage(bundle, readFile(t, filepath.Join(logDir, "checkpoint")), tiles, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := demoKeySet{
		ed:   string(readFile(t, filepath.Join(w.keyDir, evidence.Ed25519PubFile))),
		ml:   string(readFile(t, filepath.Join(w.keyDir, evidence.MLDSA65PubFile))),
		vkey: w.verifier.CheckpointVerifierKey(),
	}
	raw, _ := assertSameCode(t, native, wasm, demoRequest(t, string(pkg), keys, "", nil), "", true)
	if got := warningsOf(t, raw); len(got) != 0 {
		t.Fatalf("warnings %q for a package without decisions", got)
	}
}

// decisionPackage packs decisions with a witness at 2026-06-10T08:00Z.
func decisionPackage(t *testing.T, w *scenario, decisions ...*evidence.Envelope) (packed, []string) {
	t.Helper()
	cos, vkey, stop := startWitnessAt(t, w.verifier, time.Date(2026, 6, 10, 8, 0, 0, 0, time.UTC))
	t.Cleanup(stop)
	return w.pack(t, decisions, cos, vkey), []string{vkey}
}

func junePackage(t *testing.T) (w *scenario, req *evidence.Envelope, approved []*evidence.Envelope) {
	t.Helper()
	w = newScenario(t)
	w.issued, w.expires, w.evidenceAt = "2026-06-01", "2026-06-20", "2026-06-10T08:00:00Z"
	req = w.requestFor(t, w.cara, w.useCriticalMD5(t), "critical")
	return w, req, []*evidence.Envelope{req, w.approve(t, w.ada, req), w.approve(t, w.bela, req)}
}

// What the bundle already shows as revoked is not reported a second time. A
// packaged revocation without power hides nothing.
func TestPackagedRevocationNextToLoggedOne(t *testing.T) {
	cli := buildPQTrail(t)
	t.Run("valid one packaged", func(t *testing.T) {
		w, req, decisions := junePackage(t)
		w.unpackaged = []*evidence.Envelope{w.revoke(t, w.bela, req, w.trustRoot)}
		pkg, vkeys := decisionPackage(t, w, append(decisions, w.revoke(t, w.ada, req, w.trustRoot))...)
		code, out, errs := cliVerify(t, cli, pkg, vkeys)
		if code != 1 || !strings.Contains(out, "check decision-validity failed") || !strings.Contains(out, "code=revoked\n") {
			t.Fatalf("exit %d, want 1\n%s\n%s", code, errs, out)
		}
	})
	t.Run("powerless one packaged", func(t *testing.T) {
		w, req, decisions := junePackage(t)
		w.unpackaged = []*evidence.Envelope{w.revoke(t, w.ada, req, w.trustRoot)}
		pkg, vkeys := decisionPackage(t, w, append(decisions, w.revoke(t, w.dora, req, w.trustRoot))...)
		wantCLIRejects(t, cli, pkg, vkeys, "revoked in log")
	})
}

// The failed check names the revoked request, not the first one.
func TestLoggedRevocationNamesItsRequest(t *testing.T) {
	cli := buildPQTrail(t)
	w, _, decisions := junePackage(t)
	other := w.requestFor(t, w.cara, evidence.DigestOf([]byte("other finding")), "high")
	w.unpackaged = []*evidence.Envelope{w.revoke(t, w.ada, other, w.trustRoot)}
	pkg, vkeys := decisionPackage(t, w, append(decisions, other, w.approve(t, w.bela, other))...)
	_, out, _ := cliVerify(t, cli, pkg, vkeys)
	if want := "check decision-validity failed key=" + evidence.DigestOf(other.Payload) + " code=revoked in log"; !strings.Contains(out, want) {
		t.Fatalf("missing %q:\n%s", want, out)
	}
}

// A consumed action nobody approved stays an unapproved consumption when the
// report is also too old: T is known, so the time is not the reason.
func TestUnapprovedConsumptionIsNotHiddenByTimeError(t *testing.T) {
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	w, _, _ := junePackage(t)
	w.evidenceAt = "2026-06-10T06:00:00Z"
	params := evidence.DigestOf([]byte("parameters"))
	st, err := approval.NewRequest(approval.Request{
		Kind: approval.KindAction, Severity: "critical", Issued: w.issued, Expires: w.expires, Reason: "test",
		TrustDigest: w.trustRoot, Requester: w.cara.identity(),
		Action: &approval.Action{Type: "migrate-apply", ParametersDigest: params, Target: "x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := approval.SignStatement(w.cara.sign, st)
	if err != nil {
		t.Fatal(err)
	}
	if st, err = approval.NewConsumption(approval.Consumption{RequestDigest: evidence.DigestOf(req.Payload), ParametersDigest: params, TrustDigest: w.trustRoot}); err != nil {
		t.Fatal(err)
	}
	cons, err := evidence.Sign(w.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	pkg, vkeys := decisionPackage(t, w, req, cons)
	want := approval.ErrUnapprovedConsumption.Error()
	wantCLIRejects(t, cli, pkg, vkeys, want)
	assertSameCode(t, native, wasm, pkg.request, want, false)
}

// A witnessed report without a usable evidence time keeps its own text.
func TestWitnessedReportWithoutUsableTime(t *testing.T) {
	native, wasm := verifierBins(t)
	w, _, decisions := junePackage(t)
	w.evidenceAt = "2026-06-10T08:00:00+00:00"
	pkg, vkeys := decisionPackage(t, w, decisions...)
	raw, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
	wantWASMDecision(t, raw, false, noTimeReason)
	if code, out, errs := cliVerify(t, buildPQTrail(t), pkg, vkeys); code == 0 {
		t.Fatalf("CLI accepted a report without a usable time\n%s\n%s", errs, out)
	}
}

// A consumed action passes in the CLI and in WASM, and both say why.
func TestConsumedActionPassesWithNote(t *testing.T) {
	native, wasm := verifierBins(t)
	w, _, _ := junePackage(t)
	params := evidence.DigestOf([]byte("parameters"))
	st, err := approval.NewRequest(approval.Request{
		Kind: approval.KindAction, Severity: "critical", Issued: w.issued, Expires: w.expires, Reason: "test",
		TrustDigest: w.trustRoot, Requester: w.cara.identity(),
		Action: &approval.Action{Type: "migrate-apply", ParametersDigest: params, Target: "x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	req, err := approval.SignStatement(w.cara.sign, st)
	if err != nil {
		t.Fatal(err)
	}
	if st, err = approval.NewConsumption(approval.Consumption{RequestDigest: evidence.DigestOf(req.Payload), ParametersDigest: params, TrustDigest: w.trustRoot}); err != nil {
		t.Fatal(err)
	}
	cons, err := evidence.Sign(w.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	pkg, vkeys := decisionPackage(t, w, req, w.approve(t, w.ada, req), w.approve(t, w.bela, req), cons)
	raw, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
	wantWASMDecision(t, raw, true, "")
	note := approval.StatusConsumed.Note()
	if got := decodeOut(t, raw).DecisionResults[0].Note; got != note {
		t.Errorf("note %q, want %q", got, note)
	}
	code, out, errs := cliVerify(t, buildPQTrail(t), pkg, vkeys)
	if code != 0 || !strings.Contains(out, note) {
		t.Errorf("CLI exit %d, want 0 with %q\n%s\n%s", code, note, errs, out)
	}
	// A packaged revocation is not hidden by the consumption.
	pkg, vkeys = decisionPackage(t, w, req, w.approve(t, w.ada, req), w.approve(t, w.bela, req), cons, w.revoke(t, w.ada, req, w.trustRoot))
	raw, _ = assertSameCode(t, native, wasm, pkg.request, "", true)
	wantWASMDecision(t, raw, false, "revoked")
	wantCLIRejects(t, buildPQTrail(t), pkg, vkeys, "revoked")
}
