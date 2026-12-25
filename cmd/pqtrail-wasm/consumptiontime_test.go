package main

import (
	"strings"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

const consumptionNotWitnessed = "consumption time not witnessed"

// consumedAction returns a request, its two approvals and its consumption.
func (w *scenario) consumedAction(t *testing.T) []*evidence.Envelope {
	t.Helper()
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
	if st, err = approval.NewConsumption(approval.Consumption{RequestDigest: evidence.DigestOf(req.Payload), ParametersDigest: params, TrustDigest: w.trustRoot, UseID: useOne}); err != nil {
		t.Fatal(err)
	}
	cons, err := evidence.Sign(w.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	return []*evidence.Envelope{req, w.approve(t, w.ada, req), w.approve(t, w.bela, req), cons}
}

// Without any cosigned checkpoint nobody knows when the action was consumed.
func TestUnwitnessedConsumptionIsRejected(t *testing.T) {
	native, wasm := verifierBins(t)
	w, _, _ := junePackage(t)
	pkg := w.packCosigned(t, w.consumedAction(t), nil, nil)
	assertSameCode(t, native, wasm, pkg.request, consumptionNotWitnessed, false)
	wantCLIRejects(t, buildPQTrail(t), pkg, nil, consumptionNotWitnessed)
}

// The approval ends on 2026-06-20 and the package is cosigned in July. The
// entry checkpoint decides whether the action was consumed in time. An approval
// that was logged after the consumption did not exist then: it does not count,
// whatever the dates say (review R1-01).
func TestEntryCheckpointDatesTheConsumption(t *testing.T) {
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	for _, tc := range []struct {
		name     string
		consumed time.Time
		ok       bool
		order    []int // of request, approval, approval, consumption
	}{
		{"before the expiry", time.Date(2026, 6, 20, 23, 59, 0, 0, time.UTC), true, nil},
		{"after the expiry", time.Date(2026, 6, 21, 0, 0, 0, 0, time.UTC), false, nil},
		{name: "without an entry checkpoint"},
		{"approved after the consumption", time.Date(2026, 6, 10, 0, 0, 0, 0, time.UTC), false, []int{0, 3, 1, 2}},
		{"one of two approvals after the consumption", time.Date(2026, 6, 10, 0, 0, 0, 0, time.UTC), false, []int{0, 1, 3, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _, _ := junePackage(t)
			w.evidenceAt = "2026-07-10T08:00:00Z"
			cos, vkey, stop := startWitnessAt(t, w.verifier, time.Date(2026, 7, 10, 8, 0, 0, 0, time.UTC))
			t.Cleanup(stop)
			vkeys := []string{vkey}
			if !tc.consumed.IsZero() {
				first, firstKey, stopFirst := startWitnessAt(t, w.verifier, tc.consumed)
				t.Cleanup(stopFirst)
				vkeys = append(vkeys, firstKey)
				w.consumedStamp = func(t *testing.T, log *evidence.Log) []byte {
					v, err := w.verifier.WithWitness(firstKey)
					if err != nil {
						t.Fatal(err)
					}
					cp, err := evidence.WitnessCheckpointPolicy(t.Context(), log, v, 1, []string{firstKey}, evidence.WitnessAttempt{VKey: firstKey, Cosigner: first})
					if err != nil {
						t.Fatal(err)
					}
					return cp.Raw
				}
			}
			decisions := w.consumedAction(t)
			if tc.order != nil {
				var moved []*evidence.Envelope
				for _, i := range tc.order {
					moved = append(moved, decisions[i])
				}
				decisions = moved
			}
			pkg := w.packCosigned(t, decisions, []evidence.Cosigner{cos}, vkeys)
			if !tc.ok {
				want := approval.ErrUnapprovedConsumption.Error()
				assertSameCode(t, native, wasm, pkg.request, want, false)
				wantCLIRejects(t, cli, pkg, vkeys, want)
				return
			}
			raw, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
			wantWASMDecision(t, raw, true, "")
			note := approval.StatusConsumed.Note()
			if got := decodeOut(t, raw).DecisionResults[0].Note; got != note {
				t.Errorf("note %q, want %q", got, note)
			}
			if code, out, errs := cliVerify(t, cli, pkg, vkeys); code != 0 || !strings.Contains(out, note) {
				t.Errorf("CLI exit %d, want 0 with %q\n%s\n%s", code, note, errs, out)
			}
		})
	}
}

// Without an entry checkpoint the package's own time counts, and the approval
// is valid then. The order in the log still shows that nobody had approved.
func TestApprovalAfterTheConsumptionDoesNotCount(t *testing.T) {
	native, wasm := verifierBins(t)
	w, _, _ := junePackage(t)
	d := w.consumedAction(t)
	pkg, vkeys := decisionPackage(t, w, d[0], d[3], d[1], d[2])
	want := approval.ErrUnapprovedConsumption.Error()
	assertSameCode(t, native, wasm, pkg.request, want, false)
	wantCLIRejects(t, buildPQTrail(t), pkg, vkeys, want)
}
