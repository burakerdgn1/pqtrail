package main

import (
	"slices"
	"testing"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

// The log owner can use an action up without approval, collect the approvals
// afterwards, log a second consumption and package only that one. The package
// alone looks right; the log shows the earlier consumption (review-B1c-E R1-07).
func TestConsumptionLeftOutOfThePackage(t *testing.T) {
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	for _, tc := range []struct {
		name     string
		early    bool // a consumption between the request and the approvals
		late     bool // a consumption after the packaged decisions
		other    bool // it names other parameters than the packaged one
		packaged bool // the package holds a consumption
		want     string
	}{
		{name: "consumed once", packaged: true},
		{name: "approved, not consumed"},
		{name: "consumed before the approvals and again", early: true, packaged: true, want: "consumed before approval"},
		{name: "consumed before the approvals, not in the package", early: true, want: "consumed before approval"},
		{name: "consumed after the approvals and logged again", late: true, packaged: true},
		{name: "consumed twice after the approvals", late: true, other: true, packaged: true, want: "multiple consumptions"},
		{name: "consumed after the approvals, not in the package", late: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _, _ := junePackage(t)
			decisions := w.consumedAction(t)
			hidden := decisions[3]
			if tc.packaged { // signed again, as by someone who logs it anew
				st, err := evidence.ParseStatement(hidden.Payload)
				if err != nil {
					t.Fatal(err)
				}
				if tc.other {
					var c approval.Consumption
					if err := st.DecodePredicate(&c); err != nil {
						t.Fatal(err)
					}
					c.ParametersDigest = evidence.DigestOf([]byte("other parameters"))
					if st, err = approval.NewConsumption(c); err != nil {
						t.Fatal(err)
					}
				}
				if hidden, err = evidence.Sign(w.signer, st); err != nil {
					t.Fatal(err)
				}
			} else {
				decisions = decisions[:3]
			}
			if tc.early {
				w.afterFirst = []*evidence.Envelope{hidden}
			}
			if tc.late {
				w.unpackaged = []*evidence.Envelope{hidden}
			}
			pkg, vkeys := decisionPackage(t, w, decisions...)
			code, out, errs := cliVerify(t, cli, pkg, vkeys)
			if tc.want != "" {
				wantCLIRejects(t, cli, pkg, vkeys, tc.want)
			} else if code != 0 {
				t.Errorf("exit %d\n%s\n%s", code, errs, out)
			}

			// The browser has no log and says what it did not check.
			raw, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
			want := []string{"revocation not checked: no log", "consumption history not checked: no log"}
			if got := warningsOf(t, raw); !slices.Equal(got, want) {
				t.Errorf("warnings %q, want %q", got, want)
			}
		})
	}
}
