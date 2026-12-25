package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

const (
	useOne = "00112233445566778899aabbccddeeff"
	useTwo = "ffeeddccbbaa99887766554433221100"
)

// again signs the consumption env states with another use id, "" for the
// format from before use ids.
func (w *scenario) again(t *testing.T, env *evidence.Envelope, useID string) *evidence.Envelope {
	t.Helper()
	st, err := evidence.ParseStatement(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var c approval.Consumption
	if err := st.DecodePredicate(&c); err != nil {
		t.Fatal(err)
	}
	c.Version, c.UseID = "", useID
	if st, err = approval.NewConsumption(c); err != nil {
		t.Fatal(err)
	}
	out, err := evidence.Sign(w.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Every use of an approval has its own id. A record with the same id is the
// same use sent again; another id is a second use. Records of the old format
// cannot be told apart and carry a warning.
func TestUseID(t *testing.T) {
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	const legacy, multiple = "legacy consumption without useID", "multiple consumptions"
	repeated := func(n int) string {
		return fmt.Sprintf("consumption repeated in the package: %d records count once", n)
	}
	for _, tc := range []struct {
		name             string
		packaged, logged []string // use ids of the records in the package, and only in the log
		cli              string   // error code of the CLI, which has the log
		browser          string   // error code of the WASM verifier, which has only the package
		cliSays          []string
		warnings         []string // of the browser, after the two about the log
	}{
		{name: "one use", packaged: []string{useOne}},
		{name: "sent again", packaged: []string{useOne}, logged: []string{useOne},
			cliSays: []string{"logged 2 times with the same statement and use id and counts once"}},
		{name: "sent again, both packaged", packaged: []string{useOne, useOne, useOne},
			cliSays: []string{"logged 3 times with the same statement and use id"}, warnings: []string{repeated(3)}},
		{name: "second use in the log", packaged: []string{useOne}, logged: []string{useTwo}, cli: multiple},
		{name: "second use in the package", packaged: []string{useOne, useTwo}, cli: "approval: multiple consumptions", browser: "approval: multiple consumptions"},
		{name: "old format", packaged: []string{""}, cliSays: []string{"warning: " + legacy}, warnings: []string{legacy}},
		{name: "old format, repeated", packaged: []string{"", ""}, cliSays: []string{"warning: " + legacy,
			"logged 2 times with the same statement and counts once; the log does not show whether the approval was used again"},
			warnings: []string{legacy, repeated(2)}},
		{name: "old format only in the log", logged: []string{""}, cliSays: []string{"warning: " + legacy}},
		{name: "old format, then a use with an id", packaged: []string{""}, logged: []string{useOne}, cli: multiple, warnings: []string{legacy}},
		{name: "a use with an id, then the old format", packaged: []string{useOne}, logged: []string{""}, cli: multiple},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, _, _ := junePackage(t)
			all := w.consumedAction(t)
			decisions := all[:3:3]
			for _, id := range tc.packaged {
				decisions = append(decisions, w.again(t, all[3], id))
			}
			for _, id := range tc.logged {
				w.unpackaged = append(w.unpackaged, w.again(t, all[3], id))
			}
			pkg, vkeys := decisionPackage(t, w, decisions...)
			code, out, errs := cliVerify(t, cli, pkg, vkeys)
			if tc.cli != "" {
				wantCLIRejects(t, cli, pkg, vkeys, tc.cli)
			} else if code != 0 {
				t.Errorf("exit %d\n%s\n%s", code, errs, out)
			}
			for _, s := range tc.cliSays {
				if !strings.Contains(out, s) {
					t.Errorf("CLI does not say %q:\n%s", s, out)
				}
			}
			if tc.cli == "" && strings.Contains(out, legacy) != slices.ContainsFunc(tc.cliSays, func(s string) bool { return strings.Contains(s, legacy) }) {
				t.Errorf("warning about the old format:\n%s", out)
			}
			if tc.browser != "" {
				assertSameCode(t, native, wasm, pkg.request, tc.browser, false)
				return
			}
			raw, _ := assertSameCode(t, native, wasm, pkg.request, "", true)
			want := append([]string{"revocation not checked: no log", "consumption history not checked: no log"}, tc.warnings...)
			if got := warningsOf(t, raw); !slices.Equal(got, want) {
				t.Errorf("warnings %q, want %q", got, want)
			}
		})
	}
}

// One id for two requests is not two uses anybody can tell apart.
func TestUseIDOfAnotherRequest(t *testing.T) {
	native, wasm := verifierBins(t)
	cli := buildPQTrail(t)
	for _, packaged := range []bool{true, false} {
		w, _, _ := junePackage(t)
		first := w.consumedAction(t)
		w.expires = "2026-06-19" // another request
		second := w.consumedAction(t)
		if evidence.DigestOf(first[0].Payload) == evidence.DigestOf(second[0].Payload) {
			t.Fatal("both requests are the same")
		}
		decisions := append(first, second[:3]...)
		if packaged {
			decisions = append(decisions, second[3])
			pkg, vkeys := decisionPackage(t, w, decisions...)
			assertSameCode(t, native, wasm, pkg.request, "approval: multiple consumptions", false)
			wantCLIRejects(t, cli, pkg, vkeys, "approval: multiple consumptions")
			continue
		}
		w.unpackaged = []*evidence.Envelope{second[3]}
		pkg, vkeys := decisionPackage(t, w, decisions...)
		wantCLIRejects(t, cli, pkg, vkeys, "multiple consumptions")
	}
}
