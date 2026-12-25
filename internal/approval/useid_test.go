package approval

import (
	"errors"
	"strings"
	"testing"

	"pqtrail/internal/evidence"
)

const (
	useOne = "00112233445566778899aabbccddeeff"
	useTwo = "ffeeddccbbaa99887766554433221100"
)

func consumptionOf(version, useID string) Consumption {
	return Consumption{Version: version, RequestDigest: goodDigest(), ParametersDigest: goodDigest(), TrustDigest: goodDigest(), UseID: useID}
}

func TestConsumptionUseID(t *testing.T) {
	const v01, v02 = "pqtrail-consumption/v0.1", "pqtrail-consumption/v0.2"
	digests := `"requestDigest":"` + goodDigest() + `","parametersDigest":"` + goodDigest() + `","trustDigest":"` + goodDigest() + `"`
	for _, tc := range []struct {
		name, version, useID string
		want                 string // the predicate, or "" for ErrMalformed
	}{
		{"old format", v01, "", `{"version":"` + v01 + `",` + digests + `}`},
		{"no version, no use", "", "", `{"version":"` + v01 + `",` + digests + `}`},
		{"new format", v02, useOne, `{"version":"` + v02 + `",` + digests + `,"useID":"` + useOne + `"}`},
		{"no version, use", "", useOne, `{"version":"` + v02 + `",` + digests + `,"useID":"` + useOne + `"}`},
		{"old format with a use", v01, useOne, ""},
		{"new format without a use", v02, "", ""},
		{"unknown version", "pqtrail-consumption/v0.3", useOne, ""},
		{"upper case", v02, strings.ToUpper(useOne), ""},
		{"too short", v02, useOne[1:], ""},
		{"too long", v02, useOne + "0", ""},
		{"not hex", v02, "g" + useOne[1:], ""},
		{"newline", v02, useOne + "\n", ""},
		{"no version, bad use", "", "x", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := consumptionOf(tc.version, tc.useID)
			st, err := NewConsumption(c)
			if tc.want == "" {
				if !errors.Is(err, ErrMalformed) {
					t.Errorf("built: %v", err)
				}
				// The same predicate from somebody who does not use NewConsumption.
				if st, err = newPredicateStatement(PredicateConsumption, subjectConsumption, c); err != nil {
					t.Fatal(err)
				}
				if _, err := decodeConsumption(st); !errors.Is(err, ErrMalformed) {
					t.Errorf("decoded: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if string(st.Predicate) != tc.want {
				t.Errorf("predicate %s, want %s", st.Predicate, tc.want)
			}
			// An older verifier finds consumptions in the log by this type.
			if st.PredicateType != "https://pqtrail.dev/consumption/v0.1" {
				t.Errorf("predicate type %s", st.PredicateType)
			}
			got, err := decodeConsumption(st)
			if err != nil || got.UseID != tc.useID {
				t.Errorf("decoded %+v, %v", got, err)
			}
		})
	}
}

// An empty use id that is written out is neither format.
func TestEmptyUseIDWrittenOut(t *testing.T) {
	for _, value := range []string{`""`, `null`} {
		for _, version := range []string{VersionConsumption, VersionConsumptionV02} {
			st, err := newPredicateStatement(PredicateConsumption, subjectConsumption, consumptionOf(version, ""))
			if err != nil {
				t.Fatal(err)
			}
			st.Predicate = []byte(strings.TrimSuffix(string(st.Predicate), "}") + `,"useID":` + value + `}`)
			st.Subject[0].Digest["sha256"] = digestHex(st.Predicate) // the use id alone is wrong
			if _, err := decodeConsumption(st); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "useID") {
				t.Errorf("%s with useID %s: %v", version, value, err)
			}
		}
	}
}

func TestNewUseID(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		id, err := NewUseID()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewConsumption(consumptionOf("", id)); err != nil || id == "" || seen[id] {
			t.Fatalf("use id %q: %v, seen before: %t", id, err, seen[id])
		}
		seen[id] = true
	}
}

func TestSameUse(t *testing.T) {
	envelope := func(predType, subject string, pred any) *evidence.Envelope {
		t.Helper()
		st, err := newPredicateStatement(predType, subject, pred)
		if err != nil {
			t.Fatal(err)
		}
		return &evidence.Envelope{PayloadType: evidence.PayloadType, Payload: mustMarshal(t, st)}
	}
	consumption := func(version, useID string, edit func(*Consumption)) *evidence.Envelope {
		t.Helper()
		c := consumptionOf(version, useID)
		if edit != nil {
			edit(&c)
		}
		return envelope(PredicateConsumption, subjectConsumption, c)
	}
	raw := func(payload []byte) *evidence.Envelope {
		return &evidence.Envelope{PayloadType: evidence.PayloadType, Payload: payload}
	}
	other := "sha256:" + strings.Repeat("ef", 32)
	first := consumption(VersionConsumptionV02, useOne, nil)
	old := consumption(VersionConsumption, "", nil)
	otherType := consumption(VersionConsumptionV02, useOne, nil)
	otherType.PayloadType = "application/json"
	emptyUse := map[string]string{
		"version": VersionConsumption, "requestDigest": goodDigest(), "parametersDigest": goodDigest(), "trustDigest": goodDigest(), "useID": "",
	}
	for _, tc := range []struct {
		name          string
		pending, next *evidence.Envelope
		want          bool
	}{
		{"same use", first, first, true},
		{"another use id", first, consumption(VersionConsumptionV02, useTwo, nil), true},
		{"pending from an older server", old, first, true},
		{"older server after a newer one", first, old, true},
		{"both old", old, old, true},
		{"other request", first, consumption(VersionConsumptionV02, useTwo, func(c *Consumption) { c.RequestDigest = other }), false},
		{"other parameters", first, consumption(VersionConsumptionV02, useTwo, func(c *Consumption) { c.ParametersDigest = other }), false},
		{"other trust", first, consumption(VersionConsumptionV02, useTwo, func(c *Consumption) { c.TrustDigest = other }), false},
		{"other parameters, old", old, consumption(VersionConsumptionV02, useTwo, func(c *Consumption) { c.ParametersDigest = other }), false},
		{"nil", nil, first, false},
		{"next nil", first, nil, false},
		{"payload type", otherType, first, false},
		{"next payload type", first, otherType, false},
		{"not a statement", raw([]byte("x")), first, false},
		{"both not a statement", raw([]byte("x")), raw([]byte("x")), false},
		{"other predicate type", envelope(PredicateRevocation, subjectConsumption, consumptionOf(VersionConsumptionV02, useOne)), first, false},
		{"other subject", envelope(PredicateConsumption, subjectApproval, consumptionOf(VersionConsumptionV02, useOne)), first, false},
		{"old format with a use", consumption(VersionConsumption, useOne, nil), first, false},
		{"new format without a use", consumption(VersionConsumptionV02, "", nil), first, false},
		{"bad use id", consumption(VersionConsumptionV02, "x", nil), first, false},
		{"empty use id written out", envelope(PredicateConsumption, subjectConsumption, emptyUse), first, false},
		{"next malformed", first, consumption(VersionConsumption, useOne, nil), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := SameUse(tc.pending, tc.next); got != tc.want {
				t.Errorf("%t, want %t", got, tc.want)
			}
		})
	}
}
