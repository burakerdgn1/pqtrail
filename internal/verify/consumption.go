package verify

import "fmt"

// Warnings about the consumptions of a bundle.
const (
	// WarnLegacyConsumption: the record is from before use ids. A second use
	// of the approval would have the same statement as a repeated record.
	WarnLegacyConsumption = "legacy consumption without useID"

	warnRepeatedConsumption = "consumption repeated in the package: %d records count once"
)

// useIDOf returns the use id a consumption states, or "" without one. It does
// not check the id; approval.Evaluate does.
func useIDOf(st *Statement) string {
	var p struct {
		UseID string `json:"useID"`
	}
	if st == nil || st.PredicateType != PredicateConsumption || st.DecodePredicate(&p) != nil {
		return ""
	}
	return p.UseID
}

// decisionVersion reports whether a bundle version carries decisions.
func decisionVersion(version string) bool {
	return version == BundleVersionDecisions || version == BundleVersionUseID
}

// DecisionBundleVersion returns the version of a bundle with these decision
// envelopes: v0.4 when a consumption among them has a use id, which verifiers
// up to v0.3 reject, and v0.3 otherwise.
func DecisionBundleVersion(decisions []*Envelope) string {
	for _, e := range decisions {
		if e == nil {
			continue
		}
		if st, err := ParseStatement(e.Payload); err == nil && useIDOf(st) != "" {
			return BundleVersionUseID
		}
	}
	return BundleVersionDecisions
}

// checkDecisionVersion requires the version that belongs to the decisions.
func checkDecisionVersion(version string, out *Verified) error {
	if !decisionVersion(version) {
		return nil
	}
	envs := make([]*Envelope, len(out.Decisions))
	for i := range out.Decisions {
		envs[i] = out.Decisions[i].Envelope
	}
	if want := DecisionBundleVersion(envs); version != want {
		return fmt.Errorf("%w: version %s, but its consumptions need %s", ErrMalformedBundle, version, want)
	}
	return nil
}

// consumptionWarnings says what the bundle's own consumptions leave open.
func consumptionWarnings(decisions []VerifiedEntry) []string {
	records := map[string]int{}
	var payloads []string // in bundle order
	legacy := false
	for _, d := range decisions {
		if d.Statement == nil || d.Envelope == nil || d.Statement.PredicateType != PredicateConsumption {
			continue
		}
		legacy = legacy || useIDOf(d.Statement) == ""
		payload := DigestOf(d.Envelope.Payload)
		if records[payload]++; records[payload] == 1 {
			payloads = append(payloads, payload)
		}
	}
	var out []string
	if legacy {
		out = append(out, WarnLegacyConsumption)
	}
	for _, p := range payloads {
		if n := records[p]; n > 1 {
			out = append(out, fmt.Sprintf(warnRepeatedConsumption, n))
		}
	}
	return out
}
