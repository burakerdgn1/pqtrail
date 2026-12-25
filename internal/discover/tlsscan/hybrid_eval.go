package tlsscan

import (
	"context"
	"crypto/tls"
	"fmt"

	"pqtrail/internal/cbom"
	"pqtrail/internal/policy"
)

// HybridBOM turns a live hybrid check into a CycloneDX CBOM that the existing
// TR-02102-1 and TR-02102-2 packs can evaluate. It does not add a new threshold.
func HybridBOM(h HybridCheck) (*cbom.BOM, error) {
	one := 1
	b := &cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: cbom.SpecVersion, Version: &one}
	loc := h.Location
	if loc == "" {
		loc = "hybrid"
	}
	add := func(id tls.CurveID) error {
		g, ok := groupByID(id)
		if !ok {
			return fmt.Errorf("tlsscan: unknown hybrid group")
		}
		b.Components = append(b.Components, at(g.alg, loc, "tls:key-exchange versions=1.3"))
		return nil
	}
	if h.HybridFinding == HybridFindingObserved {
		if err := add(tls.X25519MLKEM768); err != nil {
			return nil, err
		}
	} else if h.ClassicalStatus == hybridStatusOK {
		if err := add(tls.X25519); err != nil {
			return nil, err
		}
	}
	b.Metadata = &cbom.Metadata{
		Component: &cbom.Component{Type: "application", BOMRef: cbom.RootRef, Name: "hybrid-check"},
	}
	if err := cbom.Normalize(b); err != nil {
		return nil, fmt.Errorf("tlsscan: %w", err)
	}
	return b, nil
}

// DefaultTLSPolicy is the pack that judges the negotiated TLS group.
var DefaultTLSPolicy = policy.Ref{Name: "tr-02102-2", Version: "2026-01.1"}

// EvaluateHybrid runs tr-02102-1 and tlsPolicy, a version of tr-02102-2,
// against the CBOM of a live hybrid check. It returns one finding per rule.
func EvaluateHybrid(ctx context.Context, policyRoot string, tlsPolicy policy.Ref, h HybridCheck, date string) ([]policy.Finding, error) {
	bom, err := HybridBOM(h)
	if err != nil {
		return nil, err
	}
	raw, err := cbom.Marshal(bom)
	if err != nil {
		return nil, err
	}
	digest, err := cbom.Digest(bom)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []policy.Finding
	for _, ref := range []policy.Ref{{Name: "tr-02102-1", Version: "2026-01"}, tlsPolicy} {
		bundle, err := policy.Load(policyRoot, ref)
		if err != nil {
			return nil, err
		}
		res, err := policy.Evaluate(ctx, bundle, raw, digest, date)
		if err != nil {
			return nil, err
		}
		for _, f := range res.Findings {
			if !seen[f.RuleID] {
				seen[f.RuleID] = true
				out = append(out, f)
			}
		}
	}
	return out, nil
}
