package tlsscan

import (
	"bytes"
	"context"
	"crypto/tls"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
	"pqtrail/internal/policy"
)

func TestHybridCheckEvaluationUsesExistingPolicyRules(t *testing.T) {
	classical, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	got, err := VerifyHybrid(context.Background(), allow(classical), testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("checks %d", len(got))
	}
	ids, err := evaluatedIDs(t, DefaultTLSPolicy, got[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range HybridPolicyRules(got[0], DefaultTLSPolicy) {
		if !containsID(ids, want) {
			t.Fatalf("OPA evaluation missing mapped rule %s: %v", want, ids)
		}
	}

	hybrid, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	got, err = VerifyHybrid(context.Background(), allow(hybrid), testOptions())
	if err != nil {
		t.Fatal(err)
	}
	// The current pack follows BSI's web page of 2026-12-18; the January edition
	// does not list the group.
	for _, tc := range []struct{ version, rule, severity string }{
		{"2026-01.1", "TR02102-2-GROUP-HYBRID-USABLE", "info"},
		{"2026-01", "TR02102-2-GROUP-NOT-LISTED", "low"},
	} {
		ref := policy.Ref{Name: "tr-02102-2", Version: tc.version}
		findings, err := EvaluateHybrid(context.Background(), policyRoot(t), ref, got[0], "2026-12-19")
		if err != nil {
			t.Fatal(err)
		}
		var got2 []string
		for _, f := range findings {
			if f.RuleID == "TR02102-1-CLASSIC-KA" {
				t.Errorf("%s: observed hybrid still evaluated sole classical KA", ref)
			}
			if strings.HasPrefix(f.RuleID, "TR02102-2-") {
				got2 = append(got2, f.RuleID+" "+f.Severity)
			}
		}
		if want := tc.rule + " " + tc.severity; len(got2) != 1 || got2[0] != want {
			t.Errorf("%s: %v, want only %s", ref, got2, want)
		}
		if mapped := HybridPolicyRules(got[0], ref); len(mapped) != 1 || mapped[0] != tc.rule {
			t.Errorf("%s: mapped %v, want %s", ref, mapped, tc.rule)
		}
	}
	if DefaultTLSPolicy.Version != "2026-01.1" {
		t.Errorf("default pack %s", DefaultTLSPolicy)
	}
}

func evaluatedIDs(t *testing.T, ref policy.Ref, h HybridCheck) ([]string, error) {
	t.Helper()
	findings, err := EvaluateHybrid(context.Background(), policyRoot(t), ref, h, "2026-12-19")
	var ids []string
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	return ids, err
}

func TestHybridBOMDoesNotInventUnnegotiatedGroup(t *testing.T) {
	tg, _ := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveP256}})
	got, err := VerifyHybrid(context.Background(), allow(tg), testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("checks %d", len(got))
	}
	h := got[0]
	if h.HybridStatus == hybridStatusOK || h.ClassicalStatus == hybridStatusOK {
		t.Fatalf("P-256 server negotiated a probed group: %+v", h)
	}
	bom, err := HybridBOM(h)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cbom.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("X25519")) || bytes.Contains(raw, []byte("x25519")) {
		t.Fatalf("hybrid CBOM invented X25519 for a P-256 endpoint: %s", raw)
	}
	ids, err := evaluatedIDs(t, DefaultTLSPolicy, h)
	if err != nil {
		t.Fatal(err)
	}
	if containsID(ids, "TR02102-1-CLASSIC-KA") || containsID(ids, "TR02102-2-GROUP-NOT-LISTED") {
		t.Fatalf("evaluation treated an unnegotiated X25519 as observed: %v", ids)
	}
	if mapped := HybridPolicyRules(h, DefaultTLSPolicy); len(mapped) != 0 {
		t.Fatalf("mapped rules for unnegotiated probes: %v", mapped)
	}
}

func TestHybridBOMIsEvaluable(t *testing.T) {
	h := newHybridCheck("127.0.0.1:1")
	h.ClassicalStatus = hybridStatusOK
	h.NegotiatedClassical = classicalGroupName
	h.finish()
	bom, err := HybridBOM(h)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cbom.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Validate(raw); err != nil {
		t.Fatal(err)
	}
}

func policyRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "policy")
}

func TestHybridPolicyBundleLoads(t *testing.T) {
	if _, err := policy.Load(policyRoot(t), DefaultTLSPolicy); err != nil {
		t.Fatal(err)
	}
}
