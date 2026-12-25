package tlsscan

import (
	"testing"

	"pqtrail/internal/policy"
)

func TestHybridCheckMapsToExistingPolicyRules(t *testing.T) {
	january := policy.Ref{Name: "tr-02102-2", Version: "2026-01"}
	open := newHybridCheck("127.0.0.1:1")
	open.ClassicalStatus = hybridStatusOK
	open.NegotiatedClassical = classicalGroupName
	open.finish()
	ids := HybridPolicyRules(open, january)
	if !containsID(ids, "TR02102-1-CLASSIC-KA") {
		t.Fatalf("open hybrid finding missing classical KA rule: %v", ids)
	}
	if !containsID(ids, "TR02102-2-GROUP-NOT-LISTED") {
		t.Fatalf("X25519MLKEM768 absence must cite the existing unlisted-group rule: %v", ids)
	}

	observed := newHybridCheck("127.0.0.1:1")
	observed.HybridStatus = hybridStatusOK
	observed.NegotiatedHybrid = hybridGroupName
	observed.finish()
	ids = HybridPolicyRules(observed, january)
	if containsID(ids, "TR02102-1-CLASSIC-KA") {
		t.Fatalf("observed hybrid still reported sole classical KA: %v", ids)
	}
	if !containsID(ids, "TR02102-2-GROUP-NOT-LISTED") {
		t.Fatalf("observed X25519MLKEM768 must still cite that the TR does not list it: %v", ids)
	}

	refused := newHybridCheck("127.0.0.1:1")
	refused.HybridStatus = hybridStatusNo
	refused.ClassicalStatus = hybridStatusNo
	refused.finish()
	if ids = HybridPolicyRules(refused, DefaultTLSPolicy); len(ids) != 0 {
		t.Fatalf("unnegotiated probes mapped rules: %v", ids)
	}
}

func containsID(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}
