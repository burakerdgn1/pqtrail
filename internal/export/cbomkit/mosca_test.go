package cbomkit

import (
	"encoding/json"
	"testing"

	"pqtrail/internal/cbom"
	"pqtrail/internal/mosca"
)

// classicalRules are the findings by which a bundle calls an asset classical.
var classicalRules = map[string][]string{
	"tr-02102-1":       {"TR02102-1-CLASSIC-KA", "TR02102-1-CLASSIC-SIG"},
	"bafin-am-11-2026": {"BAFIN-AM-MIGRATION"},
	"nis-cg-roadmap":   {"NIS-CG-HIGH-RISK", "NIS-CG-MEDIUM-RISK", "NIS-CG-NONE"},
}

func familyAsset(name, primitive, family string) map[string]any {
	a := asset(name, name, primitive)
	if family != "" {
		a["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["algorithmFamily"] = family
	}
	return a
}

// TestMoscaAgrees: internal/mosca and every bundle call the same assets
// classical: the names of review F2 A14, and every asset of the corpus.
func TestMoscaAgrees(t *testing.T) {
	want := map[string]bool{
		"ECDH-hqc-ntru": true, "ECDSA-ML-DSA-65": true, "ECDH-mlkem768": true,
		"ECDH-P-256": true, "X25519MLKEM768": false, "ECDSA-P-256-ML-DSA-44": false,
		"ML-KEM-768": false, "SHA-256": false, "Entrust-RSA-2048": true,
	}
	raw, err := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.7",
		"components": []any{
			familyAsset("ECDH-hqc-ntru", "key-agree", "ECDH"),
			familyAsset("ECDSA-ML-DSA-65", "signature", "ECDSA"),
			familyAsset("ECDH-mlkem768", "key-agree", "ECDH"),
			familyAsset("ECDH-P-256", "key-agree", "ECDH"),
			familyAsset("X25519MLKEM768", "key-agree", "ECDH"),
			familyAsset("ECDSA-P-256-ML-DSA-44", "signature", ""),
			familyAsset("ML-KEM-768", "kem", "ML-KEM"),
			familyAsset("SHA-256", "hash", "SHA-2"),
			familyAsset("Entrust-RSA-2048", "signature", ""),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	inputs := cboms(t)
	inputs["names"] = raw
	delete(inputs, "edge") // deliberately contradictory assets, see TestResults
	for _, ref := range policyRefs(t) {
		// TR-02102-2 and the IETF baseline judge TLS versions, suites and
		// groups; whether an algorithm is classical is left to TR-02102-1.
		if ref.Name == "tr-02102-2" || ref.Name == "ietf-tls-baseline" {
			continue
		}
		rules := classicalRules[ref.Name]
		if rules == nil {
			t.Errorf("%s: no classical rules listed", ref.Name)
			continue
		}
		for name, data := range inputs {
			var bom struct{ Components []cbom.Component }
			if err := json.Unmarshal(data, &bom); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			classical := map[string]bool{}
			for f := range pqtrailFindings(t, ref, data) {
				if contains(rules, f.rule) {
					classical[f.bomRef] = true
				}
			}
			for i := range bom.Components {
				c := &bom.Components[i]
				if c.Type != cbom.TypeCryptoAsset {
					continue
				}
				m := mosca.Vulnerable(c)
				if m != classical[c.BOMRef] {
					t.Errorf("%s, %s: %s (%s): mosca %v, policy %v", ref.Name, name, c.Name, c.BOMRef, m, classical[c.BOMRef])
				}
				if w, ok := want[c.Name]; name == "names" && (!ok || m != w) {
					t.Errorf("%s: mosca %v, want %v", c.Name, m, w)
				}
			}
		}
	}
}
