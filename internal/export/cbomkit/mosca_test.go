package cbomkit

import (
	"encoding/json"
	"fmt"
	"testing"

	"pqtrail/internal/cbom"
	"pqtrail/internal/mosca"
	"pqtrail/internal/policy"
)

// classicalRules are the findings by which a bundle calls an asset classical.
var classicalRules = map[string][]string{
	"tr-02102-1":       {"TR02102-1-CLASSIC-KA", "TR02102-1-CLASSIC-SIG"},
	"bafin-am-11-2026": {"BAFIN-AM-MIGRATION"},
	"nis-cg-roadmap":   {"NIS-CG-HIGH-RISK", "NIS-CG-MEDIUM-RISK", "NIS-CG-NONE"},
	"pqc-leitlinie-de": {"LEITLINIE-HIGH-RISK", "LEITLINIE-MEDIUM-RISK", "LEITLINIE-NONE"},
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
	t.Parallel()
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
		// groups; whether an algorithm is classical is left to TR-02102-1. The
		// BSI note on elliptic curves is about 256-bit curves only.
		if ref.Name == "tr-02102-2" || ref.Name == "ietf-tls-baseline" || ref.Name == "bsi-ecc-hinweis" {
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

// Go and the bundles call the same certificates and key files classical. The later BaFin
// pack version depends on it: Mosca's inequality is computed in Go.
func TestMoscaAgreesOnNonAlgorithms(t *testing.T) {
	names := []string{
		"ecdsaWithSHA256", "rsaserver.crt", "rsaEncryption CA", "ecdhcert", "dsa-with-sha256", "dsaserver", "dhcp.example", "DH-2048", "DHE", "ed25519", "eddsa",
		"private-key ECDSA-P-256", "public-key RSA-3072", "private-key ML-DSA-65", "secret-key AES-256", "private-key", "TLSv1.2", "elgamal key", "BLS12-381",
		"X.509 ECDSA-SHA-256", "X.509 RSA-SHA-256", "X.509 SHA256withRSA", "X.509 SHA256withECDSA", "X.509 Ed25519", "X.509 Ed448",
		"X.509 DSA-SHA-256", "X.509 RSASSA-PSS", "X.509 ML-DSA-65", "X.509 ML_DSA-65", "X.509 SLH-DSA-SHA2-192s", "X.509 ECDSA-P-256-ML-DSA-44",
		"X.509", "X.509 1.2.840.10045.4.3.2", "Entrust Root", "Fordsa CA", "UNRESOLVED", "",
	}
	var components []any
	for i, name := range names {
		components = append(components, map[string]any{"type": "cryptographic-asset", "bom-ref": fmt.Sprintf("c%d", i), "name": name,
			"cryptoProperties": map[string]any{"assetType": []string{"certificate", "related-crypto-material", "protocol"}[i%3]}})
	}
	for i, alg := range []map[string]any{
		{"algorithmFamily": "MQV"}, {"algorithmFamily": "x3dh"}, {"algorithmFamily": "BLS"}, {"algorithmFamily": "ecdsa"}, {"algorithmFamily": "EdDSA"},
		{"algorithmFamily": "RSASSA-PSS"}, {"algorithmFamily": "RSA"}, {"algorithmFamily": "ML-DSA"}, {"algorithmFamily": "AES"},
		{"ellipticCurve": "nist/P-256"}, {"curve": "secp256r1"}, {"primitive": "hash", "ellipticCurve": "nist/P-256"},
		{"primitive": "MAC", "name": "with RSA"}, {"primitive": "kdf", "algorithmFamily": "ECDH"}, {"primitive": "hash", "name": "RSA-2048"},
	} {
		name, _ := alg["name"].(string)
		delete(alg, "name")
		components = append(components, map[string]any{"type": "cryptographic-asset", "bom-ref": fmt.Sprintf("a%d", i), "name": "server.crt " + name,
			"cryptoProperties": map[string]any{"assetType": "certificate", "algorithmProperties": alg}})
	}
	raw, err := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": components})
	if err != nil {
		t.Fatal(err)
	}
	var bom struct{ Components []cbom.Component }
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []policy.Ref{{Name: "bafin-am-11-2026", Version: "2026-12-07"}, {Name: "bafin-am-11-2026", Version: "2026-12-07.1"}, {Name: "bafin-am-11-2026", Version: "2026-12-07.2"}} {
		classical := map[string]bool{}
		for f := range pqtrailFindings(t, ref, raw) {
			if contains(classicalRules[ref.Name], f.rule) {
				classical[f.bomRef] = true
			}
		}
		if len(classical) < 5 {
			t.Errorf("%s: only %d classical assets", ref, len(classical))
		}
		for i := range bom.Components {
			c := &bom.Components[i]
			if got := mosca.VulnerableNonAlgorithm(c); got != classical[c.BOMRef] {
				t.Errorf("%s: %s %q: mosca %v, policy %v", ref, c.BOMRef, c.Name, got, classical[c.BOMRef])
			}
		}
	}
}
