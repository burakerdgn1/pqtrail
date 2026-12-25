package mosca

import (
	"testing"

	"pqtrail/internal/cbom"
)

func certificate(name string) *cbom.Component {
	return &cbom.Component{Type: cbom.TypeCryptoAsset, Name: name, CryptoProperties: &cbom.CryptoProperties{AssetType: "certificate"}}
}

func material(name string) *cbom.Component {
	c := certificate(name)
	c.CryptoProperties.AssetType = "related-crypto-material"
	return c
}

// The names follow quantum_vulnerable in policy/*/classify.rego:
// TestMoscaAgreesOnNonAlgorithms compares the two.
func TestVulnerableNonAlgorithm(t *testing.T) {
	unresolved := certificate("X.509 RSA-SHA-256")
	unresolved.SetProp(cbom.PropResolution, "unresolved")
	family := certificate("server.crt")
	family.CryptoProperties.AlgorithmProperties = &cbom.AlgorithmProperties{AlgorithmFamily: "ecdsa"}
	curve := certificate("server.crt")
	curve.CryptoProperties.AlgorithmProperties = &cbom.AlgorithmProperties{EllipticCurve: "nist/P-256"}
	for _, tc := range []struct {
		c    *cbom.Component
		want bool
	}{
		{certificate("X.509 ECDSA-SHA-256"), true},
		{certificate("X.509 SHA256withRSA"), true},
		{certificate("X.509 Ed25519"), true},
		{certificate("X.509 DSA-SHA-256"), true},
		{certificate("X.509 ML-DSA-65"), false},
		{certificate("X.509 SLH_DSA-SHA2-192s"), false},
		{certificate("X.509"), false},
		{certificate("ecdsaWithSHA256"), true},
		{material("private-key ECDSA-P-256"), true},
		{material("secret-key AES-256"), false},
		{certificate("Entrust Root"), false},
		{certificate("UNRESOLVED"), false},
		{unresolved, false},
		{family, true},
		{curve, true},
		{comp("ECDSA-P-256", "signature", "ECDSA"), false}, // an algorithm: Vulnerable decides
		{nil, false},
		{&cbom.Component{Name: "X.509 RSA"}, false},
	} {
		name := "nil"
		if tc.c != nil {
			name = tc.c.Name
		}
		if got := VulnerableNonAlgorithm(tc.c); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}
