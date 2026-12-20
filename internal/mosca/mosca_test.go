package mosca

import (
	"testing"

	"pqtrail/internal/cbom"
)

func TestCompute(t *testing.T) {
	cases := []struct {
		x, y, threat, eval int
		want               Result
	}{
		{15, 3, 2030, 2026, Result{15, 3, 4, true}},
		{1, 3, 2030, 2026, Result{1, 3, 4, false}}, // x+y == z: not at risk
		{0, 4, 2030, 2026, Result{0, 4, 4, false}},
		{0, 5, 2030, 2026, Result{0, 5, 4, true}},
		{0, 0, 2030, 2030, Result{0, 0, 0, false}},
		{0, 0, 2030, 2035, Result{0, 0, 0, false}}, // z floored at 0
		{1, 0, 2030, 2035, Result{1, 0, 0, true}},
		{5, 3, 2040, 2026, Result{5, 3, 14, false}},
		{10, 4, 2040, 2026, Result{10, 4, 14, false}},
		{10, 5, 2040, 2026, Result{10, 5, 14, true}},
	}
	for _, c := range cases {
		if got := Compute(c.x, c.y, c.threat, c.eval); got != c.want {
			t.Errorf("Compute(%d,%d,%d,%d) = %+v, want %+v", c.x, c.y, c.threat, c.eval, got, c.want)
		}
	}
}

func comp(name, primitive, family string) *cbom.Component {
	return &cbom.Component{
		Type: cbom.TypeCryptoAsset, Name: name,
		CryptoProperties: &cbom.CryptoProperties{
			AssetType:           "algorithm",
			AlgorithmProperties: &cbom.AlgorithmProperties{Primitive: primitive, AlgorithmFamily: family},
		},
	}
}

func TestVulnerable(t *testing.T) {
	three := 3
	zero := 0
	pqLevel := comp("Something", "kem", "")
	pqLevel.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel = &three
	rsaLevel0 := comp("RSA-2048", "pke", "")
	rsaLevel0.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel = &zero
	unresolvedProp := comp("RSA-2048", "pke", "")
	unresolvedProp.SetProp(cbom.PropResolution, "unresolved")

	cases := []struct {
		name string
		c    *cbom.Component
		want bool
	}{
		{"RSA-2048 pke", comp("RSA-2048", "pke", ""), true},
		{"RSA-PSS signature", comp("RSA-PSS-2048", "signature", "RSASSA-PSS"), true},
		{"RSASSA-PKCS1", comp("RSASSA-PKCS1-SHA-256", "signature", "RSASSA-PKCS1"), true},
		{"RSAES-OAEP", comp("RSA-OAEP", "pke", "RSAES-OAEP"), true},
		{"ECDSA", comp("ECDSA-P-256", "signature", "ECDSA"), true},
		{"ECDSA secp256k1", comp("ECDSA-secp256k1", "signature", "ECDSA"), true},
		{"ECDH", comp("ECDH-P-256", "key-agree", "ECDH"), true},
		{"Ed25519", comp("Ed25519", "signature", "EdDSA"), true},
		{"Ed448", comp("Ed448", "signature", ""), true},
		{"X25519", comp("X25519", "key-agree", ""), true},
		{"X448", comp("X448", "key-agree", ""), true},
		{"DH-2048", comp("DH-2048", "key-agree", ""), true},
		{"FFDH family", comp("modp", "key-agree", "FFDH"), true},
		{"DSA", comp("DSA-2048", "signature", ""), true},
		{"ECIES", comp("ECIES-P-256", "pke", ""), true},
		{"level 0 explicit", rsaLevel0, true},
		{"ML-KEM", comp("ML-KEM-768", "kem", "ML-KEM"), false},
		{"ML-DSA", comp("ML-DSA-65", "signature", "ML-DSA"), false},
		{"SLH-DSA", comp("SLH-DSA-SHA2-128s", "signature", "SLH-DSA"), false},
		{"FrodoKEM", comp("FrodoKEM-976", "kem", ""), false},
		{"LMS", comp("LMS", "signature", ""), false},
		{"XMSS", comp("XMSS-SHA2_10_256", "signature", ""), false},
		{"hybrid X25519MLKEM768", comp("X25519MLKEM768", "kem", ""), false},
		{"hybrid with family", comp("X25519-hybrid", "kem", "ML-KEM"), false},
		{"pq level", pqLevel, false},
		{"UNRESOLVED name", comp("UNRESOLVED", "signature", ""), false},
		{"unresolved property", unresolvedProp, false},
		{"hash", comp("SHA-256", "hash", "SHA-2"), false},
		{"AES", comp("AES-128-GCM", "ae", "AES"), false},
		{"HMAC", comp("HMAC-SHA-256", "mac", "HMAC"), false},
		{"RSA as hash", comp("RSA-2048", "hash", ""), false},
		{"RSA unknown primitive", comp("RSA-2048", "unknown", ""), true},
		{"JWE RSA1_5", comp("RSA1_5", "unknown", ""), true},
		{"unknown primitive, other name", comp("DSAlike", "unknown", ""), false},
		{"unknown primitive, hybrid", comp("X25519MLKEM768", "unknown", ""), false},
		{"unknown asymmetric", comp("Foo", "signature", ""), false},
		{"nil", nil, false},
		{"no crypto properties", &cbom.Component{Name: "RSA"}, false},
	}
	for _, c := range cases {
		if got := Vulnerable(c.c); got != c.want {
			t.Errorf("%s: Vulnerable = %v, want %v", c.name, got, c.want)
		}
	}
}

// Review F2 A14: the scanner copies unknown curve names from the source into
// the asset name; a post-quantum token there says nothing about the scheme.
func TestCurveNameIsNoPostQuantumMarker(t *testing.T) {
	for _, c := range []struct {
		name string
		c    *cbom.Component
		want bool
	}{
		{"ECDH unknown curve", comp("ECDH-hqc-ntru", "key-agree", "ECDH"), true},
		{"ECDSA unknown curve", comp("ECDSA-ML-DSA-65", "signature", "ECDSA"), true},
		{"hybrid with family ECDH", comp("X25519MLKEM768", "key-agree", "ECDH"), false},
		{"composite without family", comp("ECDSA-P-256-ML-DSA-44", "signature", ""), false},
		{"PQ family", comp("ECDH-P-256", "kem", "ML-KEM"), false},
	} {
		if got := Vulnerable(c.c); got != c.want {
			t.Errorf("%s: Vulnerable = %v, want %v", c.name, got, c.want)
		}
	}
}

// A post-quantum marker inside another word proves nothing: "Entrust"
// contains "ntru", "Films" contains "lms" (review-F2 B1).
func TestMarkerMustStartAWord(t *testing.T) {
	for name, want := range map[string]bool{
		"Entrust-RSA-2048": true, "Films-RSA-2048": true, "RSA-2048-entrust": true,
		"RSA-2048-NTRU": false, "RSA-ML-KEM-768": false, "X25519MLKEM768": false, "SecP256r1MLKEM768": false,
		"ECDH-sntrup761": false, "sntrup761x25519-sha512": false, "X25519Kyber768Draft00": false, "ML-KEM-768": false,
	} {
		if got := Vulnerable(comp(name, "kem", "")); got != want {
			t.Errorf("%s: vulnerable %v, want %v", name, got, want)
		}
	}
}
