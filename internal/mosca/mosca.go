// Package mosca implements Mosca's inequality for quantum risk (docs/plan/F2.md):
// an asset is at risk when x + y > z, where x is how long the protected data
// (or a signature) must stay secure, y is how long migration takes and z is
// the number of years until a cryptographically relevant quantum computer.
package mosca

import (
	"regexp"
	"slices"
	"strings"

	"pqtrail/internal/cbom"
)

// Result is the Mosca evaluation of one asset.
type Result struct {
	X      int  `json:"x"`
	Y      int  `json:"y"`
	Z      int  `json:"z"`
	AtRisk bool `json:"atRisk"`
}

// Compute returns Mosca's inequality for shelf life x, migration time y,
// threat year and evaluation year: z = max(0, threatYear-evalYear),
// atRisk = x+y > z (equality is not at risk).
func Compute(x, y, threatYear, evalYear int) Result {
	z := threatYear - evalYear
	if z < 0 {
		z = 0
	}
	return Result{X: x, Y: y, Z: z, AtRisk: x+y > z}
}

// asymmetricPrimitives are the CycloneDX primitives whose classical
// instances are broken by Shor's algorithm.
var asymmetricPrimitives = map[string]bool{
	"signature": true,
	"key-agree": true,
	"pke":       true,
	"kem":       true,
}

// pqMarkers identify post-quantum schemes (also inside hybrids such as
// X25519MLKEM768). They are matched against the upper-cased name with
// separators removed.
var pqMarkers = []string{
	"MLKEM", "MLDSA", "SLHDSA", "FRODOKEM", "LMS", "XMSS",
	"KYBER", "DILITHIUM", "SPHINCS", "FALCON", "FNDSA", "HQC", "MCELIECE", "NTRU", "SNTRUP",
}

// classicalPrefixes identify classical asymmetric schemes. They are matched
// as prefixes of the separator-delimited, upper-cased tokens of the name or
// family (RSA-PSS-2048 → RSA, PSS, 2048).
var classicalPrefixes = []string{
	"RSA", "ECDSA", "ECDH", "ECIES", "ECMQV", "EDDSA", "ED25519", "ED448",
	"X25519", "X448", "FFDH", "DH", "DSA", "ELGAMAL",
}

// classicalName mirrors quantum_vulnerable in policy/*/classify.rego.
var classicalName = regexp.MustCompile(
	`^(RSA|ECDSA|ECDH|ECIES|FFDH|(DSA|DHE?)($|-)|(X25519|X448|ED25519|ED448|EDDSA)$)`)

// Vulnerable reports whether c is a classical asymmetric algorithm that a
// quantum computer breaks. Unresolved assets, symmetric/hash primitives,
// post-quantum schemes and hybrids with a post-quantum part are not.
func Vulnerable(c *cbom.Component) bool {
	if c == nil || c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil {
		return false
	}
	if c.Name == "UNRESOLVED" || c.Prop(cbom.PropResolution) == "unresolved" {
		return false
	}
	ap := c.CryptoProperties.AlgorithmProperties
	// The scanner reports primitive "unknown" for algorithm names outside its
	// catalogue (for example the JWE alg RSA1_5). Those count only when the
	// name itself starts with a classical scheme, as in the policy bundles.
	unknown := ap.Primitive == "" || ap.Primitive == "unknown" || ap.Primitive == "other"
	if !asymmetricPrimitives[ap.Primitive] && !unknown {
		return false
	}
	if ap.NistQuantumSecurityLevel != nil && *ap.NistQuantumSecurityLevel > 0 {
		return false
	}
	names := []string{c.Name, ap.AlgorithmFamily}
	if isPQ(ap.AlgorithmFamily) || (isPQ(c.Name) && !parameterOf(c.Name, ap.AlgorithmFamily)) {
		return false
	}
	if unknown {
		return classicalName.MatchString(strings.ToUpper(c.Name))
	}
	for _, n := range names {
		if isClassical(n) {
			return true
		}
	}
	return false
}

// parameterOf reports whether name is the classical scheme family followed by
// parameters, as in ECDH-<curve>. The scanner copies unknown curve names from
// the scanned source, so a post-quantum token among them proves nothing.
func parameterOf(name, family string) bool {
	return isClassical(family) && strings.HasPrefix(strings.ToUpper(name), strings.ToUpper(family)+"-")
}

// Unknown reports whether Mosca's inequality may apply to c but cannot be
// evaluated: the algorithm is unresolved and its primitive is asymmetric or
// not known either.
func Unknown(c *cbom.Component) bool {
	if c == nil || (c.Name != "UNRESOLVED" && c.Prop(cbom.PropResolution) != "unresolved") {
		return false
	}
	if c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties == nil {
		return true
	}
	p := c.CryptoProperties.AlgorithmProperties.Primitive
	return asymmetricPrimitives[p] || p == "" || p == "unknown" || p == "other"
}

func isSep(r rune) bool {
	return r == '-' || r == '_' || r == ' ' || r == '/' || r == '.' || r == ':' || r == '+'
}

// isPQ reports whether name contains a post-quantum marker that starts a word:
// at the beginning, after a separator or after a digit (X25519MLKEM768).
// Markers may span separators (ML-KEM).
func isPQ(name string) bool {
	var b strings.Builder
	starts := map[int]bool{}
	start := true
	for _, r := range strings.ToUpper(name) {
		if isSep(r) {
			start = true
			continue
		}
		starts[b.Len()] = start
		b.WriteRune(r)
		start = r >= '0' && r <= '9'
	}
	s := b.String()
	for i := range s {
		if !starts[i] {
			continue
		}
		for _, m := range pqMarkers {
			if strings.HasPrefix(s[i:], m) {
				return true
			}
		}
	}
	return false
}

func isClassical(name string) bool {
	for _, tok := range strings.FieldsFunc(strings.ToUpper(name), isSep) {
		for _, p := range classicalPrefixes {
			if strings.HasPrefix(tok, p) {
				return true
			}
		}
	}
	return false
}

// The rule for assets that are no algorithms (certificates, key files,
// protocols) mirrors quantum_vulnerable in policy/*/classify.rego: their names
// are free text. TestMoscaAgreesOnNonAlgorithms compares the two.
var (
	classicalFamilies = map[string]bool{
		"RSASSA-PKCS1": true, "RSASSA-PSS": true, "RSAES-OAEP": true, "RSAES-PKCS1": true,
		"ECDSA": true, "ECDH": true, "EDDSA": true, "FFDH": true, "DSA": true, "ECIES": true,
		"ELGAMAL": true, "MQV": true, "X3DH": true, "BLS": true,
	}
	symmetricPrimitives = map[string]bool{
		"ae": true, "block-cipher": true, "drbg": true, "hash": true, "kdf": true,
		"key-wrap": true, "mac": true, "stream-cipher": true, "xof": true,
	}
	classicalStart = regexp.MustCompile(`^(?:RSA|ECDSA|ECDH|ECIES|ECMQV|ELGAMAL|DSA(?:$|-)|DH(?:$|-)|FFDH|DHE(?:$|-)|(?:X25519|X448|ED25519|ED448|EDDSA)$)`)
	pqSignature    = regexp.MustCompile(`(?:ML|SLH|FN)-?DSA`)
	classicalToken = regexp.MustCompile(`(?:^|[^A-Z0-9]|WITH)(?:RSA(?:SSA|ES)?|ECDHE?|ECDSA|ECIES|ECMQV|EDDSA|ED25519|ED448|X25519|X448|ELGAMAL|FFDHE?|DHE?|DIFFIE-?HELLMAN|DSA)(?:[^A-Z]|$)`)
)

// VulnerableNonAlgorithm reports whether c is a certificate, key material or a
// protocol whose name or algorithm fields show a classical asymmetric scheme.
// Vulnerable does not look at those: evidence of older pack versions depends on
// that.
func VulnerableNonAlgorithm(c *cbom.Component) bool {
	if c == nil || c.CryptoProperties == nil || c.CryptoProperties.AssetType == "" || c.CryptoProperties.AssetType == "algorithm" {
		return false
	}
	name := strings.ToUpper(strings.TrimSpace(c.Name))
	if name == "UNRESOLVED" || slices.ContainsFunc(c.Properties, func(p cbom.Property) bool {
		return p.Name == cbom.PropResolution && p.Value == "unresolved"
	}) {
		return false
	}
	var ap cbom.AlgorithmProperties
	if c.CryptoProperties.AlgorithmProperties != nil {
		ap = *c.CryptoProperties.AlgorithmProperties
	}
	name = strings.ReplaceAll(name, "_", "-")
	if classicalFamilies[strings.ToUpper(ap.AlgorithmFamily)] || classicalStart.MatchString(name) {
		return true
	}
	if symmetricPrimitives[strings.ToLower(ap.Primitive)] {
		return false
	}
	return ap.EllipticCurve != "" || ap.Curve != "" || classicalToken.MatchString(pqSignature.ReplaceAllString(name, ""))
}
