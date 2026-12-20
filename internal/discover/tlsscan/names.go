package tlsscan

import (
	"crypto/tls"
	"fmt"
	"slices"
	"strings"

	"pqtrail/internal/cbom"
)

// versions in the order in which they are tried.
var versions = []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "1.3"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS10:
		return "1.0"
	}
	return fmt.Sprintf("0x%04X", v)
}

// suite describes a cipher suite by its IANA name.
type suite struct {
	id    uint16
	name  string
	rsaKX bool // RSA key transport, no group
	ecdsa bool // authenticated with an ECDSA or EdDSA certificate
	algs  []cbom.Component
}

// suites holds every suite that crypto/tls implements.
var suites = buildSuites()

func buildSuites() map[uint16]suite {
	m := map[uint16]suite{}
	for _, c := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		s := suite{
			id: c.ID, name: c.Name,
			rsaKX: strings.HasPrefix(c.Name, "TLS_RSA_WITH_"),
			ecdsa: strings.HasPrefix(c.Name, "TLS_ECDHE_ECDSA_"),
		}
		s.algs = suiteAlgorithms(c.Name)
		m[c.ID] = s
	}
	return m
}

// suiteAlgorithms returns what the name of a suite states: the cipher, and the
// MAC (CBC and RC4 suites) or the hash of the key derivation (AEAD suites).
func suiteAlgorithms(name string) []cbom.Component {
	var out []cbom.Component
	aead := true
	for _, c := range []struct {
		token string
		comp  cbom.Component
		aead  bool
	}{
		{"AES_128_GCM", aes("AES-128-GCM", "ae", "128", "gcm"), true},
		{"AES_256_GCM", aes("AES-256-GCM", "ae", "256", "gcm"), true},
		{"CHACHA20_POLY1305", algorithm("ChaCha20-Poly1305", cbom.AlgorithmProperties{Primitive: "ae", AlgorithmFamily: "ChaCha20"}), true},
		{"AES_128_CBC", aes("AES-128-CBC", "block-cipher", "128", "cbc"), false},
		{"AES_256_CBC", aes("AES-256-CBC", "block-cipher", "256", "cbc"), false},
		{"3DES_EDE_CBC", algorithm("DES-EDE3-CBC", cbom.AlgorithmProperties{Primitive: "block-cipher", AlgorithmFamily: "3DES", Mode: "cbc"}), false},
		{"RC4_128", algorithm("RC4", cbom.AlgorithmProperties{Primitive: "stream-cipher", AlgorithmFamily: "RC4"}), false},
	} {
		if strings.Contains(name, c.token) {
			out, aead = append(out, c.comp), c.aead
		}
	}
	hash, bits := "SHA-1", ""
	switch {
	case strings.HasSuffix(name, "_SHA256"):
		hash, bits = "SHA-256", "256"
	case strings.HasSuffix(name, "_SHA384"):
		hash, bits = "SHA-384", "384"
	}
	if aead {
		return append(out, algorithm(hash, cbom.AlgorithmProperties{Primitive: "hash", AlgorithmFamily: "SHA-2", ParameterSetIdentifier: bits}))
	}
	return append(out, algorithm("HMAC-"+hash, cbom.AlgorithmProperties{Primitive: "mac", AlgorithmFamily: "HMAC"}))
}

func aes(name, primitive, bits, mode string) cbom.Component {
	return algorithm(name, cbom.AlgorithmProperties{Primitive: primitive, AlgorithmFamily: "AES", ParameterSetIdentifier: bits, Mode: mode})
}

// group is a key exchange group with its IANA name.
type group struct {
	id    tls.CurveID
	name  string
	tls13 bool // only defined for TLS 1.3
	alg   cbom.Component
}

var groups = []group{
	hybrid(tls.X25519MLKEM768, "X25519MLKEM768", "768", "other/Curve25519", 3),
	hybrid(tls.SecP256r1MLKEM768, "SecP256r1MLKEM768", "768", "nist/P-256", 3),
	hybrid(tls.SecP384r1MLKEM1024, "SecP384r1MLKEM1024", "1024", "nist/P-384", 5),
	{tls.MLKEM1024, "MLKEM1024", true, algorithm("ML-KEM-1024", cbom.AlgorithmProperties{
		Primitive: "kem", AlgorithmFamily: "ML-KEM", ParameterSetIdentifier: "1024", NistQuantumSecurityLevel: ptr(5)})},
	ecdh(tls.X25519, "x25519", "X25519", "other/Curve25519"),
	ecdh(tls.CurveP256, "secp256r1", "ECDH-P-256", "nist/P-256"),
	ecdh(tls.CurveP384, "secp384r1", "ECDH-P-384", "nist/P-384"),
	ecdh(tls.CurveP521, "secp521r1", "ECDH-P-521", "nist/P-521"),
}

func hybrid(id tls.CurveID, name, param, curve string, level int) group {
	return group{id, name, true, algorithm(name, cbom.AlgorithmProperties{
		Primitive: "kem", AlgorithmFamily: "ML-KEM", ParameterSetIdentifier: param, EllipticCurve: curve, NistQuantumSecurityLevel: &level})}
}

func ecdh(id tls.CurveID, name, alg, curve string) group {
	return group{id, name, false, algorithm(alg, cbom.AlgorithmProperties{
		Primitive: "key-agree", AlgorithmFamily: "ECDH", EllipticCurve: curve, NistQuantumSecurityLevel: ptr(0)})}
}

func groupByID(id tls.CurveID) (group, bool) {
	i := slices.IndexFunc(groups, func(g group) bool { return g.id == id })
	if i < 0 {
		return group{}, false
	}
	return groups[i], true
}

// rsaKeyTransport has the same content as the asset of scanners/jsts.
var rsaKeyTransport = algorithm("RSAES-PKCS1", cbom.AlgorithmProperties{
	Primitive: "pke", AlgorithmFamily: "RSAES-PKCS1", Padding: "pkcs1v15", NistQuantumSecurityLevel: ptr(0)})

func ptr(n int) *int { return &n }

// algorithm returns a component with a stable bom-ref and no evidence.
func algorithm(name string, p cbom.AlgorithmProperties) cbom.Component {
	c := cbom.Component{
		Type: cbom.TypeCryptoAsset, Name: name,
		CryptoProperties: &cbom.CryptoProperties{AssetType: "algorithm", AlgorithmProperties: &p},
		Properties: []cbom.Property{
			{Name: cbom.PropResolution, Value: "resolved"}, {Name: cbom.PropSource, Value: sourceTLS},
		},
	}
	ref, err := cbom.StableRef(&c)
	if err != nil { // only for content that is not JSON
		panic("tlsscan: " + err.Error())
	}
	c.BOMRef = ref
	return c
}
