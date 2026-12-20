package keyfiles

import "strings"

// Sources of the OIDs below:
//
//	[go]  crypto/x509 of Go 1.27 (x509.go, OIDs for signature algorithms, public
//	      keys and named curves)
//	[ossl] OpenSSL 3.6.2 include/openssl/obj_mac.h, read on the development
//	      machine; NIST CSOR (2.16.840.1.101.3.4), PKCS (1.2.840.113549), SEC2
//	      (1.3.132.0), X9.62 and Brainpool (1.3.36.3.3.2.8.1.1) arcs
//	[rfc] fixed by the RFC named next to the entry
//
// An OID that is not listed is reported as unresolved together with the OID.
// Composite ML-DSA/ML-KEM OIDs are deliberately absent, see
// docs/notes/ilerleme/F3-2.md.

const (
	oidRSA      = "1.2.840.113549.1.1.1"  // [go]
	oidRSAOAEP  = "1.2.840.113549.1.1.7"  // [ossl]
	oidRSAPSS   = "1.2.840.113549.1.1.10" // [go]
	oidEC       = "1.2.840.10045.2.1"     // [go]
	oidECDH     = "1.3.132.1.12"          // [rfc] 5480 id-ecDH
	oidDSA      = "1.2.840.10040.4.1"     // [go]
	oidDHPKCS3  = "1.2.840.113549.1.3.1"  // [ossl]
	oidDHX942   = "1.2.840.10046.2.1"     // [ossl]
	oidX25519   = "1.3.101.110"           // [go]
	oidX448     = "1.3.101.111"           // [ossl]
	oidEd25519  = "1.3.101.112"           // [go]
	oidEd448    = "1.3.101.113"           // [ossl]
	oidSM2Curve = "1.2.156.10197.1.301"   // [ossl]

	oidData          = "1.2.840.113549.1.7.1" // [ossl]
	oidSignedData    = "1.2.840.113549.1.7.2" // [ossl]
	oidEncryptedData = "1.2.840.113549.1.7.6" // [ossl]

	oidKeyBag      = "1.2.840.113549.1.12.10.1.1" // [ossl]
	oidShroudedBag = "1.2.840.113549.1.12.10.1.2" // [ossl]
	oidCertBag     = "1.2.840.113549.1.12.10.1.3" // [ossl]
	oidCRLBag      = "1.2.840.113549.1.12.10.1.4" // [ossl]
	oidSecretBag   = "1.2.840.113549.1.12.10.1.5" // [rfc] 7292
	oidSafeBag     = "1.2.840.113549.1.12.10.1.6" // [rfc] 7292
	oidX509Cert    = "1.2.840.113549.1.9.22.1"    // [ossl]

	oidPBKDF2 = "1.2.840.113549.1.5.12"   // [ossl]
	oidPBES2  = "1.2.840.113549.1.5.13"   // [ossl]
	oidPBMAC1 = "1.2.840.113549.1.5.14"   // [ossl]
	oidScrypt = "1.3.6.1.4.1.11591.4.11"  // [ossl]
	oidRC2CBC = "1.2.840.113549.3.2"      // [ossl]
	oidSHA1   = "1.3.14.3.2.26"           // [ossl]
	oidHMACS1 = "1.2.840.113549.2.7"      // [ossl]
	oidJKS    = "1.3.6.1.4.1.42.2.17.1.1" // JDK KeyProtector; confirmed with keytool in tests
	oidJCEKS  = "1.3.6.1.4.1.42.2.19.1"   // JDK PBEWithMD5AndTripleDES; confirmed with keytool in tests
)

// hashNames: digest OIDs. [go] SHA-256/384/512, others [ossl].
var hashNames = map[string]string{
	"1.2.840.113549.2.2":      "MD2",
	"1.2.840.113549.2.5":      "MD5",
	oidSHA1:                   "SHA-1",
	"2.16.840.1.101.3.4.2.1":  "SHA-256",
	"2.16.840.1.101.3.4.2.2":  "SHA-384",
	"2.16.840.1.101.3.4.2.3":  "SHA-512",
	"2.16.840.1.101.3.4.2.4":  "SHA-224",
	"2.16.840.1.101.3.4.2.5":  "SHA-512/224",
	"2.16.840.1.101.3.4.2.6":  "SHA-512/256",
	"2.16.840.1.101.3.4.2.7":  "SHA3-224",
	"2.16.840.1.101.3.4.2.8":  "SHA3-256",
	"2.16.840.1.101.3.4.2.9":  "SHA3-384",
	"2.16.840.1.101.3.4.2.10": "SHA3-512",
}

// hmacHashes: HMAC OIDs (PBKDF2 PRF and PBMAC1) to the hash. [ossl]
var hmacHashes = map[string]string{
	"1.2.840.113549.2.6":      "MD5",
	oidHMACS1:                 "SHA-1",
	"1.2.840.113549.2.8":      "SHA-224",
	"1.2.840.113549.2.9":      "SHA-256",
	"1.2.840.113549.2.10":     "SHA-384",
	"1.2.840.113549.2.11":     "SHA-512",
	"1.2.840.113549.2.12":     "SHA-512/224",
	"1.2.840.113549.2.13":     "SHA-512/256",
	"2.16.840.1.101.3.4.2.13": "SHA3-224",
	"2.16.840.1.101.3.4.2.14": "SHA3-256",
	"2.16.840.1.101.3.4.2.15": "SHA3-384",
	"2.16.840.1.101.3.4.2.16": "SHA3-512",
}

// Classical signature OIDs to the hash. [go] for the MD5/SHA-1/SHA-2 members
// Go implements, others [ossl].
var (
	rsaPKCS1Sigs = map[string]string{
		"1.2.840.113549.1.1.2":    "MD2",
		"1.2.840.113549.1.1.3":    "MD4",
		"1.2.840.113549.1.1.4":    "MD5",
		"1.2.840.113549.1.1.5":    "SHA-1",
		"1.3.14.3.2.29":           "SHA-1",
		"1.2.840.113549.1.1.11":   "SHA-256",
		"1.2.840.113549.1.1.12":   "SHA-384",
		"1.2.840.113549.1.1.13":   "SHA-512",
		"1.2.840.113549.1.1.14":   "SHA-224",
		"1.2.840.113549.1.1.15":   "SHA-512/224",
		"1.2.840.113549.1.1.16":   "SHA-512/256",
		"2.16.840.1.101.3.4.3.13": "SHA3-224",
		"2.16.840.1.101.3.4.3.14": "SHA3-256",
		"2.16.840.1.101.3.4.3.15": "SHA3-384",
		"2.16.840.1.101.3.4.3.16": "SHA3-512",
	}
	ecdsaSigs = map[string]string{
		"1.2.840.10045.4.1":       "SHA-1",
		"1.2.840.10045.4.3.1":     "SHA-224",
		"1.2.840.10045.4.3.2":     "SHA-256",
		"1.2.840.10045.4.3.3":     "SHA-384",
		"1.2.840.10045.4.3.4":     "SHA-512",
		"2.16.840.1.101.3.4.3.9":  "SHA3-224",
		"2.16.840.1.101.3.4.3.10": "SHA3-256",
		"2.16.840.1.101.3.4.3.11": "SHA3-384",
		"2.16.840.1.101.3.4.3.12": "SHA3-512",
	}
	dsaSigs = map[string]string{
		"1.2.840.10040.4.3":      "SHA-1",
		"2.16.840.1.101.3.4.3.1": "SHA-224",
		"2.16.840.1.101.3.4.3.2": "SHA-256",
		"2.16.840.1.101.3.4.3.3": "SHA-384",
		"2.16.840.1.101.3.4.3.4": "SHA-512",
		"2.16.840.1.101.3.4.3.5": "SHA3-224",
		"2.16.840.1.101.3.4.3.6": "SHA3-256",
		"2.16.840.1.101.3.4.3.7": "SHA3-384",
		"2.16.840.1.101.3.4.3.8": "SHA3-512",
	}
)

// Post-quantum algorithms whose OID names key and signature alike.
// NIST CSOR sigAlgs 17..46 and kems 1..3: [go] ML-DSA, others [ossl].
var pqAlgs = buildPQ()

func buildPQ() map[string]alg {
	const sig, kem = "2.16.840.1.101.3.4.3.", "2.16.840.1.101.3.4.4."
	m := map[string]alg{}
	mldsa := func(oid, param, prehash string, level int) {
		name := "ML-DSA-" + param
		if prehash != "" {
			name = "HashML-DSA-" + param + "-" + prehash
		}
		m[oid] = alg{name: name, primitive: "signature", family: "ML-DSA", param: param, level: level, hasLevel: true}
	}
	mldsa(sig+"17", "44", "", 2)
	mldsa(sig+"18", "65", "", 3)
	mldsa(sig+"19", "87", "", 5)
	mldsa(sig+"32", "44", "SHA-512", 2)
	mldsa(sig+"33", "65", "SHA-512", 3)
	mldsa(sig+"34", "87", "SHA-512", 5)

	sets := []struct {
		pure, hash, param, prehash string
	}{
		{"20", "35", "SHA2-128s", "SHA-256"}, {"21", "36", "SHA2-128f", "SHA-256"},
		{"22", "37", "SHA2-192s", "SHA-512"}, {"23", "38", "SHA2-192f", "SHA-512"},
		{"24", "39", "SHA2-256s", "SHA-512"}, {"25", "40", "SHA2-256f", "SHA-512"},
		{"26", "41", "SHAKE-128s", "SHAKE128"}, {"27", "42", "SHAKE-128f", "SHAKE128"},
		{"28", "43", "SHAKE-192s", "SHAKE256"}, {"29", "44", "SHAKE-192f", "SHAKE256"},
		{"30", "45", "SHAKE-256s", "SHAKE256"}, {"31", "46", "SHAKE-256f", "SHAKE256"},
	}
	for _, s := range sets {
		level := 5
		switch {
		case strings.Contains(s.param, "-128"):
			level = 1
		case strings.Contains(s.param, "-192"):
			level = 3
		}
		a := alg{name: "SLH-DSA-" + s.param, primitive: "signature", family: "SLH-DSA", param: s.param, level: level, hasLevel: true}
		m[sig+s.pure] = a
		a.name = "HashSLH-DSA-" + s.param + "-" + s.prehash
		m[sig+s.hash] = a
	}
	for i, param := range []string{"512", "768", "1024"} {
		level := 1 + 2*i
		m[kem+string(rune('1'+i))] = alg{name: "ML-KEM-" + param, primitive: "kem", family: "ML-KEM", param: param, level: level, hasLevel: true}
	}
	// [rfc] 8708 id-alg-hss-lms-hashsig. The parameter set is inside the key
	// and is not read; no security level is claimed.
	m["1.2.840.113549.1.9.16.3.17"] = alg{name: "HSS-LMS", primitive: "signature", family: "LMS"}
	return m
}

// curve is a named elliptic curve.
type curve struct {
	id   string // name segment (ECDSA-<id>)
	enum string // CycloneDX ellipticCurve
	bits int    // field size
}

// curves: [go] P-224, P-256, P-384, P-521; others [ossl].
var curves = map[string]curve{
	"1.2.840.10045.3.1.1": {"P-192", "nist/P-192", 192},
	"1.3.132.0.33":        {"P-224", "nist/P-224", 224},
	"1.2.840.10045.3.1.7": {"P-256", "nist/P-256", 256},
	"1.3.132.0.34":        {"P-384", "nist/P-384", 384},
	"1.3.132.0.35":        {"P-521", "nist/P-521", 521},

	"1.2.840.10045.3.1.2": {"prime192v2", "x962/prime192v2", 192},
	"1.2.840.10045.3.1.3": {"prime192v3", "x962/prime192v3", 192},
	"1.2.840.10045.3.1.4": {"prime239v1", "x962/prime239v1", 239},
	"1.2.840.10045.3.1.5": {"prime239v2", "x962/prime239v2", 239},
	"1.2.840.10045.3.1.6": {"prime239v3", "x962/prime239v3", 239},

	"1.3.132.0.6":  {"secp112r1", "secg/secp112r1", 112},
	"1.3.132.0.7":  {"secp112r2", "secg/secp112r2", 112},
	"1.3.132.0.28": {"secp128r1", "secg/secp128r1", 128},
	"1.3.132.0.29": {"secp128r2", "secg/secp128r2", 128},
	"1.3.132.0.9":  {"secp160k1", "secg/secp160k1", 160},
	"1.3.132.0.8":  {"secp160r1", "secg/secp160r1", 160},
	"1.3.132.0.30": {"secp160r2", "secg/secp160r2", 160},
	"1.3.132.0.31": {"secp192k1", "secg/secp192k1", 192},
	"1.3.132.0.32": {"secp224k1", "secg/secp224k1", 224},
	"1.3.132.0.10": {"secp256k1", "secg/secp256k1", 256},

	"1.3.132.0.4":  {"sect113r1", "secg/sect113r1", 113},
	"1.3.132.0.5":  {"sect113r2", "secg/sect113r2", 113},
	"1.3.132.0.22": {"sect131r1", "secg/sect131r1", 131},
	"1.3.132.0.23": {"sect131r2", "secg/sect131r2", 131},
	"1.3.132.0.2":  {"sect163r1", "secg/sect163r1", 163},
	"1.3.132.0.24": {"sect193r1", "secg/sect193r1", 193},
	"1.3.132.0.25": {"sect193r2", "secg/sect193r2", 193},
	"1.3.132.0.3":  {"sect239k1", "secg/sect239k1", 239},
	"1.3.132.0.1":  {"K-163", "nist/K-163", 163},
	"1.3.132.0.15": {"B-163", "nist/B-163", 163},
	"1.3.132.0.26": {"K-233", "nist/K-233", 233},
	"1.3.132.0.27": {"B-233", "nist/B-233", 233},
	"1.3.132.0.16": {"K-283", "nist/K-283", 283},
	"1.3.132.0.17": {"B-283", "nist/B-283", 283},
	"1.3.132.0.36": {"K-409", "nist/K-409", 409},
	"1.3.132.0.37": {"B-409", "nist/B-409", 409},
	"1.3.132.0.38": {"K-571", "nist/K-571", 571},
	"1.3.132.0.39": {"B-571", "nist/B-571", 571},

	"1.3.36.3.3.2.8.1.1.1":  {"brainpoolP160r1", "brainpool/brainpoolP160r1", 160},
	"1.3.36.3.3.2.8.1.1.2":  {"brainpoolP160t1", "brainpool/brainpoolP160t1", 160},
	"1.3.36.3.3.2.8.1.1.3":  {"brainpoolP192r1", "brainpool/brainpoolP192r1", 192},
	"1.3.36.3.3.2.8.1.1.4":  {"brainpoolP192t1", "brainpool/brainpoolP192t1", 192},
	"1.3.36.3.3.2.8.1.1.5":  {"brainpoolP224r1", "brainpool/brainpoolP224r1", 224},
	"1.3.36.3.3.2.8.1.1.6":  {"brainpoolP224t1", "brainpool/brainpoolP224t1", 224},
	"1.3.36.3.3.2.8.1.1.7":  {"brainpoolP256r1", "brainpool/brainpoolP256r1", 256},
	"1.3.36.3.3.2.8.1.1.8":  {"brainpoolP256t1", "brainpool/brainpoolP256t1", 256},
	"1.3.36.3.3.2.8.1.1.9":  {"brainpoolP320r1", "brainpool/brainpoolP320r1", 320},
	"1.3.36.3.3.2.8.1.1.10": {"brainpoolP320t1", "brainpool/brainpoolP320t1", 320},
	"1.3.36.3.3.2.8.1.1.11": {"brainpoolP384r1", "brainpool/brainpoolP384r1", 384},
	"1.3.36.3.3.2.8.1.1.12": {"brainpoolP384t1", "brainpool/brainpoolP384t1", 384},
	"1.3.36.3.3.2.8.1.1.13": {"brainpoolP512r1", "brainpool/brainpoolP512r1", 512},
	"1.3.36.3.3.2.8.1.1.14": {"brainpoolP512t1", "brainpool/brainpoolP512t1", 512},

	oidSM2Curve: {"SM2", "oscaa/SM2", 256},
}

// cipherNames: content encryption OIDs to the name understood by cipherAlg. [ossl]
var cipherNames = map[string]string{
	"2.16.840.1.101.3.4.1.1":    "AES-128-ECB",
	"2.16.840.1.101.3.4.1.2":    "AES-128-CBC",
	"2.16.840.1.101.3.4.1.3":    "AES-128-OFB",
	"2.16.840.1.101.3.4.1.4":    "AES-128-CFB",
	"2.16.840.1.101.3.4.1.6":    "AES-128-GCM",
	"2.16.840.1.101.3.4.1.7":    "AES-128-CCM",
	"2.16.840.1.101.3.4.1.21":   "AES-192-ECB",
	"2.16.840.1.101.3.4.1.22":   "AES-192-CBC",
	"2.16.840.1.101.3.4.1.23":   "AES-192-OFB",
	"2.16.840.1.101.3.4.1.24":   "AES-192-CFB",
	"2.16.840.1.101.3.4.1.26":   "AES-192-GCM",
	"2.16.840.1.101.3.4.1.27":   "AES-192-CCM",
	"2.16.840.1.101.3.4.1.41":   "AES-256-ECB",
	"2.16.840.1.101.3.4.1.42":   "AES-256-CBC",
	"2.16.840.1.101.3.4.1.43":   "AES-256-OFB",
	"2.16.840.1.101.3.4.1.44":   "AES-256-CFB",
	"2.16.840.1.101.3.4.1.46":   "AES-256-GCM",
	"2.16.840.1.101.3.4.1.47":   "AES-256-CCM",
	"1.2.840.113549.3.7":        "DES-EDE3-CBC",
	"1.3.14.3.2.7":              "DES-CBC",
	oidRC2CBC:                   "RC2-CBC",
	"1.2.392.200011.61.1.1.1.2": "CAMELLIA-128-CBC",
	"1.2.392.200011.61.1.1.1.3": "CAMELLIA-192-CBC",
	"1.2.392.200011.61.1.1.1.4": "CAMELLIA-256-CBC",
	"1.2.410.200046.1.1.2":      "ARIA-128-CBC",
	"1.2.410.200046.1.1.7":      "ARIA-192-CBC",
	"1.2.410.200046.1.1.12":     "ARIA-256-CBC",
	"1.2.410.200004.1.4":        "SEED-CBC",
}

// pbeSchemes: password based schemes that fix cipher and KDF in one OID. [ossl]
var pbeSchemes = map[string]struct{ cipher, kdf string }{
	"1.2.840.113549.1.5.1":    {"DES-CBC", "PBKDF1-MD2"},
	"1.2.840.113549.1.5.3":    {"DES-CBC", "PBKDF1-MD5"},
	"1.2.840.113549.1.5.4":    {"RC2-64-CBC", "PBKDF1-MD2"},
	"1.2.840.113549.1.5.6":    {"RC2-64-CBC", "PBKDF1-MD5"},
	"1.2.840.113549.1.5.10":   {"DES-CBC", "PBKDF1-SHA-1"},
	"1.2.840.113549.1.5.11":   {"RC2-64-CBC", "PBKDF1-SHA-1"},
	"1.2.840.113549.1.12.1.1": {"RC4", "PKCS12-KDF-SHA-1"}, // 128 bit
	"1.2.840.113549.1.12.1.2": {"RC4", "PKCS12-KDF-SHA-1"}, // 40 bit
	"1.2.840.113549.1.12.1.3": {"DES-EDE3-CBC", "PKCS12-KDF-SHA-1"},
	"1.2.840.113549.1.12.1.4": {"DES-EDE-CBC", "PKCS12-KDF-SHA-1"},
	"1.2.840.113549.1.12.1.5": {"RC2-128-CBC", "PKCS12-KDF-SHA-1"},
	"1.2.840.113549.1.12.1.6": {"RC2-40-CBC", "PKCS12-KDF-SHA-1"},
	oidJKS:                    {"JKS-KeyProtector", ""},
	oidJCEKS:                  {"DES-EDE3-CBC", "JCEKS-PBE-MD5"},
}

// rc4KeyBits is reported in the occurrence, because RC4 is one asset whatever
// its key size.
var rc4KeyBits = map[string]string{
	"1.2.840.113549.1.12.1.1": "128",
	"1.2.840.113549.1.12.1.2": "40",
}
