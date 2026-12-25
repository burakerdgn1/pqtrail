package importer

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"pqtrail/internal/cbom"
)

// facts is what a name, an OID or the algorithmProperties say about an
// algorithm. Empty fields are not stated. Facts from all places are unified;
// a contradiction means that the asset is left as it is.
type facts struct {
	kind  string
	bits  string // AES key, RSA/DH/DSA modulus, ML-KEM/ML-DSA/SLH-DSA parameter set
	mode  string // lower case
	hash  string // canonical hash name
	curve string // canonical curve id
}

const hashRe = `(MD5|SHA-?1|SHA-?3-(?:224|256|384|512)|SHA-?(?:2-)?512/(?:224|256)|SHA-?(?:2-)?(?:224|256|384|512))`

const curveRe = `((?:NIST-?)?P-?(?:192|224|256|384|521)|SEC[PT][0-9]{3}[RK]1|PRIME(?:192|256)V1|BRAINPOOLP[0-9]{3}[RT]1)`

// nameRule maps a whole name, upper-cased and with "_" read as "-". The
// groups fill the named fields of facts.
type nameRule struct {
	re     *regexp.Regexp
	kind   string
	fields string // one letter per group: b, m, h, c
}

func rule(kind, fields, re string) nameRule {
	return nameRule{regexp.MustCompile(`^(?:` + re + `)$`), kind, fields}
}

// nameRules lists only spellings that fix the algorithm. Left out on purpose,
// among others: DESede and TripleDES (two or three keys), ECDHE, Kyber and
// Dilithium (not ML-KEM and ML-DSA), PRNG, EC, bare SHA-2 and SHA-3.
var nameRules = []nameRule{
	rule("hash", "h", hashRe),
	rule("hmac", "h", `HMAC(?:-?`+hashRe+`)?`),
	rule("aes", "bm", `AES(?:-?(128|192|256))?(?:-(ECB|CBC|CTR|GCM|CCM|CFB|OFB))?`),
	rule("aes", "m", `AES/(ECB|CBC|CTR|GCM|CCM|CFB|OFB)/(?:NOPADDING|PKCS5PADDING|PKCS7PADDING)`),
	rule("des3", "m", `(?:3DES|DES-EDE3)(?:-(ECB|CBC|CFB|OFB))?`),
	rule("des", "m", `DES-(ECB|CBC)`),
	rule("rc4", "", `RC4|ARCFOUR`),
	rule("chachapoly", "", `CHACHA20-?POLY1305`),
	rule("xsalsapoly", "", `XSALSA20-?POLY1305`),
	rule("rsa", "b", `RSA(?:-?([1-9][0-9]{2,4}))?`),
	rule("rsaoaep", "", `(?:RSA|RSAES)-OAEP`),
	rule("rsapkcs1", "h", `RSASSA-PKCS1(?:-V1[-.]5)?(?:-`+hashRe+`)?`),
	rule("rsapkcs1", "h", hashRe+`-?WITH-?RSA(?:ENCRYPTION)?`),
	rule("rsapkcs1", "h", `RSA-`+hashRe),
	rule("rsapss", "h", `(?:RSA|RSASSA)-PSS(?:-`+hashRe+`)?`),
	rule("rsapss", "b", `(?:RSA|RSASSA)-PSS-([1-9][0-9]{2,4})`),
	rule("ecdsa", "c", `ECDSA(?:-`+curveRe+`)?`),
	rule("ecdsa", "h", `ECDSA-`+hashRe),
	rule("ecdsa", "h", hashRe+`-?WITH-?ECDSA`),
	rule("ecdh", "c", `ECDH(?:-`+curveRe+`)?`),
	rule("eddsa", "", `EDDSA`),
	rule("ed25519", "", `ED25519`),
	rule("ed448", "", `ED448`),
	rule("x25519", "", `X25519`),
	rule("x448", "", `X448`),
	rule("pbkdf2", "h", `PBKDF2(?:-?(?:WITH)?-?HMAC-?`+hashRe+`)?`),
	rule("hkdf", "h", `HKDF(?:-`+hashRe+`)?`),
	rule("scrypt", "", `SCRYPT`),
	rule("bcrypt", "", `BCRYPT`),
	rule("dh", "b", `(?:DH|FFDH)(?:-([1-9][0-9]{2,4}))?`),
	rule("dsa", "b", `DSA(?:-([1-9][0-9]{2,4}))?`),
	rule("dsa", "h", `DSA-`+hashRe),
	rule("dsa", "h", hashRe+`-?WITH-?DSA`),
	rule("mlkem", "b", `ML-?KEM(?:-?(512|768|1024))?`),
	rule("mldsa", "b", `ML-?DSA(?:-?(44|65|87))?`),
	rule("slhdsa", "b", `SLH-?DSA(?:-((?:SHA2|SHAKE)-(?:128|192|256)[SF]))?`),
	rule("csprng", "", `CSPRNG`),
}

// jwaNames are the JWS algorithm names with the mapping of docs/plan/F1.md.
var jwaNames = map[string]facts{
	"HS256": {kind: "hmac", hash: "SHA-256"}, "HS384": {kind: "hmac", hash: "SHA-384"}, "HS512": {kind: "hmac", hash: "SHA-512"},
	"RS256": {kind: "rsapkcs1", hash: "SHA-256"}, "RS384": {kind: "rsapkcs1", hash: "SHA-384"}, "RS512": {kind: "rsapkcs1", hash: "SHA-512"},
	"PS256": {kind: "rsapss", hash: "SHA-256"}, "PS384": {kind: "rsapss", hash: "SHA-384"}, "PS512": {kind: "rsapss", hash: "SHA-512"},
	"ES256": {kind: "ecdsa", curve: "P-256"}, "ES384": {kind: "ecdsa", curve: "P-384"}, "ES512": {kind: "ecdsa", curve: "P-521"},
	"ES256K": {kind: "ecdsa", curve: "secp256k1"},
}

const maxNameLen = 64 // longer than any recognised name

func parseName(name string) (facts, bool) {
	if len(name) > maxNameLen {
		return facts{}, false
	}
	u := strings.ReplaceAll(strings.ToUpper(name), "_", "-")
	if f, ok := jwaNames[u]; ok {
		return f, true
	}
	for _, r := range nameRules {
		m := r.re.FindStringSubmatch(u)
		if m == nil {
			continue
		}
		f := facts{kind: r.kind}
		for i, g := range m[1:] {
			if g == "" {
				continue
			}
			switch r.fields[i] {
			case 'b':
				f.bits = g
			case 'm':
				f.mode = strings.ToLower(g)
			case 'h':
				f.hash = canonHash(g)
			case 'c':
				var ok bool
				if f.curve, ok = canonCurve(g); !ok {
					return facts{}, false
				}
			}
		}
		if f.kind == "slhdsa" && f.bits != "" { // SHA2-128S -> SHA2-128s
			f.bits = f.bits[:len(f.bits)-1] + strings.ToLower(f.bits[len(f.bits)-1:])
		}
		return f, true
	}
	return facts{}, false
}

// canonHash spells a name matched by hashRe canonically.
func canonHash(u string) string {
	if u == "MD5" {
		return u
	}
	d := strings.TrimPrefix(strings.TrimPrefix(u, "SHA"), "-")
	if r, ok := strings.CutPrefix(d, "3-"); ok {
		return "SHA3-" + r
	}
	return "SHA-" + strings.TrimPrefix(d, "2-")
}

// Curves by canonical id with the CycloneDX ellipticCurve value.
var curveEnum = map[string]string{
	"P-192": "nist/P-192", "P-224": "nist/P-224", "P-256": "nist/P-256", "P-384": "nist/P-384", "P-521": "nist/P-521",
	"secp256k1": "secg/secp256k1",
	"Ed25519":   "other/Ed25519", "Ed448": "other/Ed448", "Curve25519": "other/Curve25519", "Curve448": "other/Curve448",
}

var curveAlias = map[string]string{
	"prime192v1": "P-192", "secp192r1": "P-192", "p192": "P-192",
	"secp224r1": "P-224", "p224": "P-224",
	"prime256v1": "P-256", "secp256r1": "P-256", "p256": "P-256",
	"secp384r1": "P-384", "p384": "P-384", "secp521r1": "P-521", "p521": "P-521",
	"secp256k1": "secp256k1",
	"ed25519":   "Ed25519", "ed448": "Ed448",
	"x25519": "Curve25519", "curve25519": "Curve25519", "x448": "Curve448", "curve448": "Curve448",
}

func init() {
	for _, n := range []string{"160", "192", "224", "256", "320", "384", "512"} {
		for _, s := range []string{"r1", "t1"} {
			id := "brainpoolP" + n + s
			curveEnum[id] = "brainpool/" + id
			curveAlias["brainpoolp"+n+s] = id
		}
	}
}

// canonCurve maps the spellings of a curve, with or without the registry
// prefix of the CycloneDX enum, to its canonical id.
func canonCurve(s string) (string, bool) {
	if len(s) > maxNameLen {
		return "", false
	}
	k := strings.ToLower(s)
	if i := strings.IndexByte(k, '/'); i >= 0 {
		if !slices.Contains([]string{"nist", "secg", "x962", "brainpool", "other"}, k[:i]) {
			return "", false
		}
		k = k[i+1:]
	}
	k = strings.NewReplacer("-", "", "_", "").Replace(k)
	k = strings.TrimPrefix(k, "nist")
	id, ok := curveAlias[k]
	return id, ok
}

// unify adds the facts of b to a. It fails if they contradict each other.
func (a *facts) unify(b facts) error {
	for _, f := range []struct {
		what string
		a    *string
		b    string
	}{{"algorithm", &a.kind, b.kind}, {"parameter", &a.bits, b.bits}, {"mode", &a.mode, b.mode}, {"hash", &a.hash, b.hash}, {"curve", &a.curve, b.curve}} {
		switch {
		case f.b == "" || f.b == *f.a:
		case *f.a == "":
			*f.a = f.b
		default:
			return fmt.Errorf("contradictory %s: %s and %s", f.what, *f.a, f.b)
		}
	}
	return nil
}

// canon is an algorithm in the form of corpus/jsts/CONVENTIONS.md section 4.
type canon struct {
	name       string
	primitives []string // the canonical one first, then others that do not contradict it
	props      cbom.AlgorithmProperties
	keySize    string
}

var hashFamilies = map[string]string{"MD5": "MD5", "SHA-1": "SHA-1"}

var digestBits = map[string]string{"MD5": "128", "SHA-1": "160"}

// render builds the canonical form. It fails if the facts are incomplete or
// if no canonical name can hold them all: dropping one could hide a weakness.
func (f facts) render() (canon, error) {
	zero := 0
	allowed := map[string]string{ // facts each kind can hold
		"hash": "h", "hmac": "h", "aes": "bm", "des3": "m", "des": "m", "rsa": "b", "rsaoaep": "b", "rsapkcs1": "h",
		"rsapss": "bh", "ecdsa": "ch", "ecdh": "c", "pbkdf2": "h", "hkdf": "h", "dh": "b", "dsa": "bh",
		"mlkem": "b", "mldsa": "b", "slhdsa": "b", "ed25519": "c", "ed448": "c", "x25519": "c", "x448": "c",
	}[f.kind]
	n := 0
	for letter, v := range map[string]string{"b": f.bits, "m": f.mode, "h": f.hash, "c": f.curve} {
		if v == "" {
			continue
		}
		if !strings.Contains(allowed, letter) {
			return canon{}, fmt.Errorf("the canonical name has no place for %q", v)
		}
		n++
	}
	if n > 1 && f.kind != "aes" {
		return canon{}, fmt.Errorf("no canonical name holds all of %q", strings.Join(slices.DeleteFunc([]string{f.bits, f.hash, f.curve}, func(s string) bool { return s == "" }), ", "))
	}
	seg := func(base string, parts ...string) string {
		for _, p := range parts {
			if p != "" {
				base += "-" + p
			}
		}
		return base
	}
	classical := func(name, primitive, family string) canon {
		return canon{name: name, primitives: []string{primitive}, props: cbom.AlgorithmProperties{AlgorithmFamily: family, NistQuantumSecurityLevel: &zero}}
	}
	plain := func(name, primitive, family string) canon {
		return canon{name: name, primitives: []string{primitive}, props: cbom.AlgorithmProperties{AlgorithmFamily: family}}
	}
	sized := func(c canon, keySize bool) canon {
		c.props.ParameterSetIdentifier = f.bits
		if keySize {
			c.keySize = f.bits
		}
		return c
	}
	okp := func(name, primitive, family, curve string) (canon, error) {
		if f.curve != "" && f.curve != curve {
			return canon{}, fmt.Errorf("contradictory curve: %s and %s", name, f.curve)
		}
		c := classical(name, primitive, family)
		c.props.EllipticCurve = curveEnum[curve]
		return c, nil
	}
	switch f.kind {
	case "hash":
		c := plain(f.hash, "hash", hashFamilies[f.hash])
		if d, ok := strings.CutPrefix(f.hash, "SHA3-"); ok {
			c.props.AlgorithmFamily, c.props.ParameterSetIdentifier = "SHA-3", d
		} else if c.props.AlgorithmFamily == "" { // SHA-256, SHA-512/256
			c.props.AlgorithmFamily = "SHA-2"
			c.props.ParameterSetIdentifier = f.hash[strings.LastIndexAny(f.hash, "-/")+1:]
		}
		return c, nil
	case "hmac":
		return plain(seg("HMAC", f.hash), "mac", "HMAC"), nil
	case "aes":
		c := sized(plain(seg("AES", f.bits, strings.ToUpper(f.mode)), "block-cipher", "AES"), false)
		if f.mode == "gcm" || f.mode == "ccm" {
			c.primitives = []string{"ae", "block-cipher"}
		}
		c.props.Mode = f.mode
		return c, nil
	case "des3", "des":
		if f.mode == "" {
			return canon{}, fmt.Errorf("mode of operation not stated")
		}
		base, family := "DES-EDE3", "3DES"
		if f.kind == "des" {
			base, family = "DES", "DES"
		}
		c := plain(seg(base, strings.ToUpper(f.mode)), "block-cipher", family)
		c.props.Mode = f.mode
		return c, nil
	case "rc4":
		return plain("RC4", "stream-cipher", "RC4"), nil
	case "chachapoly":
		return plain("ChaCha20-Poly1305", "ae", "ChaCha20"), nil
	case "xsalsapoly":
		return plain("XSalsa20-Poly1305", "ae", "Salsa20"), nil
	case "rsa":
		return sized(classical(seg("RSA", f.bits), "pke", ""), true), nil
	case "rsaoaep":
		c := sized(classical("RSA-OAEP", "pke", "RSAES-OAEP"), true)
		if f.bits != "" {
			c.name = "RSA-" + f.bits
		}
		c.props.Padding = "oaep"
		return c, nil
	case "rsapkcs1":
		c := classical(seg("RSASSA-PKCS1", f.hash), "signature", "RSASSA-PKCS1")
		c.props.Padding = "pkcs1v15"
		return c, nil
	case "rsapss":
		return sized(classical(seg("RSA-PSS", f.bits, f.hash), "signature", "RSASSA-PSS"), true), nil
	case "ecdsa", "ecdh":
		if strings.HasPrefix(f.curve, "Ed") || strings.HasPrefix(f.curve, "Curve") {
			return canon{}, fmt.Errorf("curve %s does not belong to this algorithm name", f.curve)
		}
		c := classical(seg("ECDSA", f.curve, f.hash), "signature", "ECDSA")
		if f.kind == "ecdh" {
			c = classical(seg("ECDH", f.curve), "key-agree", "ECDH")
		}
		c.props.EllipticCurve = curveEnum[f.curve]
		return c, nil
	case "ed25519":
		return okp("Ed25519", "signature", "EdDSA", "Ed25519")
	case "ed448":
		return okp("Ed448", "signature", "EdDSA", "Ed448")
	case "x25519":
		return okp("X25519", "key-agree", "ECDH", "Curve25519")
	case "x448":
		return okp("X448", "key-agree", "ECDH", "Curve448")
	case "pbkdf2":
		if f.hash == "" {
			return plain("PBKDF2", "kdf", "PBKDF2"), nil
		}
		return plain("PBKDF2-HMAC-"+f.hash, "kdf", "PBKDF2"), nil
	case "hkdf":
		return plain(seg("HKDF", f.hash), "kdf", "HKDF"), nil
	case "scrypt":
		return plain("scrypt", "kdf", ""), nil
	case "bcrypt":
		return plain("bcrypt", "kdf", "bcrypt"), nil
	case "dh":
		return sized(classical(seg("DH", f.bits), "key-agree", "FFDH"), true), nil
	case "dsa":
		return sized(classical(seg("DSA", f.bits, f.hash), "signature", "DSA"), true), nil
	case "mlkem", "mldsa", "slhdsa":
		family := map[string]string{"mlkem": "ML-KEM", "mldsa": "ML-DSA", "slhdsa": "SLH-DSA"}[f.kind]
		primitive := "signature"
		if f.kind == "mlkem" {
			primitive = "kem"
		}
		c := sized(plain(seg(family, f.bits), primitive, family), false)
		if f.bits != "" {
			l, ok := pqLevel(f.bits)
			if !ok {
				return canon{}, fmt.Errorf("unknown parameter set %q", f.bits)
			}
			c.props.NistQuantumSecurityLevel = &l
		}
		return c, nil
	case "csprng":
		return plain("CSPRNG", "drbg", ""), nil
	}
	return canon{}, fmt.Errorf("no canonical form")
}

func pqLevel(param string) (int, bool) {
	switch param {
	case "512":
		return 1, true
	case "44":
		return 2, true
	case "768", "65":
		return 3, true
	case "1024", "87":
		return 5, true
	}
	for s, l := range map[string]int{"-128": 1, "-192": 3, "-256": 5} {
		if strings.Contains(param, s) {
			return l, true
		}
	}
	return 0, false
}

// propFacts reads algorithmProperties. Values that the canonical form does not
// hold are returned in moved, to be kept as properties.
func propFacts(f *facts, a *cbom.AlgorithmProperties) (moved map[string]string, err error) {
	moved = map[string]string{}
	for _, raw := range []string{a.Curve, a.EllipticCurve} {
		if raw == "" {
			continue
		}
		id, ok := canonCurve(raw)
		if !ok {
			return nil, fmt.Errorf("unknown curve %q", raw)
		}
		if err := f.unify(facts{curve: id}); err != nil {
			return nil, err
		}
	}
	if f.kind == "eddsa" {
		switch f.curve {
		case "Ed25519":
			f.kind = "ed25519"
		case "Ed448":
			f.kind = "ed448"
		default:
			return nil, fmt.Errorf("curve of EdDSA not stated")
		}
	}
	switch a.Mode {
	case "":
	case "unknown":
		moved["mode"] = a.Mode
	default:
		if err := f.unify(facts{mode: a.Mode}); err != nil {
			return nil, err
		}
	}
	switch p := a.Padding; {
	case p == "":
	case p == "oaep" && f.kind == "rsa":
		f.kind = "rsaoaep"
	case p == "oaep" && f.kind == "rsaoaep", p == "pkcs1v15" && f.kind == "rsapkcs1":
	case p == "unknown", p == "other" && f.kind == "rsapss", f.kind == "aes" || f.kind == "des3" || f.kind == "des":
		moved["padding"] = p
	default:
		return nil, fmt.Errorf("padding %s does not belong to this algorithm name", p)
	}
	if a.AlgorithmFamily == "RSAES-OAEP" && f.kind == "rsa" {
		f.kind = "rsaoaep"
	}
	p := a.ParameterSetIdentifier
	switch f.kind {
	case "":
		return moved, nil
	case "hash":
		want := digestBits[f.hash]
		if want == "" {
			want = f.hash[strings.LastIndexAny(f.hash, "-/")+1:]
		}
		long := "" // SHA-512/256 is also given as 512/256
		if strings.HasPrefix(f.hash, "SHA-512/") {
			long = strings.TrimPrefix(f.hash, "SHA-")
		}
		if p != "" && p != want && p != long {
			return nil, fmt.Errorf("contradictory parameter: %s and %s", f.hash, p)
		}
	case "chachapoly":
		if p == "256" { // the only key size
			moved["parameterSetIdentifier"] = p
			p = ""
		}
		fallthrough
	default:
		if err := f.unify(facts{bits: p}); err != nil {
			return nil, err
		}
	}
	return moved, nil
}

var (
	modulusRe = regexp.MustCompile(`^[1-9][0-9]{2,4}$`)
	aesBits   = []string{"", "128", "192", "256"}
)

// propCdxgenPrimitive is where cdxgen writes what an algorithm is used for. It
// has one component per algorithm name and one such property per use, and
// names an HMAC after its digest: crypto.createHmac("sha256") becomes
// "sha-256" with the digest's OID and the value "hmac"; createHash gives
// "hash" (cdxgen 12.9.3, lib/helpers/cbomutils.js
// mergeAlgorithmComponentUsage, lib/helpers/analyzer.js).
const propCdxgenPrimitive = "cdx:crypto:primitive"

func cdxgenPrimitives(props []cbom.Property) []string {
	var out []string
	for _, p := range props {
		if p.Name == propCdxgenPrimitive && !slices.Contains(out, p.Value) {
			out = append(out, p.Value)
		}
	}
	return out
}

// canonicalAlgorithm returns the canonical form of an imported algorithm, or
// an error that says why the mapping is not certain. cdxgen holds the values
// of propCdxgenPrimitive.
func canonicalAlgorithm(name string, cp *cbom.CryptoProperties, cdxgen []string) (canon, map[string]string, error) {
	f, ok := parseName(name)
	if !ok {
		return canon{}, nil, fmt.Errorf("name not recognised")
	}
	if f.kind == "hash" && len(cdxgen) == 1 && cdxgen[0] == "hmac" {
		// The OID is the digest's too, so it is compared before the change.
		if o, ok := oidFacts[cp.OID]; cp.OID != "" && (!ok || o.kind != "hash" || o.hash != f.hash) {
			return canon{}, nil, fmt.Errorf("OID %s does not belong to the digest %s", cp.OID, f.hash)
		}
		f.kind = "hmac"
		if cp.OID != "" {
			rest := *cp
			rest.OID = ""
			c, moved, err := canonicalFacts(f, &rest)
			if err != nil {
				return canon{}, nil, err
			}
			moved["oid"] = cp.OID
			return c, moved, nil
		}
	}
	return canonicalFacts(f, cp)
}

// canonicalFacts is canonicalAlgorithm for a name that is already understood.
func canonicalFacts(f facts, cp *cbom.CryptoProperties) (canon, map[string]string, error) {
	if cp.OID != "" {
		o, ok := oidFacts[cp.OID]
		if !ok {
			return canon{}, nil, fmt.Errorf("OID %s is not known, so it cannot be compared with the name", cp.OID)
		}
		if o.kind == "ec" { // id-ecPublicKey serves both
			if f.kind != "ecdsa" && f.kind != "ecdh" {
				return canon{}, nil, fmt.Errorf("contradictory algorithm: %s and the OID of an EC key", f.kind)
			}
			o.kind = ""
		}
		if err := f.unify(o); err != nil {
			return canon{}, nil, err
		}
	}
	if cp.RelatedCryptoMaterialProperties != nil || len(cp.Extra) > 0 {
		return canon{}, nil, fmt.Errorf("algorithm has properties of another asset type")
	}
	a := cp.AlgorithmProperties
	if a == nil {
		a = &cbom.AlgorithmProperties{}
	}
	moved, err := propFacts(&f, a)
	if err != nil {
		return canon{}, nil, err
	}
	switch f.kind {
	case "aes":
		if !slices.Contains(aesBits, f.bits) {
			return canon{}, nil, fmt.Errorf("%q is no AES key size", f.bits)
		}
		if !slices.Contains([]string{"", "ecb", "cbc", "ctr", "gcm", "ccm", "cfb", "ofb"}, f.mode) {
			return canon{}, nil, fmt.Errorf("mode %q has no canonical name", f.mode)
		}
	case "des", "des3":
		if !slices.Contains([]string{"", "ecb", "cbc", "cfb", "ofb"}, f.mode) {
			return canon{}, nil, fmt.Errorf("mode %q has no canonical name", f.mode)
		}
	case "rsa", "rsaoaep", "rsapss", "dh", "dsa":
		if f.bits != "" && !modulusRe.MatchString(f.bits) {
			return canon{}, nil, fmt.Errorf("%q is no modulus size", f.bits)
		}
	case "mlkem", "mldsa", "slhdsa":
		if f.bits != "" {
			if n, ok := parseName(map[string]string{"mlkem": "ML-KEM-", "mldsa": "ML-DSA-", "slhdsa": "SLH-DSA-"}[f.kind] + f.bits); !ok || n != f {
				return canon{}, nil, fmt.Errorf("unknown parameter set %q", f.bits)
			}
		}
	}
	c, err := f.render()
	if err != nil {
		return canon{}, nil, err
	}
	switch a.Primitive {
	case "", c.primitives[0]:
	case "unknown":
	default:
		if !slices.Contains(c.primitives, a.Primitive) {
			return canon{}, nil, fmt.Errorf("primitive %s does not belong to %s", a.Primitive, c.name)
		}
		moved["primitive"] = a.Primitive
	}
	c.props.Primitive = c.primitives[0]
	if a.AlgorithmFamily != "" && a.AlgorithmFamily != c.props.AlgorithmFamily {
		return canon{}, nil, fmt.Errorf("algorithmFamily %s does not belong to %s", a.AlgorithmFamily, c.name)
	}
	if l := a.NistQuantumSecurityLevel; l != nil {
		switch w := c.props.NistQuantumSecurityLevel; {
		case w == nil:
			moved["nistQuantumSecurityLevel"] = strconv.Itoa(*l)
		case *w != *l:
			return canon{}, nil, fmt.Errorf("nistQuantumSecurityLevel %d does not belong to %s", *l, c.name)
		}
	}
	if l := a.ClassicalSecurityLevel; l != nil {
		moved["classicalSecurityLevel"] = strconv.Itoa(*l)
	}
	for k, v := range a.Extra { // cryptoFunctions, executionEnvironment, ...
		moved[k] = strings.Trim(string(v), `"`)
	}
	if cp.OID != "" {
		moved["oid"] = cp.OID
	}
	return c, moved, nil
}

// oidFacts: the OIDs of internal/discover/keyfiles/oids.go (sources there)
// that belong to a canonical name.
var oidFacts = map[string]facts{
	"1.2.840.113549.2.5": {kind: "hash", hash: "MD5"},
	"1.3.14.3.2.26":      {kind: "hash", hash: "SHA-1"},
	// Novell's arc. cdxgen 12.9.3 writes it for SHA-1 (data/crypto-oid.json,
	// "sha-1", "Novell digest algorithm").
	"2.16.840.1.113719.1.2.8.82": {kind: "hash", hash: "SHA-1"},
	"2.16.840.1.101.3.4.2.1":     {kind: "hash", hash: "SHA-256"},
	"2.16.840.1.101.3.4.2.2":     {kind: "hash", hash: "SHA-384"},
	"2.16.840.1.101.3.4.2.3":     {kind: "hash", hash: "SHA-512"},
	"2.16.840.1.101.3.4.2.4":     {kind: "hash", hash: "SHA-224"},
	"2.16.840.1.101.3.4.2.5":     {kind: "hash", hash: "SHA-512/224"},
	"2.16.840.1.101.3.4.2.6":     {kind: "hash", hash: "SHA-512/256"},
	"2.16.840.1.101.3.4.2.7":     {kind: "hash", hash: "SHA3-224"},
	"2.16.840.1.101.3.4.2.8":     {kind: "hash", hash: "SHA3-256"},
	"2.16.840.1.101.3.4.2.9":     {kind: "hash", hash: "SHA3-384"},
	"2.16.840.1.101.3.4.2.10":    {kind: "hash", hash: "SHA3-512"},

	"1.2.840.113549.2.7":  {kind: "hmac", hash: "SHA-1"},
	"1.2.840.113549.2.8":  {kind: "hmac", hash: "SHA-224"},
	"1.2.840.113549.2.9":  {kind: "hmac", hash: "SHA-256"},
	"1.2.840.113549.2.10": {kind: "hmac", hash: "SHA-384"},
	"1.2.840.113549.2.11": {kind: "hmac", hash: "SHA-512"},

	"1.2.840.113549.1.1.1":  {kind: "rsa"},
	"1.2.840.113549.1.1.7":  {kind: "rsaoaep"},
	"1.2.840.113549.1.1.10": {kind: "rsapss"},
	"1.2.840.113549.1.1.4":  {kind: "rsapkcs1", hash: "MD5"},
	"1.2.840.113549.1.1.5":  {kind: "rsapkcs1", hash: "SHA-1"},
	"1.2.840.113549.1.1.11": {kind: "rsapkcs1", hash: "SHA-256"},
	"1.2.840.113549.1.1.12": {kind: "rsapkcs1", hash: "SHA-384"},
	"1.2.840.113549.1.1.13": {kind: "rsapkcs1", hash: "SHA-512"},
	"1.2.840.113549.1.1.14": {kind: "rsapkcs1", hash: "SHA-224"},

	"1.2.840.10045.2.1":   {kind: "ec"},
	"1.3.132.1.12":        {kind: "ecdh"},
	"1.2.840.10045.4.1":   {kind: "ecdsa", hash: "SHA-1"},
	"1.2.840.10045.4.3.1": {kind: "ecdsa", hash: "SHA-224"},
	"1.2.840.10045.4.3.2": {kind: "ecdsa", hash: "SHA-256"},
	"1.2.840.10045.4.3.3": {kind: "ecdsa", hash: "SHA-384"},
	"1.2.840.10045.4.3.4": {kind: "ecdsa", hash: "SHA-512"},
	"1.3.101.110":         {kind: "x25519"},
	"1.3.101.111":         {kind: "x448"},
	"1.3.101.112":         {kind: "ed25519"},
	"1.3.101.113":         {kind: "ed448"},

	"1.2.840.10040.4.1":     {kind: "dsa"},
	"1.2.840.10040.4.3":     {kind: "dsa", hash: "SHA-1"},
	"1.2.840.113549.1.3.1":  {kind: "dh"},
	"1.2.840.10046.2.1":     {kind: "dh"},
	"1.2.840.113549.1.5.12": {kind: "pbkdf2"},
	"1.2.840.113549.3.7":    {kind: "des3", mode: "cbc"},
	"1.3.14.3.2.7":          {kind: "des", mode: "cbc"},

	"2.16.840.1.101.3.4.1.1":  {kind: "aes", bits: "128", mode: "ecb"},
	"2.16.840.1.101.3.4.1.2":  {kind: "aes", bits: "128", mode: "cbc"},
	"2.16.840.1.101.3.4.1.6":  {kind: "aes", bits: "128", mode: "gcm"},
	"2.16.840.1.101.3.4.1.7":  {kind: "aes", bits: "128", mode: "ccm"},
	"2.16.840.1.101.3.4.1.21": {kind: "aes", bits: "192", mode: "ecb"},
	"2.16.840.1.101.3.4.1.22": {kind: "aes", bits: "192", mode: "cbc"},
	"2.16.840.1.101.3.4.1.26": {kind: "aes", bits: "192", mode: "gcm"},
	"2.16.840.1.101.3.4.1.27": {kind: "aes", bits: "192", mode: "ccm"},
	"2.16.840.1.101.3.4.1.41": {kind: "aes", bits: "256", mode: "ecb"},
	"2.16.840.1.101.3.4.1.42": {kind: "aes", bits: "256", mode: "cbc"},
	"2.16.840.1.101.3.4.1.46": {kind: "aes", bits: "256", mode: "gcm"},
	"2.16.840.1.101.3.4.1.47": {kind: "aes", bits: "256", mode: "ccm"},

	"2.16.840.1.101.3.4.3.17": {kind: "mldsa", bits: "44"},
	"2.16.840.1.101.3.4.3.18": {kind: "mldsa", bits: "65"},
	"2.16.840.1.101.3.4.3.19": {kind: "mldsa", bits: "87"},
	"2.16.840.1.101.3.4.4.1":  {kind: "mlkem", bits: "512"},
	"2.16.840.1.101.3.4.4.2":  {kind: "mlkem", bits: "768"},
	"2.16.840.1.101.3.4.4.3":  {kind: "mlkem", bits: "1024"},
}
