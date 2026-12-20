package keyfiles

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"pqtrail/internal/cbom"
)

// Property names and values written by this package.
const (
	propSource   = "pqtrail:source"
	propReason   = "pqtrail:reason"
	propSPKI     = "pqtrail:spkiSHA256"
	propFPSource = "pqtrail:fingerprintSource"
	propEnc      = "pqtrail:encrypted"

	sourceKeyfile = "keyfile"
	unresolved    = "UNRESOLVED"
)

// Reasons for unresolved assets.
const (
	whyUnknownOID  = "unknown-oid"
	whyExplicitEC  = "explicit-ec-parameters"
	whyImplicitEC  = "missing-ec-parameters"
	whyEncrypted   = "encrypted"
	whyMalformed   = "malformed"
	whyUnknownName = "unknown-algorithm-name"
)

// alg describes an algorithm component. The fields that enter
// cryptoProperties must match corpus/jsts/CONVENTIONS.md section 4, so that
// the same algorithm found by another scanner is the same asset.
type alg struct {
	name      string
	primitive string
	family    string
	param     string
	curve     string
	mode      string
	padding   string
	level     int
	hasLevel  bool
	keySize   int    // pqtrail:keySize (RSA, DSA, DH)
	oid       string // only for unresolved algorithms
	why       string // only for unresolved algorithms
}

func unknownAlg(primitive, oid, why string) alg {
	return alg{name: unresolved, primitive: primitive, oid: oid, why: why}
}

func (a alg) resolved() bool { return a.name != unresolved }

func resolution(ok bool) string {
	if ok {
		return "resolved"
	}
	return "unresolved"
}

func (a alg) component() cbom.Component {
	ap := &cbom.AlgorithmProperties{
		Primitive: a.primitive, AlgorithmFamily: a.family, ParameterSetIdentifier: a.param,
		EllipticCurve: a.curve, Mode: a.mode, Padding: a.padding,
	}
	if a.hasLevel {
		ap.NistQuantumSecurityLevel = &a.level
	}
	c := cbom.Component{
		Type: cbom.TypeCryptoAsset, Name: a.name,
		CryptoProperties: &cbom.CryptoProperties{AssetType: "algorithm", AlgorithmProperties: ap, OID: a.oid},
		Properties: []cbom.Property{
			{Name: cbom.PropResolution, Value: resolution(a.resolved())},
			{Name: propSource, Value: sourceKeyfile},
		},
	}
	if a.keySize > 0 {
		c.SetProp(cbom.PropKeySize, strconv.Itoa(a.keySize))
	}
	if a.why != "" {
		c.SetProp(propReason, a.why)
	}
	return c
}

// ---- named algorithms ----

func classical(a alg) alg {
	a.hasLevel = true
	return a
}

func rsaKeyAlg(oid string, bits int) alg {
	a := classical(alg{name: "RSA-" + strconv.Itoa(bits), primitive: "pke", param: strconv.Itoa(bits), keySize: bits})
	switch oid {
	case oidRSAPSS:
		a.name, a.primitive, a.family = "RSA-PSS-"+strconv.Itoa(bits), "signature", "RSASSA-PSS"
	case oidRSAOAEP:
		a.family, a.padding = "RSAES-OAEP", "oaep"
	}
	return a
}

func ffAlg(name, primitive, family string, bits int) alg {
	return classical(alg{name: name + "-" + strconv.Itoa(bits), primitive: primitive, family: family, param: strconv.Itoa(bits), keySize: bits})
}

func ecAlg(c curve, agree bool) alg {
	switch {
	case c.id == "SM2":
		return classical(alg{name: "SM2", primitive: "signature", curve: c.enum})
	case agree:
		return classical(alg{name: "ECDH-" + c.id, primitive: "key-agree", family: "ECDH", curve: c.enum})
	}
	return classical(alg{name: "ECDSA-" + c.id, primitive: "signature", family: "ECDSA", curve: c.enum})
}

// edwards and montgomery keys; the OID fixes everything.
var okpAlgs = map[string]alg{
	oidEd25519: classical(alg{name: "Ed25519", primitive: "signature", family: "EdDSA", curve: "other/Ed25519"}),
	oidEd448:   classical(alg{name: "Ed448", primitive: "signature", family: "EdDSA", curve: "other/Ed448"}),
	oidX25519:  classical(alg{name: "X25519", primitive: "key-agree", family: "ECDH", curve: "other/Curve25519"}),
	oidX448:    classical(alg{name: "X448", primitive: "key-agree", family: "ECDH", curve: "other/Curve448"}),
}

var okpBits = map[string]int{oidEd25519: 256, oidEd448: 456, oidX25519: 256, oidX448: 448}

func hmacAlg(hash string) alg {
	return alg{name: "HMAC-" + hash, primitive: "mac", family: "HMAC"}
}

// kdfAlg maps the KDF names used in this package.
func kdfAlg(name string) alg {
	a := alg{name: name, primitive: "kdf"}
	switch {
	case strings.HasPrefix(name, "PBKDF2"):
		a.family = "PBKDF2"
	case strings.HasPrefix(name, "PBKDF1"):
		a.family = "PBKDF1"
	case name == "bcrypt":
		a.family = "bcrypt"
	}
	return a
}

// cipherAlg maps canonical cipher names (AES-256-CBC, DES-EDE3-CBC, RC4, ...).
// ok is false for names that are not known.
func cipherAlg(name string) (alg, bool) {
	switch name {
	case "RC4":
		return alg{name: name, primitive: "stream-cipher", family: "RC4"}, true
	case "ChaCha20-Poly1305":
		return alg{name: name, primitive: "ae", family: "ChaCha20"}, true
	case "JKS-KeyProtector":
		// Sun JKS: XOR with a chained SHA-1 key stream.
		return alg{name: name, primitive: "stream-cipher"}, true
	}
	parts := strings.Split(name, "-")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "SEED" && len(parts) != 2 {
		return alg{}, false
	}
	a := alg{name: name, primitive: "block-cipher", mode: strings.ToLower(parts[len(parts)-1])}
	switch a.mode {
	case "cbc", "ecb", "cfb", "ofb", "ctr":
	case "gcm", "ccm":
		a.primitive = "ae"
	default:
		return alg{}, false
	}
	switch parts[0] {
	case "AES", "ARIA", "CAMELLIA", "RC2":
		a.family = parts[0]
		if len(parts) == 3 {
			if !slices.Contains([]string{"40", "64", "128", "192", "256"}, parts[1]) {
				return alg{}, false
			}
			a.param = parts[1]
		}
	case "DES":
		a.family = "DES"
		if len(parts) == 3 {
			if parts[1] != "EDE" && parts[1] != "EDE3" {
				return alg{}, false
			}
			a.family = "3DES"
		}
	case "SEED":
		a.family = "SEED"
	default:
		return alg{}, false
	}
	return a, true
}

// signatureAlg names the algorithm of a signature AlgorithmIdentifier. The
// curve of an ECDSA signature belongs to the issuer's key and is not known
// here, so ECDSA names carry the hash instead.
func signatureAlg(d decoder, id algID) alg {
	if h, ok := rsaPKCS1Sigs[id.oid]; ok {
		return classical(alg{name: "RSASSA-PKCS1-" + h, primitive: "signature", family: "RSASSA-PKCS1", padding: "pkcs1v15"})
	}
	if h, ok := ecdsaSigs[id.oid]; ok {
		return classical(alg{name: "ECDSA-" + h, primitive: "signature", family: "ECDSA"})
	}
	if h, ok := dsaSigs[id.oid]; ok {
		return classical(alg{name: "DSA-" + h, primitive: "signature", family: "DSA"})
	}
	if id.oid == oidRSAPSS {
		a := classical(alg{name: "RSA-PSS", primitive: "signature", family: "RSASSA-PSS"})
		if h, ok := pssHash(d, id); ok {
			a.name += "-" + h
		}
		return a
	}
	if id.oid == oidEd25519 || id.oid == oidEd448 {
		return okpAlgs[id.oid]
	}
	if a, ok := pqAlgs[id.oid]; ok && a.primitive == "signature" {
		return a
	}
	return unknownAlg("signature", id.oid, whyUnknownOID)
}

// pssHash reads hashAlgorithm from RSASSA-PSS-params (RFC 4055): SHA-1 when
// the field is absent from present parameters, unknown when there are none.
func pssHash(d decoder, id algID) (string, bool) {
	if id.params == nil {
		return "", false
	}
	k, err := d.seq(*id.params)
	if err != nil {
		return "", false
	}
	if len(k) == 0 || !k[0].isContext(0) {
		return "SHA-1", true
	}
	t, rest, err := d.next(k[0].body)
	if err != nil || len(rest) != 0 {
		return "", false
	}
	h, err := d.algID(t)
	if err != nil {
		return "", false
	}
	name, ok := hashNames[h.oid]
	return name, ok
}

// ---- collector ----

// Issue reasons. They are the only words errors and metadata use.
const (
	issueMalformed    = "malformed"    // looks like a supported format but cannot be read
	issueUnsupported  = "unsupported"  // recognised, but not handled
	issuePartial      = "partial"      // some entries of a container were not read
	issueMarker       = "marker"       // a PEM or SSH marker without key material
	issueUnrecognized = "unrecognized" // named like a key file, content not recognised
	issueLimit        = "limit"        // a per-file limit was reached
)

const maxAssetsPerFile = 20_000

// collector gathers the components of one file.
type collector struct {
	loc    string
	prefix string // encoding of the current object: "pem", "der", "pkcs12", ...
	line   int    // 0 = none (binary)
	comps  []cbom.Component
	issues []string
}

func (c *collector) issue(reason string) {
	if !slices.Contains(c.issues, reason) {
		c.issues = append(c.issues, reason)
	}
}

func (c *collector) full() bool {
	if len(c.comps) < maxAssetsPerFile {
		return false
	}
	c.issue(issueLimit)
	return true
}

// add records comp with one occurrence and returns its stable bom-ref. what
// names the role of the asset; extra are further space-free tokens.
func (c *collector) add(comp cbom.Component, what string, extra ...string) string {
	ref, err := cbom.StableRef(&comp)
	if err != nil { // cannot happen: only plain strings and numbers are used
		c.issue(issueMalformed)
		return ""
	}
	comp.BOMRef = ref
	occ := cbom.Occurrence{Location: c.loc, AdditionalContext: strings.Join(append([]string{c.prefix + ":" + what}, extra...), " ")}
	if c.line > 0 {
		l := c.line
		occ.Line = &l
	}
	comp.Evidence = &cbom.Evidence{Occurrences: []cbom.Occurrence{occ}}
	if !c.full() {
		c.comps = append(c.comps, comp)
	}
	return ref
}

func (c *collector) addAlg(a alg, what string, extra ...string) string {
	return c.add(a.component(), what, extra...)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// extra marshals v into an Extra member. v is built from strings and maps.
func extra(dst *cbom.Extra, key string, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	if *dst == nil {
		*dst = cbom.Extra{}
	}
	(*dst)[key] = raw
}

func fingerprint(hexDigest string) map[string]string {
	return map[string]string{"alg": "SHA-256", "content": hexDigest}
}

// keyAsset is a private or public key.
type keyAsset struct {
	kind     string // "private-key", "public-key", "secret-key"
	alg      alg
	size     int    // bits, 0 = unknown
	spki     []byte // SubjectPublicKeyInfo DER, nil = unknown
	embedded bool   // spki was copied from the file, not derived from the private key
	noAlg    bool   // the algorithm is not visible; do not emit an algorithm component
}

// protection describes how an encrypted object is secured.
type protection struct {
	cipherRef string
	tokens    []string // occurrence tokens, e.g. kdf-iterations=2048
}

func (c *collector) addKey(k keyAsset, format string, p *protection) {
	rm := &cbom.RelatedCryptoMaterialProperties{Type: k.kind}
	if k.size > 0 {
		s := k.size
		rm.Size = &s
	}
	if !k.noAlg {
		extra(&rm.Extra, "algorithmRef", c.addAlg(k.alg, format+"."+k.kind+".algorithm"))
	}
	if len(k.spki) > 0 {
		extra(&rm.Extra, "fingerprint", fingerprint(sha256Hex(k.spki)))
	}
	comp := cbom.Component{
		Type: cbom.TypeCryptoAsset, Name: k.kind + " " + k.alg.name,
		CryptoProperties: &cbom.CryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: rm},
		Properties: []cbom.Property{
			{Name: cbom.PropResolution, Value: resolution(k.alg.resolved())},
			{Name: propSource, Value: sourceKeyfile},
		},
	}
	if k.alg.why != "" {
		comp.SetProp(propReason, k.alg.why)
	}
	if len(k.spki) > 0 && k.embedded {
		comp.SetProp(propFPSource, "embedded")
	}
	var tokens []string
	if p != nil {
		comp.SetProp(propEnc, "true")
		extra(&rm.Extra, "securedBy", securedBy(p))
		tokens = p.tokens
	}
	c.add(comp, format+"."+k.kind, tokens...)
}

func securedBy(p *protection) map[string]string {
	m := map[string]string{"mechanism": "Software"}
	if p.cipherRef != "" {
		m["algorithmRef"] = p.cipherRef
	}
	return m
}

// addContainer records a key store. readable says whether all content could be
// listed without a password.
func (c *collector) addContainer(name string, readable bool, p *protection) {
	rm := &cbom.RelatedCryptoMaterialProperties{Type: "other"}
	extra(&rm.Extra, "format", name)
	var tokens []string
	if p != nil {
		extra(&rm.Extra, "securedBy", securedBy(p))
		tokens = p.tokens
	}
	comp := cbom.Component{
		Type: cbom.TypeCryptoAsset, Name: name,
		CryptoProperties: &cbom.CryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: rm},
		Properties: []cbom.Property{
			{Name: cbom.PropResolution, Value: resolution(readable)},
			{Name: propSource, Value: sourceKeyfile},
		},
	}
	if !readable {
		comp.SetProp(propReason, whyEncrypted)
	}
	c.add(comp, "container", tokens...)
}
