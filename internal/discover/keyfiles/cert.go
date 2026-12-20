package keyfiles

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"pqtrail/internal/cbom"
)

const (
	maxNameBytes   = 1024 // rendered subject / issuer
	maxSerialBytes = 64
)

// certInfo is the part of a certificate that is reported.
type certInfo struct {
	serial          string
	subject, issuer string
	notBefore       string
	notAfter        string
	sig             algID
	spkiRaw         []byte
	key             alg
	damaged         bool // a name or the key bits cannot be read
}

// parseCert reads a certificate structurally. The standard library is not used
// because it rejects certificates with curves and keys it does not know, which
// are exactly the ones an inventory must not lose.
func parseCert(t tlv) (ci certInfo, ok bool) {
	k, err := der.lead(t, 3)
	if err != nil || len(k) != 3 || !k[2].is(tagBitString) {
		return ci, false
	}
	if ci.sig, err = der.algID(k[1]); err != nil {
		return ci, false
	}
	tbs, err := der.lead(k[0], 7)
	if err != nil {
		return ci, false
	}
	if len(tbs) > 0 && tbs[0].isContext(0) {
		tbs = tbs[1:]
	}
	if len(tbs) < 6 || !tbs[0].is(tagInteger) || !tbs[1].isSeq() || !tbs[2].isSeq() || !tbs[3].isSeq() || !tbs[4].isSeq() {
		return ci, false
	}
	if inner, err := der.algID(tbs[1]); err != nil || inner.oid != ci.sig.oid {
		return ci, false
	}
	if s := tbs[0].body; len(s) <= maxSerialBytes {
		ci.serial = hex.EncodeToString(s)
	}
	// An unreadable name is left out; it is no reason to lose the certificate.
	issuer, ok1 := renderName(tbs[2])
	subject, ok2 := renderName(tbs[4])
	ci.issuer, ci.subject = issuer, subject
	val, err := der.lead(tbs[3], 2)
	if err != nil || len(val) != 2 || !isTime(val[0]) || !isTime(val[1]) {
		return ci, false
	}
	ci.notBefore, ci.notAfter = renderTime(val[0]), renderTime(val[1])
	ci.spkiRaw = tbs[5].raw
	key, ok3 := spkiAlg(tbs[5])
	ci.key, ci.damaged = key, !ok1 || !ok2 || !ok3
	return ci, true
}

// spkiAlg names the key of a SubjectPublicKeyInfo. If it is damaged, valid is
// false and the algorithm is unresolved, with the OID if that can be read.
func spkiAlg(t tlv) (a alg, valid bool) {
	a = unknownAlg("unknown", "", whyMalformed)
	k, err := der.lead(t, 2)
	if err != nil || len(k) != 2 {
		return a, false
	}
	id, err := der.algID(k[0])
	if err != nil {
		return a, false
	}
	bits, err := bitString(k[1])
	if err != nil {
		a.oid = id.oid
		return a, false
	}
	a, _, valid = publicKeyAlg(id, bits)
	return a, valid
}

func isTime(t tlv) bool { return t.is(tagUTCTime) || t.is(tagGenTime) }

// renderTime returns RFC 3339 UTC, or "" for a time that cannot be read.
func renderTime(t tlv) string {
	s := string(t.body)
	layout := "20060102150405Z"
	if t.is(tagUTCTime) {
		layout = "060102150405Z"
	}
	v, err := time.Parse(layout, s)
	if err != nil || v.Format(layout) != s {
		return ""
	}
	if t.is(tagUTCTime) && v.Year() >= 2050 { // RFC 5280 4.1.2.5.1
		v = v.AddDate(-100, 0, 0)
	}
	return v.UTC().Format(time.RFC3339)
}

// renderName formats a Name as in RFC 2253 (pkix.RDNSequence.String).
func renderName(t tlv) (string, bool) {
	sets, err := der.seq(t)
	if err != nil {
		return "", false
	}
	var seq pkix.RDNSequence
	for _, s := range sets {
		if !s.is(tagSet) {
			return "", false
		}
		attrs, err := der.list(s.body)
		if err != nil {
			return "", false
		}
		var rdn pkix.RelativeDistinguishedNameSET
		for _, a := range attrs {
			kv, err := der.lead(a, 2) // trailing bytes: see lead
			if err != nil || len(kv) != 2 {
				return "", false
			}
			if _, err := oidString(kv[0]); err != nil {
				return "", false
			}
			var oid asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(kv[0].raw, &oid); err != nil {
				return "", false
			}
			rdn = append(rdn, pkix.AttributeTypeAndValue{Type: oid, Value: nameValue(kv[1])})
		}
		seq = append(seq, rdn)
		if len(seq) > 64 {
			return "", false
		}
	}
	return clip(seq.String()), true
}

// nameValue decodes a DirectoryString to printable UTF-8.
func nameValue(t tlv) string {
	var s string
	b := t.body
	if len(b) > 4*maxNameBytes {
		b = b[:4*maxNameBytes]
	}
	switch {
	case t.class != classUniversal || t.constructed:
		return "?"
	case t.tag == tagBMP:
		u := make([]uint16, 0, len(b)/2)
		for ; len(b) >= 2; b = b[2:] {
			u = append(u, uint16(b[0])<<8|uint16(b[1]))
		}
		s = string(utf16.Decode(u))
	case t.tag == tagUniversal:
		r := make([]rune, 0, len(b)/4)
		for ; len(b) >= 4; b = b[4:] {
			r = append(r, rune(b[0]&0x7f)<<24|rune(b[1])<<16|rune(b[2])<<8|rune(b[3]))
		}
		s = string(r)
	case t.tag == tagT61: // in practice Latin-1
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		s = string(r)
	default:
		s = string(b)
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return unicode.ReplacementChar
		}
		return r
	}, strings.ToValidUTF8(s, "�"))
}

func clip(s string) string {
	if len(s) <= maxNameBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxNameBytes], "") + "...(truncated)"
}

// certificate records a certificate and its two algorithms. raw is the DER.
func (c *collector) certificate(ci certInfo, raw []byte) {
	sig := signatureAlg(der, ci.sig)
	props := map[string]any{
		"certificateFormat":     "X.509",
		"fingerprint":           fingerprint(sha256Hex(raw)),
		"signatureAlgorithmRef": c.addAlg(sig, "x509.signature-algorithm"),
		"subjectPublicKeyRef":   c.addAlg(ci.key, "x509.public-key-algorithm"),
	}
	for k, v := range map[string]string{
		"serialNumber": ci.serial, "subjectName": ci.subject, "issuerName": ci.issuer,
		"notValidBefore": ci.notBefore, "notValidAfter": ci.notAfter,
	} {
		if v != "" {
			props[k] = v
		}
	}
	if ci.damaged {
		c.issue(issueMalformed)
	}
	c.addCert(sig, props, sha256Hex(ci.spkiRaw))
}

func (c *collector) addCert(sig alg, props map[string]any, spkiHash string) {
	cp := &cbom.CryptoProperties{AssetType: "certificate"}
	extra(&cp.Extra, "certificateProperties", props)
	comp := cbom.Component{
		Type: cbom.TypeCryptoAsset, Name: "X.509 " + sig.name, CryptoProperties: cp,
		Properties: []cbom.Property{
			{Name: cbom.PropResolution, Value: resolution(sig.resolved())},
			{Name: propSource, Value: sourceKeyfile},
		},
	}
	if sig.why != "" {
		comp.SetProp(propReason, sig.why)
	}
	if spkiHash != "" {
		comp.SetProp(propSPKI, spkiHash)
	}
	c.add(comp, "x509.certificate")
}

// request records a PKCS#10 request: its public key and signature algorithm.
func (c *collector) request(tbs []tlv, sigID algID) bool {
	if !c.publicKey(tbs[2], "pkcs10") {
		return false
	}
	c.addAlg(signatureAlg(der, sigID), "pkcs10.signature-algorithm")
	return true
}

// CertificateComponents describes cert: the certificate, its signature
// algorithm and its public key algorithm. The result is in normalised form and
// has pqtrail:source=keyfile; callers with another source replace it with
// SetProp. It never returns an empty slice for a non-nil certificate: one that
// cannot be read (empty or damaged Raw) is reported as unresolved.
func CertificateComponents(location string, cert *x509.Certificate) []cbom.Component {
	if cert == nil {
		return nil
	}
	c := &collector{loc: validLocation(location), prefix: "x509"}
	t, rest, err := der.next(cert.Raw)
	if err == nil && len(rest) == 0 {
		if ci, ok := parseCert(t); ok {
			c.certificate(ci, cert.Raw)
			return c.normalized()
		}
	}
	props := map[string]any{"certificateFormat": "X.509"}
	if len(cert.Raw) > 0 {
		props["fingerprint"] = fingerprint(sha256Hex(cert.Raw))
	}
	c.addCert(unknownAlg("signature", "", whyMalformed), props, "")
	return c.normalized()
}

func (c *collector) normalized() []cbom.Component {
	b := &cbom.BOM{Components: c.comps}
	if err := cbom.Normalize(b); err != nil {
		c.issue(issueMalformed)
		return nil
	}
	return b.Components
}

// validLocation makes location acceptable for the schema, which has no empty
// locations.
func validLocation(s string) string {
	if s == "" {
		return "unknown"
	}
	return validUTF8(s)
}

func validUTF8(s string) string { return strings.ToValidUTF8(s, "�") }

func token(name string, v int64) string { return name + "=" + strconv.FormatInt(v, 10) }
