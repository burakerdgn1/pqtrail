package keyfiles

import (
	"errors"
	"strings"
)

// notASN1 is returned by object for bytes that are no plausible ASN.1 object.
const notASN1 = "not-asn1"

// object reads one DER object of any supported kind, chosen by its structure.
// label is the PEM label ("" for DER files); it only decides between
// structures that are otherwise ambiguous. The result is an issue reason, or ""
// on success, or notASN1.
func (c *collector) object(t tlv, label string) string {
	if k, err := der.lead(t, 3); err == nil && len(k) == 3 && k[0].isSeq() && k[1].isSeq() && k[2].is(tagBitString) {
		return c.signed(t, k)
	}
	k, err := der.seq(t)
	if err != nil {
		if errors.Is(err, errLimit) {
			return issueLimit
		}
		return notASN1
	}
	if len(k) == 0 {
		return issueUnsupported
	}
	done := func(ok bool) string {
		if ok {
			return ""
		}
		return issueMalformed
	}
	first, last := k[0], k[len(k)-1]
	switch {
	case first.is(tagInteger) && len(k) >= 2:
		switch {
		case k[1].isSeq() && len(k) >= 3 && k[2].is(tagOctetString):
			return done(c.pkcs8(k))
		case k[1].isSeq() && isInt(first, 3):
			return c.pkcs12(t.raw)
		case k[1].is(tagOctetString) && isInt(first, 1):
			return done(c.ecPrivateKey(k, algID{oid: oidEC}, "sec1"))
		}
		return c.integers(k, label)
	case first.isSeq() && len(k) == 2:
		id, err := der.algID(first)
		if err != nil {
			return issueUnsupported
		}
		switch {
		case last.is(tagBitString):
			return done(c.publicKey(t, "spki"))
		case last.is(tagOctetString):
			c.encryptedPKCS8(id, decoder{}, "pkcs8")
			return ""
		}
	}
	return issueUnsupported
}

// integers handles SEQUENCE OF INTEGER structures.
func (c *collector) integers(k []tlv, label string) string {
	for i, t := range k {
		if !t.is(tagInteger) && (i != 9 || !t.isSeq()) {
			return issueUnsupported
		}
	}
	isDH := strings.HasSuffix(label, "DH PARAMETERS")
	switch {
	case isDH:
		p, ok := unsigned(k[0])
		if !ok || len(p) == 0 {
			return issueMalformed
		}
		c.addAlg(ffAlg("DH", "key-agree", "FFDH", bitLen(p)), "dh-parameters")
		return ""
	case len(k) >= 9:
		if c.rsaPrivateKey(k, algID{oid: oidRSA, raw: rsaAlgID}, "pkcs1") {
			return ""
		}
		return issueMalformed
	case len(k) == 6 && isInt(k[0], 0):
		if c.dsaPrivate(k) {
			return ""
		}
		return issueMalformed
	case len(k) == 2 && (label == "RSA PUBLIC KEY" || label == "" && isInt(k[1], 65537)):
		// Two bare integers are also DH parameters or a DSA/ECDSA signature.
		// Without a label only the usual RSA exponent is taken as proof.
		n, e, ok := rsaInts(k[0], k[1])
		if !ok {
			return issueMalformed
		}
		bits := bitLen(n)
		c.addKey(keyAsset{kind: "public-key", alg: rsaKeyAlg(oidRSA, bits), size: bits, spki: rsaSPKI(rsaAlgID, n, e)}, "pkcs1", nil)
		return ""
	}
	return issueUnsupported
}

// signed handles SIGNED{...}: certificate, PKCS#10 request, others.
// k are the three elements of t.
func (c *collector) signed(t tlv, k []tlv) string {
	tbs, err := der.lead(k[0], 7)
	if err != nil {
		return issueMalformed
	}
	sig, err := der.algID(k[1])
	if err != nil {
		return issueMalformed
	}
	if (len(tbs) == 3 || len(tbs) == 4) && isInt(tbs[0], 0) && tbs[1].isSeq() && tbs[2].isSeq() && (len(tbs) == 3 || tbs[3].isContext(0)) {
		if c.request(tbs, sig) {
			return ""
		}
		return issueMalformed
	}
	v3 := len(tbs) > 0 && tbs[0].isContext(0)
	if v3 || len(tbs) >= 6 && tbs[0].is(tagInteger) && tbs[1].isSeq() && tbs[2].isSeq() && tbs[3].isSeq() {
		ci, ok := parseCert(t)
		if !ok {
			return issueMalformed
		}
		c.certificate(ci, t.raw)
		return ""
	}
	return issueUnsupported // CRL, attribute certificate, OCSP, ...
}
