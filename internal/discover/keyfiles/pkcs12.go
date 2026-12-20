package keyfiles

// PKCS#12 (RFC 7292). BER is accepted for the PFX, the ContentInfos and the
// SafeContents: indefinite lengths, non-minimal lengths and constructed OCTET
// STRINGs. Certificates and keys inside must be DER. Password integrity mode
// is read; public-key integrity (signedData) and public-key privacy
// (envelopedData) are reported as an unresolved container only.

const maxBagDepth = 8

var ber = decoder{ber: true}

// p12state collects what a PFX contains.
type p12state struct {
	sealed  bool        // some content needs a password
	partial bool        // some content was not understood
	prot    *protection // first encryption seen
}

// pkcs12 reads a PFX and returns an issue reason or "".
func (c *collector) pkcs12(raw []byte) string {
	const format = "pkcs12"
	outer := c.prefix
	defer func() { c.prefix = outer }()
	t, _, err := ber.next(raw)
	if err != nil {
		return issueMalformed
	}
	k, err := ber.seq(t)
	if err != nil || len(k) < 2 || len(k) > 3 || !isInt(k[0], 3) {
		return issueMalformed
	}
	ctype, content, ok := contentInfo(k[1])
	if !ok {
		return issueMalformed
	}
	c.prefix = format
	var st p12state
	switch ctype {
	case oidData:
		safe, err := octetString(content)
		if err != nil || !c.authenticatedSafe(safe, &st) {
			st.partial = true
		}
	case oidSignedData:
		st.sealed, st.partial = true, true
	default:
		return issueMalformed
	}
	if len(k) == 3 && !c.macData(k[2]) {
		st.partial = true
	}
	c.addContainer("PKCS#12", !st.sealed && !st.partial, st.prot)
	if st.partial {
		return issuePartial
	}
	return ""
}

// contentInfo reads ContentInfo {type, [0] EXPLICIT content}.
func contentInfo(t tlv) (ctype string, content *tlv, ok bool) {
	k, err := ber.seq(t)
	if err != nil || len(k) == 0 || len(k) > 2 {
		return "", nil, false
	}
	if ctype, err = oidString(k[0]); err != nil {
		return "", nil, false
	}
	if len(k) == 2 {
		if !k[1].isContext(0) {
			return "", nil, false
		}
		in, _, err := ber.next(k[1].body)
		if err != nil {
			return "", nil, false
		}
		content = &in
	}
	return ctype, content, true
}

func octetString(t *tlv) ([]byte, error) {
	if t == nil || !t.is(tagOctetString) {
		return nil, errTLV
	}
	return ber.octets(*t)
}

func (c *collector) authenticatedSafe(b []byte, st *p12state) bool {
	t, _, err := ber.next(b)
	if err != nil {
		return false
	}
	infos, err := ber.seq(t)
	if err != nil {
		return false
	}
	ok := true
	for _, info := range infos {
		if c.full() {
			return false
		}
		ctype, content, good := contentInfo(info)
		if !good {
			ok = false
			continue
		}
		switch ctype {
		case oidData:
			b, err := octetString(content)
			if err != nil || !c.safeContents(b, st, 0) {
				ok = false
			}
		case oidEncryptedData:
			st.sealed = true
			if !c.encryptedData(content, st) {
				ok = false
			}
		default: // envelopedData and unknown types
			st.sealed, ok = true, false
		}
	}
	return ok
}

// encryptedData reads EncryptedData {version, EncryptedContentInfo {type,
// algorithm, [0] content}}.
func (c *collector) encryptedData(t *tlv, st *p12state) bool {
	if t == nil {
		return false
	}
	k, err := ber.seq(*t)
	if err != nil || len(k) < 2 {
		return false
	}
	eci, err := ber.seq(k[1])
	if err != nil || len(eci) < 2 {
		return false
	}
	id, err := ber.algID(eci[1])
	if err != nil {
		return false
	}
	p := c.protection(id, ber, "content")
	if st.prot == nil {
		st.prot = p
	}
	return true
}

func (c *collector) safeContents(b []byte, st *p12state, depth int) bool {
	if depth > maxBagDepth {
		return false
	}
	t, _, err := ber.next(b)
	if err != nil {
		return false
	}
	bags, err := ber.seq(t)
	if err != nil {
		return false
	}
	ok := true
	for _, bag := range bags {
		if c.full() {
			return false
		}
		if !c.safeBag(bag, st, depth) {
			ok = false
		}
	}
	return ok
}

func (c *collector) safeBag(bag tlv, st *p12state, depth int) bool {
	k, err := ber.seq(bag)
	if err != nil || len(k) < 2 || !k[1].isContext(0) {
		return false
	}
	o, err := oidString(k[0])
	if err != nil {
		return false
	}
	v, _, err := ber.next(k[1].body)
	if err != nil {
		return false
	}
	switch o {
	case oidKeyBag:
		f, _, err := der.next(v.raw)
		if err != nil {
			return false
		}
		in, err := der.seq(f)
		return err == nil && c.pkcs8(in)
	case oidShroudedBag:
		st.sealed = true
		in, err := ber.seq(v)
		if err != nil || len(in) != 2 {
			return false
		}
		id, err := ber.algID(in[0])
		if err != nil {
			return false
		}
		c.encryptedPKCS8(id, ber, "shrouded-key")
		return true
	case oidCertBag:
		in, err := ber.seq(v)
		if err != nil || len(in) != 2 || !in[1].isContext(0) {
			return false
		}
		if ct, err := oidString(in[0]); err != nil || ct != oidX509Cert {
			return false
		}
		s, _, err := ber.next(in[1].body)
		if err != nil {
			return false
		}
		b, err := octetString(&s)
		return err == nil && c.certDER(b)
	case oidSafeBag:
		return c.safeContents(v.raw, st, depth+1)
	case oidCRLBag:
		return true // no certificate or key
	case oidSecretBag:
		st.sealed = true
		c.addKey(keyAsset{kind: "secret-key", alg: alg{name: unresolved, why: whyUnknownOID}, noAlg: true}, "secret-bag", nil)
		return true
	}
	return false
}

// certDER records exactly one DER certificate.
func (c *collector) certDER(b []byte) bool {
	t, rest, err := der.next(b)
	if err != nil || len(rest) != 0 {
		return false
	}
	ci, ok := parseCert(t)
	if ok {
		c.certificate(ci, b)
	}
	return ok
}

// macData reads MacData {DigestInfo {algorithm, digest}, salt, iterations}.
func (c *collector) macData(t tlv) bool {
	k, err := ber.seq(t)
	if err != nil || len(k) < 2 {
		return false
	}
	di, err := ber.seq(k[0])
	if err != nil || len(di) != 2 {
		return false
	}
	id, err := ber.algID(di[0])
	if err != nil {
		return false
	}
	if id.oid == oidPBMAC1 {
		kdf, mac, ok := twoAlgs(ber, id)
		if !ok {
			return false
		}
		tokens := c.kdf(kdf, ber, "mac")
		a := unknownAlg("mac", mac.oid, whyUnknownOID)
		if h, ok := hmacHashes[mac.oid]; ok {
			a = hmacAlg(h)
		}
		c.addAlg(a, "mac", tokens...)
		return true
	}
	iterations := int64(1)
	if len(k) > 2 {
		if n, ok := smallInt(k[2]); ok {
			iterations = n
		}
	}
	it := token("kdf-iterations", iterations)
	h, ok := hashNames[id.oid]
	if !ok {
		c.addAlg(unknownAlg("mac", id.oid, whyUnknownOID), "mac", it)
		return true
	}
	c.addAlg(kdfAlg("PKCS12-KDF-"+h), "mac.kdf", it)
	c.addAlg(hmacAlg(h), "mac", it)
	return true
}
