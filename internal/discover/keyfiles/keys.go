package keyfiles

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"strings"
)

// der is the strict decoder used for everything except PKCS#12.
var der = decoder{}

// publicKeyAlg names the algorithm of a SubjectPublicKeyInfo and returns the
// key size in bits (0 if not meaningful). ok is false if the key bits do not
// fit the algorithm.
func publicKeyAlg(id algID, key []byte) (a alg, size int, ok bool) {
	switch id.oid {
	case oidRSA, oidRSAPSS, oidRSAOAEP:
		n, _, ok := rsaPublic(key)
		if !ok {
			return unknownAlg("pke", id.oid, whyMalformed), 0, false
		}
		bits := bitLen(n)
		return rsaKeyAlg(id.oid, bits), bits, true
	}
	a, size, ok = algFromID(id)
	return a, size, ok
}

// algFromID names key algorithms whose AlgorithmIdentifier says everything
// (all but RSA).
func algFromID(id algID) (a alg, size int, ok bool) {
	switch id.oid {
	case oidEC, oidECDH:
		return ecFromParams(id.params, id.oid == oidECDH)
	case oidDSA, oidDHPKCS3, oidDHX942:
		name, primitive, family := "DH", "key-agree", "FFDH"
		if id.oid == oidDSA {
			name, primitive, family = "DSA", "signature", "DSA"
		}
		if id.params == nil || !id.params.isSeq() { // inherited parameters
			return classical(alg{name: name, primitive: primitive, family: family}), 0, true
		}
		k, err := der.seq(*id.params)
		if err != nil || len(k) < 2 {
			return unknownAlg(primitive, id.oid, whyMalformed), 0, false
		}
		p, good := unsigned(k[0])
		if !good || len(p) == 0 {
			return unknownAlg(primitive, id.oid, whyMalformed), 0, false
		}
		return ffAlg(name, primitive, family, bitLen(p)), bitLen(p), true
	}
	if a, ok := okpAlgs[id.oid]; ok {
		return a, okpBits[id.oid], true
	}
	if a, ok := pqAlgs[id.oid]; ok {
		return a, 0, true
	}
	return unknownAlg("unknown", id.oid, whyUnknownOID), 0, true
}

// ecFromParams names an EC key from its ECParameters.
func ecFromParams(params *tlv, agree bool) (alg, int, bool) {
	primitive, family := "signature", "ECDSA"
	if agree {
		primitive, family = "key-agree", "ECDH"
	}
	un := func(why string) alg {
		a := unknownAlg(primitive, oidEC, why)
		a.family = family
		return a
	}
	switch {
	case params == nil || params.is(5):
		return un(whyImplicitEC), 0, true
	case params.isSeq():
		return un(whyExplicitEC), 0, true
	}
	o, err := oidString(*params)
	if err != nil {
		return un(whyMalformed), 0, false
	}
	c, ok := curves[o]
	if !ok {
		a := un(whyUnknownOID)
		a.param = o // keeps different unknown curves apart
		return a, 0, true
	}
	return ecAlg(c, agree), c.bits, true
}

// rsaPublic reads RSAPublicKey.
func rsaPublic(b []byte) (n, e []byte, ok bool) {
	t, rest, err := der.next(b)
	if err != nil || len(rest) != 0 {
		return nil, nil, false
	}
	k, err := der.seq(t)
	if err != nil || len(k) != 2 {
		return nil, nil, false
	}
	return rsaInts(k[0], k[1])
}

func rsaInts(nt, et tlv) (n, e []byte, ok bool) {
	n, ok1 := unsigned(nt)
	e, ok2 := unsigned(et)
	return n, e, ok1 && ok2 && len(n) > 0 && len(e) > 0
}

// rsaPrivate reads the public half of RSAPrivateKey. k are its elements.
func rsaPrivate(k []tlv) (n, e []byte, ok bool) {
	if len(k) < 9 || len(k) > 10 {
		return nil, nil, false
	}
	for _, t := range k[:9] {
		if _, ok := unsigned(t); !ok {
			return nil, nil, false
		}
	}
	return rsaInts(k[1], k[2])
}

func rsaSPKI(algRaw, n, e []byte) []byte {
	return derSeq(algRaw, derBits(derSeq(derUint(n), derUint(e))))
}

var rsaAlgID = derSeq(derOID(oidRSA), []byte{5, 0})

func (c *collector) rsaPrivateKey(k []tlv, id algID, format string) bool {
	n, e, ok := rsaPrivate(k)
	if !ok {
		return false
	}
	bits := bitLen(n)
	c.addKey(keyAsset{kind: "private-key", alg: rsaKeyAlg(id.oid, bits), size: bits, spki: rsaSPKI(id.raw, n, e)}, format, nil)
	return true
}

// sec1 is the visible structure of an ECPrivateKey.
type sec1 struct {
	scalar []byte
	params *tlv
	public []byte
}

func parseSEC1(k []tlv) (s sec1, ok bool) {
	if len(k) < 2 || !isInt(k[0], 1) || !k[1].is(tagOctetString) || k[1].constructed || len(k[1].body) == 0 {
		return s, false
	}
	s.scalar = k[1].body
	for _, t := range k[2:] {
		in, rest, err := der.next(t.body)
		if err != nil || len(rest) != 0 {
			return s, false
		}
		switch {
		case t.isContext(0):
			s.params = &in
		case t.isContext(1):
			if s.public, err = bitString(in); err != nil {
				return s, false
			}
		default:
			return s, false
		}
	}
	return s, true
}

func (c *collector) ecPrivateKey(k []tlv, id algID, format string) bool {
	s, ok := parseSEC1(k)
	if !ok {
		return false
	}
	if id.params == nil {
		id.params = s.params
		if id.params != nil {
			id.raw = derSeq(derOID(id.oid), id.params.raw)
		}
	}
	a, size, ok := ecFromParams(id.params, id.oid == oidECDH)
	if !ok {
		return false
	}
	key := keyAsset{kind: "private-key", alg: a, size: size}
	if id.params != nil {
		point := ecPoint(a.curve, s.scalar)
		if point == nil && len(s.public) > 0 {
			point, key.embedded = s.public, true
		}
		if point != nil {
			key.spki = derSeq(id.raw, derBits(point))
		}
	}
	c.addKey(key, format, nil)
	return true
}

// ecPoint computes the uncompressed public point for the curves of the
// standard library, nil otherwise.
func ecPoint(curveEnum string, scalar []byte) []byte {
	var cv elliptic.Curve
	switch curveEnum {
	case "nist/P-224":
		cv = elliptic.P224()
	case "nist/P-256":
		cv = elliptic.P256()
	case "nist/P-384":
		cv = elliptic.P384()
	case "nist/P-521":
		cv = elliptic.P521()
	default:
		return nil
	}
	size := (cv.Params().BitSize + 7) / 8
	scalar = trimZeros(scalar)
	if len(scalar) > size {
		return nil
	}
	fixed := make([]byte, size)
	copy(fixed[size-len(scalar):], scalar)
	k, err := ecdsa.ParseRawPrivateKey(cv, fixed)
	if err != nil {
		return nil
	}
	p, err := k.PublicKey.Bytes()
	if err != nil {
		return nil
	}
	return p
}

// pkcs8 reads PrivateKeyInfo / OneAsymmetricKey.
func (c *collector) pkcs8(k []tlv) bool {
	if len(k) < 3 || !isInt(k[0], 0) && !isInt(k[0], 1) || !k[2].is(tagOctetString) || k[2].constructed {
		return false
	}
	id, err := der.algID(k[1])
	if err != nil {
		return false
	}
	secret := k[2].body
	var embedded []byte
	for _, t := range k[3:] {
		if t.isContext(1) {
			embedded, _ = implicitBits(t)
		}
	}
	const format = "pkcs8"
	inner := func() []tlv {
		t, rest, err := der.next(secret)
		if err != nil || len(rest) != 0 {
			return nil
		}
		l, err := der.seq(t)
		if err != nil {
			return nil
		}
		return l
	}
	switch id.oid {
	case oidRSA, oidRSAPSS, oidRSAOAEP:
		return c.rsaPrivateKey(inner(), id, format)
	case oidEC, oidECDH:
		return c.ecPrivateKey(inner(), id, format)
	}
	a, size, ok := algFromID(id)
	if !ok {
		return false
	}
	key := keyAsset{kind: "private-key", alg: a, size: size}
	pub, copied := derivePublic(id.oid, a, secret)
	if pub == nil && len(embedded) > 0 {
		pub, copied = embedded, true
	}
	if pub != nil {
		key.spki, key.embedded = derSeq(id.raw, derBits(pub)), copied
	}
	c.addKey(key, format, nil)
	return true
}

// derivePublic returns the subjectPublicKey bits for a PKCS#8 privateKey field,
// nil if that is not possible here. copied reports that they were stored in the
// private key rather than computed.
func derivePublic(oid string, a alg, secret []byte) (pub []byte, copied bool) {
	switch oid {
	case oidEd25519, oidX25519:
		t, rest, err := der.next(secret)
		if err != nil || len(rest) != 0 || !t.is(tagOctetString) || len(t.body) != 32 {
			return nil, false
		}
		if oid == oidEd25519 {
			return ed25519.NewKeyFromSeed(t.body)[32:], false
		}
		k, err := ecdh.X25519().NewPrivateKey(t.body)
		if err != nil {
			return nil, false
		}
		return k.PublicKey().Bytes(), false
	}
	switch {
	case strings.HasPrefix(a.name, "ML-DSA-"):
		seed, _ := pqSecret(secret, mldsa.PrivateKeySize)
		params, ok := map[string]func() mldsa.Parameters{"44": mldsa.MLDSA44, "65": mldsa.MLDSA65, "87": mldsa.MLDSA87}[a.param]
		if seed == nil || !ok {
			return nil, false
		}
		k, err := mldsa.NewPrivateKey(params(), seed)
		if err != nil {
			return nil, false
		}
		return k.PublicKey().Bytes(), false
	case a.family == "ML-KEM":
		seed, expanded := pqSecret(secret, mlkem.SeedSize)
		switch {
		case seed != nil && a.param == "768":
			if k, err := mlkem.NewDecapsulationKey768(seed); err == nil {
				return k.EncapsulationKey().Bytes(), false
			}
		case seed != nil && a.param == "1024":
			if k, err := mlkem.NewDecapsulationKey1024(seed); err == nil {
				return k.EncapsulationKey().Bytes(), false
			}
		}
		// FIPS 203: dk = dkPKE (384k) || ek (384k+32) || H(ek) || z.
		k := map[string]int{"512": 2, "768": 3, "1024": 4}[a.param]
		if k > 0 && len(expanded) == 768*k+96 {
			return expanded[384*k : 768*k+32], true
		}
	case a.family == "SLH-DSA":
		// FIPS 205: SK = SK.seed || SK.prf || PK.seed || PK.root, n bytes each.
		n := map[int]int{1: 16, 3: 24, 5: 32}[a.level]
		if len(secret) == 4*n {
			return secret[2*n:], true
		}
	}
	return nil, false
}

// pqSecret splits the ML-DSA / ML-KEM private key CHOICE (RFC 9881, RFC 9935):
// seed [0], expandedKey OCTET STRING, or SEQUENCE of both.
func pqSecret(secret []byte, seedLen int) (seed, expanded []byte) {
	t, rest, err := der.next(secret)
	if err != nil || len(rest) != 0 {
		return nil, nil
	}
	switch {
	case t.isContext(0) && !t.constructed:
		seed = t.body
	case t.is(tagOctetString) && !t.constructed:
		expanded = t.body
	case t.isSeq():
		k, err := der.seq(t)
		if err != nil || len(k) != 2 || !k[0].is(tagOctetString) || !k[1].is(tagOctetString) {
			return nil, nil
		}
		seed, expanded = k[0].body, k[1].body
	}
	if len(seed) != seedLen {
		seed = nil
	}
	return seed, expanded
}

// dsaPrivate reads OpenSSL's DSAPrivateKey {0, p, q, g, y, x}.
func (c *collector) dsaPrivate(k []tlv) bool {
	if len(k) != 6 || !isInt(k[0], 0) {
		return false
	}
	p, ok := unsigned(k[1])
	if !ok || len(p) == 0 {
		return false
	}
	algRaw := derSeq(derOID(oidDSA), derSeq(k[1].raw, k[2].raw, k[3].raw))
	a := ffAlg("DSA", "signature", "DSA", bitLen(p))
	c.addKey(keyAsset{kind: "private-key", alg: a, size: bitLen(p), spki: derSeq(algRaw, derBits(k[4].raw)), embedded: true}, "dsa", nil)
	return true
}

// publicKey reads SubjectPublicKeyInfo.
func (c *collector) publicKey(t tlv, format string) bool {
	k, err := der.seq(t)
	if err != nil || len(k) != 2 {
		return false
	}
	id, err := der.algID(k[0])
	if err != nil {
		return false
	}
	bits, err := bitString(k[1])
	if err != nil {
		return false
	}
	a, size, ok := publicKeyAlg(id, bits)
	if !ok {
		return false
	}
	c.addKey(keyAsset{kind: "public-key", alg: a, size: size, spki: t.raw}, format, nil)
	return true
}
