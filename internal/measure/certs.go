package measure

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/md5" // #nosec G501 -- legacy signatures are test data
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- legacy signatures are test data
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"math/big"
	"time"
)

// sigSpec maps a signature name to its AlgorithmIdentifier.
type sigSpec struct {
	oid    string
	params []byte
	hash   crypto.Hash
	pss    bool
	fake   int // length of a random signature if the library cannot sign
}

const oidSHA256 = "2.16.840.1.101.3.4.2.1"

var sigSpecs = map[string]sigSpec{
	"RSASSA-PKCS1-MD5":     {oid: "1.2.840.113549.1.1.4", params: null(), hash: crypto.MD5},
	"RSASSA-PKCS1-SHA-1":   {oid: "1.2.840.113549.1.1.5", params: null(), hash: crypto.SHA1},
	"RSASSA-PKCS1-SHA-256": {oid: "1.2.840.113549.1.1.11", params: null(), hash: crypto.SHA256},
	"RSASSA-PKCS1-SHA-384": {oid: "1.2.840.113549.1.1.12", params: null(), hash: crypto.SHA384},
	"RSASSA-PKCS1-SHA-512": {oid: "1.2.840.113549.1.1.13", params: null(), hash: crypto.SHA512},
	"RSA-PSS-SHA-256": {oid: "1.2.840.113549.1.1.10", hash: crypto.SHA256, pss: true, params: seq(
		explicit(0, seq(oid(oidSHA256), null())),
		explicit(1, seq(oid("1.2.840.113549.1.1.8"), seq(oid(oidSHA256), null()))),
		explicit(2, integer(32)))},
	"ECDSA-SHA-1":       {oid: "1.2.840.10045.4.1", hash: crypto.SHA1},
	"ECDSA-SHA-256":     {oid: "1.2.840.10045.4.3.2", hash: crypto.SHA256},
	"ECDSA-SHA-384":     {oid: "1.2.840.10045.4.3.3", hash: crypto.SHA384},
	"ECDSA-SHA-512":     {oid: "1.2.840.10045.4.3.4", hash: crypto.SHA512},
	"Ed25519":           {oid: "1.3.101.112"},
	"Ed448":             {oid: "1.3.101.113", fake: 114},
	"ML-DSA-44":         {oid: "2.16.840.1.101.3.4.3.17"},
	"ML-DSA-65":         {oid: "2.16.840.1.101.3.4.3.18"},
	"ML-DSA-87":         {oid: "2.16.840.1.101.3.4.3.19"},
	"SLH-DSA-SHA2-128s": {oid: "2.16.840.1.101.3.4.3.20", fake: 7856},
	"SLH-DSA-SHA2-256f": {oid: "2.16.840.1.101.3.4.3.25", fake: 49856},
	"unknown":           {oid: oidUnknownSig, fake: 96},
}

func sign(k *key, s sigSpec, msg []byte) ([]byte, error) {
	if s.fake > 0 {
		return random(s.fake), nil
	}
	if k.signer == nil {
		return nil, fmt.Errorf("measure: %s key cannot sign", k.alg)
	}
	var digest []byte
	switch s.hash {
	case crypto.MD5:
		d := md5.Sum(msg) // #nosec G401 -- test data
		digest = d[:]
	case crypto.SHA1:
		d := sha1.Sum(msg) // #nosec G401 -- test data
		digest = d[:]
	case crypto.SHA256:
		d := sha256.Sum256(msg)
		digest = d[:]
	case crypto.SHA384:
		d := sha512.Sum384(msg)
		digest = d[:]
	case crypto.SHA512:
		d := sha512.Sum512(msg)
		digest = d[:]
	}
	switch p := k.signer.(type) {
	case *rsa.PrivateKey:
		if s.pss {
			return rsa.SignPSS(rand.Reader, p, s.hash, digest, &rsa.PSSOptions{SaltLength: 32})
		}
		if s.hash != 0 {
			return rsa.SignPKCS1v15(rand.Reader, p, s.hash, digest)
		}
	case *ecdsa.PrivateKey:
		if s.hash != 0 {
			return ecdsa.SignASN1(rand.Reader, p, digest)
		}
	case *mldsa.PrivateKey:
		return p.Sign(rand.Reader, msg, crypto.Hash(0))
	default:
		if s.hash == 0 {
			return p.Sign(rand.Reader, msg, crypto.Hash(0))
		}
	}
	return nil, fmt.Errorf("measure: %s key does not fit the signature algorithm", k.alg)
}

func name(cn string) []byte { return seq(set(seq(oid("2.5.4.3"), utf8(cn)))) }

func certDate(s, def string) ([]byte, error) {
	if s == "" {
		s = def
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return nil, err
	}
	if t.Year() >= 2050 {
		return tlv(0x18, []byte(t.Format("20060102150405Z"))), nil
	}
	return tlv(0x17, []byte(t.Format("060102150405Z"))), nil
}

// newCert builds the DER certificate described by c.
func newCert(c CertSpec, issuer string, subject, signer *key) ([]byte, error) {
	s, ok := sigSpecs[c.Sig]
	if !ok {
		return nil, fmt.Errorf("measure: unknown signature algorithm %q", c.Sig)
	}
	from, err := certDate(c.NotBefore, "2026-01-01")
	if err != nil {
		return nil, err
	}
	to, err := certDate(c.NotAfter, "2036-01-01")
	if err != nil {
		return nil, err
	}
	alg := seq(oid(s.oid), s.params)
	var exts [][]byte
	if c.CA {
		exts = append(exts, seq(oid("2.5.29.19"), boolean(), octets(seq(boolean()))))
	}
	if len(c.DNS) > 0 {
		var names [][]byte
		for _, d := range c.DNS {
			names = append(names, tlv(0x82, []byte(d)))
		}
		exts = append(exts, seq(oid("2.5.29.17"), octets(seq(names...))))
	}
	var ext []byte
	if len(exts) > 0 {
		ext = explicit(3, seq(exts...))
	}
	serial := new(big.Int).SetBytes(append([]byte{1}, random(15)...))
	tbs := seq(explicit(0, integer(2)), bigint(serial), alg, name(issuer), seq(from, to), name(c.Subject), subject.spki, ext)
	sig, err := sign(signer, s, tbs)
	if err != nil {
		return nil, err
	}
	return seq(tbs, alg, bits(sig)), nil
}
