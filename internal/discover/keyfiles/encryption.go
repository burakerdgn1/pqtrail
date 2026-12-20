package keyfiles

import (
	"strconv"
	"strings"
)

// encryptedPKCS8 records an EncryptedPrivateKeyInfo. Nothing about the key
// itself is visible.
func (c *collector) encryptedPKCS8(id algID, d decoder, format string) {
	p := c.protection(id, d, format)
	c.addKey(keyAsset{kind: "private-key", alg: alg{name: unresolved, why: whyEncrypted}, noAlg: true}, format, p)
}

// protection records the algorithms of a password based encryption scheme.
func (c *collector) protection(id algID, d decoder, format string) *protection {
	p := &protection{}
	cipher := unknownAlg("unknown", id.oid, whyUnknownOID)
	if s, ok := pbeSchemes[id.oid]; ok {
		cipher, _ = cipherAlg(s.cipher)
		if bits := rc4KeyBits[id.oid]; bits != "" {
			p.tokens = append(p.tokens, "key-bits="+bits)
		}
		if n, ok := pbeIterations(d, id); ok {
			p.tokens = append(p.tokens, token("kdf-iterations", n))
		}
		if s.kdf != "" {
			c.addAlg(kdfAlg(s.kdf), format+".kdf", p.tokens...)
		}
	} else if id.oid == oidPBES2 {
		cipher = unknownAlg("unknown", id.oid, whyMalformed)
		if kdf, enc, ok := twoAlgs(d, id); ok {
			p.tokens = c.kdf(kdf, d, format)
			cipher = unknownAlg("unknown", enc.oid, whyUnknownOID)
			if name, ok := cipherNames[enc.oid]; ok {
				cipher, _ = cipherAlg(name)
			}
		} else {
			c.issue(issueMalformed)
		}
	}
	p.cipherRef = c.addAlg(cipher, format+".encryption", p.tokens...)
	return p
}

// pbeIterations reads PBEParameter {salt, iterations}.
func pbeIterations(d decoder, id algID) (int64, bool) {
	if id.params == nil {
		return 0, false
	}
	k, err := d.seq(*id.params)
	if err != nil || len(k) != 2 {
		return 0, false
	}
	return smallInt(k[1])
}

// twoAlgs reads parameters that start with two AlgorithmIdentifiers: PBES2
// {kdf, encryption} and PBMAC1 {kdf, mac}.
func twoAlgs(d decoder, id algID) (a, b algID, ok bool) {
	if id.params == nil {
		return a, b, false
	}
	k, err := d.seq(*id.params)
	if err != nil || len(k) != 2 {
		return a, b, false
	}
	a, err1 := d.algID(k[0])
	b, err2 := d.algID(k[1])
	return a, b, err1 == nil && err2 == nil
}

// kdf records a PBES2/PBMAC1 key derivation function and returns its tokens.
func (c *collector) kdf(id algID, d decoder, format string) []string {
	var tokens []string
	a := unknownAlg("kdf", id.oid, whyUnknownOID)
	var k []tlv
	if id.params != nil {
		k, _ = d.seq(*id.params)
	}
	switch id.oid {
	case oidPBKDF2: // salt, iterationCount, keyLength OPTIONAL, prf DEFAULT hmacWithSHA1
		if len(k) < 2 {
			a.why = whyMalformed
			c.issue(issueMalformed)
			break
		}
		if n, ok := smallInt(k[1]); ok {
			tokens = append(tokens, token("kdf-iterations", n))
		}
		prf := oidHMACS1
		if last := k[len(k)-1]; len(k) > 2 && last.isSeq() {
			id, err := d.algID(last)
			if err != nil {
				a.why = whyMalformed
				c.issue(issueMalformed)
				break
			}
			prf = id.oid
		}
		if h, ok := hmacHashes[prf]; ok {
			a = kdfAlg("PBKDF2-HMAC-" + h)
		} else {
			a.family, a.oid = "PBKDF2", prf
		}
	case oidScrypt: // salt, N, r, p, keyLength OPTIONAL
		a = kdfAlg("scrypt")
		if len(k) >= 4 {
			for i, name := range []string{"scrypt-n", "scrypt-r", "scrypt-p"} {
				if n, ok := smallInt(k[i+1]); ok {
					tokens = append(tokens, token(name, n))
				}
			}
		}
	}
	c.addAlg(a, format+".kdf", tokens...)
	return tokens
}

// legacyPEM records an RFC 1423 encrypted PEM key. dek is the DEK-Info value.
func (c *collector) legacyPEM(dek string) {
	const format = "rfc1423"
	name, _, _ := strings.Cut(dek, ",")
	cipher, ok := cipherAlg(strings.ToUpper(strings.TrimSpace(name)))
	if !ok {
		// The name is free text from the file; it is not repeated.
		cipher = unknownAlg("unknown", "", whyUnknownName)
	}
	c.addAlg(kdfAlg("EVP_BytesToKey-MD5"), format+".kdf", "kdf-iterations=1")
	p := &protection{cipherRef: c.addAlg(cipher, format+".encryption")}
	c.addKey(keyAsset{kind: "private-key", alg: alg{name: unresolved, why: whyEncrypted}, noAlg: true}, format, p)
}

func itoa(n int) string { return strconv.Itoa(n) }
