package keyfiles

import "encoding/binary"

const (
	magicJKS   = 0xFEEDFEED
	magicJCEKS = 0xCECECECE
	jksDigest  = 20 // trailing SHA-1
)

func isKeystore(b []byte) bool {
	if len(b) < 12 {
		return false
	}
	m, v := binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])
	return (m == magicJKS || m == magicJCEKS) && (v == 1 || v == 2)
}

// cursor reads length-prefixed binary data.
type cursor struct {
	b   []byte
	bad bool
}

func (r *cursor) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *cursor) u16() int {
	if b := r.take(2); b != nil {
		return int(binary.BigEndian.Uint16(b))
	}
	return 0
}

func (r *cursor) u32() int {
	if b := r.take(4); b != nil {
		return int(binary.BigEndian.Uint32(b))
	}
	return 0
}

// keystore reads JKS and JCEKS. Certificates are stored in clear; private keys
// are EncryptedPrivateKeyInfo structures with Sun specific schemes. A JCEKS
// secret key entry is a serialised Java object without a length, so entries
// after it cannot be found; that is reported as partial.
func (c *collector) keystore(b []byte) string {
	name, format := "JKS", "jks"
	if binary.BigEndian.Uint32(b) == magicJCEKS {
		name, format = "JCEKS", "jceks"
	}
	outer := c.prefix
	c.prefix = format
	defer func() { c.prefix = outer }()

	version := binary.BigEndian.Uint32(b[4:])
	r := &cursor{b: b[8:]}
	count := r.u32()
	sealed, stopped, damaged := false, false, false
	var prot *protection
	cert := func() {
		if version == 2 {
			if t := r.take(r.u16()); string(t) != "X.509" {
				damaged = true
			}
		}
		if d := r.take(r.u32()); !r.bad && !c.certDER(d) {
			damaged = true
		}
	}
	for i := 0; i < count && !r.bad && !stopped && !c.full(); i++ {
		tag := r.u32()
		r.take(r.u16()) // alias
		r.take(8)       // creation date
		if r.bad {
			break
		}
		switch tag {
		case 1:
			sealed = true
			key := r.take(r.u32())
			if !r.bad {
				if p := c.jksKey(key); p == nil {
					damaged = true
				} else if prot == nil {
					prot = p
				}
			}
			for n := r.u32(); n > 0 && !r.bad && !c.full(); n-- {
				cert()
			}
		case 2:
			cert()
		case 3:
			sealed, stopped = true, true
			c.addKey(keyAsset{kind: "secret-key", alg: alg{name: unresolved, why: whyEncrypted}, noAlg: true}, "entry", nil)
		default:
			r.bad = true
		}
	}
	bad := r.bad || damaged || stopped || len(r.b) != jksDigest
	// The store is protected by SHA-1 over password, a fixed string and data.
	c.addAlg(alg{name: "SHA-1", primitive: "hash", family: "SHA-1"}, "integrity")
	c.addContainer(name, !sealed && !bad, prot)
	if bad {
		return issuePartial
	}
	return ""
}

// jksKey records a protected private key entry, nil if it is damaged.
func (c *collector) jksKey(b []byte) *protection {
	t, rest, err := der.next(b)
	if err != nil || len(rest) != 0 {
		return nil
	}
	k, err := der.seq(t)
	if err != nil || len(k) != 2 || !k[1].is(tagOctetString) {
		return nil
	}
	id, err := der.algID(k[0])
	if err != nil {
		return nil
	}
	p := c.protection(id, der, "entry")
	c.addKey(keyAsset{kind: "private-key", alg: alg{name: unresolved, why: whyEncrypted}, noAlg: true}, "entry", p)
	return p
}
