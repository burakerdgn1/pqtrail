package keyfiles

import (
	"errors"
	"math/bits"
	"strconv"
	"strings"
)

// Limits of the TLV reader.
const (
	maxDepth    = 32     // nesting of indefinite-length and constructed values
	maxChildren = 20_000 // elements of one SEQUENCE
	maxOIDBytes = 64     // encoded length of an OBJECT IDENTIFIER
)

var (
	errTLV   = errors.New("malformed ASN.1")
	errLimit = errors.New("ASN.1 limit exceeded")
)

// Universal tags used here.
const (
	tagInteger     = 2
	tagBitString   = 3
	tagOctetString = 4
	tagOID         = 6
	tagUTF8        = 12
	tagSequence    = 16
	tagSet         = 17
	tagT61         = 20
	tagUTCTime     = 23
	tagGenTime     = 24
	tagUniversal   = 28
	tagBMP         = 30
)

const (
	classUniversal = 0
	classContext   = 2
)

// tlv is one ASN.1 element. raw and body alias the input.
type tlv struct {
	class       int
	tag         int
	constructed bool
	raw         []byte // header and contents (and end-of-contents octets)
	body        []byte
}

func (t tlv) is(tag int) bool        { return t.class == classUniversal && t.tag == tag }
func (t tlv) isSeq() bool            { return t.is(tagSequence) && t.constructed }
func (t tlv) isContext(tag int) bool { return t.class == classContext && t.tag == tag }

// decoder reads DER, or BER (indefinite lengths, non-minimal lengths,
// constructed strings) when ber is set.
type decoder struct{ ber bool }

// next reads the first element of in.
func (d decoder) next(in []byte) (tlv, []byte, error) { return d.read(in, 0) }

func (d decoder) read(in []byte, depth int) (t tlv, rest []byte, err error) {
	if depth > maxDepth {
		return t, nil, errLimit
	}
	if len(in) < 2 {
		return t, nil, errTLV
	}
	b := in[0]
	t.class, t.constructed, t.tag = int(b>>6), b&0x20 != 0, int(b&0x1f)
	p := 1
	if t.tag == 0x1f { // high tag number
		t.tag = 0
		for i := 0; ; i++ {
			if i == 4 || p >= len(in) {
				return t, nil, errTLV
			}
			c := in[p]
			p++
			t.tag = t.tag<<7 | int(c&0x7f)
			if c&0x80 == 0 {
				break
			}
		}
	}
	if p >= len(in) || !d.ber && p > 1 && (t.tag < 0x1f || in[1] == 0x80) {
		return t, nil, errTLV // the second case is a tag that is not minimal
	}
	l := in[p]
	p++
	if l == 0x80 {
		if !d.ber || !t.constructed {
			return t, nil, errTLV
		}
		start := p
		for {
			if len(in)-p < 2 {
				return t, nil, errTLV
			}
			if in[p] == 0 && in[p+1] == 0 {
				t.body, t.raw = in[start:p], in[:p+2]
				return t, in[p+2:], nil
			}
			_, r, err := d.read(in[p:], depth+1)
			if err != nil {
				return t, nil, err
			}
			p = len(in) - len(r)
		}
	}
	n := int(l)
	if l > 0x80 {
		c := int(l & 0x7f)
		if c > 4 || len(in)-p < c {
			return t, nil, errTLV
		}
		n = 0
		for _, x := range in[p : p+c] {
			n = n<<8 | int(x)
		}
		if !d.ber && (n < 0x80 || in[p] == 0) {
			return t, nil, errTLV // not minimal
		}
		p += c
	}
	if n < 0 || n > len(in)-p {
		return t, nil, errTLV
	}
	t.body, t.raw = in[p:p+n], in[:p+n]
	return t, in[p+n:], nil
}

// list reads all elements of body.
func (d decoder) list(body []byte) ([]tlv, error) {
	var out []tlv
	for len(body) > 0 {
		if len(out) == maxChildren {
			return nil, errLimit
		}
		t, rest, err := d.next(body)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		body = rest
	}
	return out, nil
}

// seq reads the elements of a SEQUENCE.
func (d decoder) seq(t tlv) ([]tlv, error) {
	if !t.isSeq() {
		return nil, errTLV
	}
	return d.list(t.body)
}

// lead reads at most n elements of a SEQUENCE and ignores what follows.
// Certificates are read this way: crypto/x509 and thus a TLS client accepts
// them with trailing bytes inside, so they must not get lost here.
func (d decoder) lead(t tlv, n int) ([]tlv, error) {
	if !t.isSeq() {
		return nil, errTLV
	}
	var out []tlv
	for body := t.body; len(body) > 0 && len(out) < n; {
		e, rest, err := d.next(body)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		body = rest
	}
	return out, nil
}

// octets returns the contents of a (BER: possibly constructed) string whose
// segments are OCTET STRINGs. The tag of t itself is the caller's business.
func (d decoder) octets(t tlv) ([]byte, error) { return d.octetsAt(t, 0) }

func (d decoder) octetsAt(t tlv, depth int) ([]byte, error) {
	if !t.constructed {
		return t.body, nil
	}
	if !d.ber {
		return nil, errTLV
	}
	if depth > maxDepth {
		return nil, errLimit
	}
	var out []byte
	for body := t.body; len(body) > 0; {
		s, rest, err := d.next(body)
		if err != nil {
			return nil, err
		}
		if !s.is(tagOctetString) {
			return nil, errTLV
		}
		b, err := d.octetsAt(s, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
		body = rest
	}
	return out, nil
}

// bitString returns the contents of a BIT STRING without unused bits.
func bitString(t tlv) ([]byte, error) {
	if !t.is(tagBitString) || t.constructed || len(t.body) < 1 || t.body[0] != 0 {
		return nil, errTLV
	}
	return t.body[1:], nil
}

// implicitBits returns the contents of an [n] IMPLICIT BIT STRING.
func implicitBits(t tlv) ([]byte, bool) {
	if t.constructed || len(t.body) < 2 || t.body[0] != 0 {
		return nil, false
	}
	return t.body[1:], true
}

// oidString returns the dotted form of an OBJECT IDENTIFIER.
func oidString(t tlv) (string, error) {
	if !t.is(tagOID) || t.constructed || len(t.body) == 0 || len(t.body) > maxOIDBytes {
		return "", errTLV
	}
	var sb strings.Builder
	var v uint64
	first, start := true, true
	for i, c := range t.body {
		if start && c == 0x80 || v > 1<<56 {
			return "", errTLV
		}
		v, start = v<<7|uint64(c&0x7f), false
		if c&0x80 != 0 {
			if i == len(t.body)-1 {
				return "", errTLV
			}
			continue
		}
		if first {
			a := min(v/40, 2)
			sb.WriteString(strconv.FormatUint(a, 10))
			v -= a * 40
			first = false
		}
		sb.WriteByte('.')
		sb.WriteString(strconv.FormatUint(v, 10))
		v, start = 0, true
	}
	return sb.String(), nil
}

// unsigned returns the magnitude bytes (no leading zeros) of a non-negative
// INTEGER.
func unsigned(t tlv) ([]byte, bool) {
	if !t.is(tagInteger) || t.constructed || len(t.body) == 0 || t.body[0]&0x80 != 0 {
		return nil, false
	}
	return trimZeros(t.body), true
}

func trimZeros(b []byte) []byte {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

// bitLen is the bit length of a magnitude without leading zeros.
func bitLen(m []byte) int {
	if len(m) == 0 {
		return 0
	}
	return (len(m)-1)*8 + bits.Len8(m[0])
}

// smallInt returns the value of a non-negative INTEGER below 2^62.
func smallInt(t tlv) (int64, bool) {
	m, ok := unsigned(t)
	if !ok || bitLen(m) > 62 {
		return 0, false
	}
	var v int64
	for _, c := range m {
		v = v<<8 | int64(c)
	}
	return v, true
}

// isInt reports whether t is the INTEGER v.
func isInt(t tlv, v int64) bool {
	n, ok := smallInt(t)
	return ok && n == v
}

// algID is an AlgorithmIdentifier.
type algID struct {
	oid    string
	params *tlv // nil if absent
	raw    []byte
}

func (d decoder) algID(t tlv) (algID, error) {
	k, err := d.lead(t, 2)
	if err != nil {
		return algID{}, err
	}
	if len(k) == 0 {
		return algID{}, errTLV
	}
	o, err := oidString(k[0])
	if err != nil {
		return algID{}, err
	}
	a := algID{oid: o, raw: t.raw}
	if len(k) == 2 {
		a.params = &k[1]
	}
	return a, nil
}

// ---- encoding (public values only) ----

func derTLV(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := []byte{tag}
	if n < 0x80 {
		out = append(out, byte(n))
	} else {
		var l []byte
		for v := n; v > 0; v >>= 8 {
			l = append([]byte{byte(v)}, l...)
		}
		out = append(out, 0x80|byte(len(l))) // #nosec G115 -- at most 8 length bytes
		out = append(out, l...)
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func derSeq(parts ...[]byte) []byte { return derTLV(0x30, parts...) }
func derBits(b []byte) []byte       { return derTLV(0x03, []byte{0}, b) }

func derUint(magnitude []byte) []byte {
	m := trimZeros(magnitude)
	if len(m) == 0 || m[0]&0x80 != 0 {
		return derTLV(0x02, []byte{0}, m)
	}
	return derTLV(0x02, m)
}

// derOID encodes a dotted OID from this package's tables.
func derOID(dotted string) []byte {
	var body []byte
	arcs := strings.Split(dotted, ".")
	vals := make([]uint64, len(arcs))
	for i, a := range arcs {
		vals[i], _ = strconv.ParseUint(a, 10, 64)
	}
	vals[1] += vals[0] * 40
	for _, v := range vals[1:] {
		enc := []byte{byte(v & 0x7f)}
		for v >>= 7; v > 0; v >>= 7 {
			enc = append([]byte{byte(v&0x7f) | 0x80}, enc...)
		}
		body = append(body, enc...)
	}
	return derTLV(0x06, body)
}
