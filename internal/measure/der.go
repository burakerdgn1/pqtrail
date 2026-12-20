package measure

import (
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// Minimal DER writer. The fixtures need structures that crypto/x509 refuses to
// produce (MD5 signatures, unknown algorithms, key stores), and writing them
// here keeps the fixtures independent of the code under test.

func tlv(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := []byte{tag}
	if n < 0x80 {
		out = append(out, byte(n))
	} else {
		l := binary.BigEndian.AppendUint32(nil, uint32(n)) // #nosec G115 -- fixture sizes
		for l[0] == 0 {
			l = l[1:]
		}
		out = append(append(out, 0x80|byte(len(l))), l...) // #nosec G115 -- at most 4
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func seq(parts ...[]byte) []byte    { return tlv(0x30, parts...) }
func set(parts ...[]byte) []byte    { return tlv(0x31, parts...) }
func octets(parts ...[]byte) []byte { return tlv(0x04, parts...) }
func bits(b []byte) []byte          { return tlv(0x03, []byte{0}, b) }
func utf8(s string) []byte          { return tlv(0x0c, []byte(s)) }
func boolean() []byte               { return []byte{1, 1, 0xff} }
func null() []byte                  { return []byte{5, 0} }

// explicit returns [n] EXPLICIT content.
func explicit(n byte, content ...[]byte) []byte { return tlv(0xa0|n, content...) }

func integer(n int64) []byte { return bigint(big.NewInt(n)) }

func bigint(n *big.Int) []byte { return must(asn1.Marshal(n)) }

func oid(s string) []byte { return must(asn1.Marshal(parseOID(s))) }

func parseOID(s string) asn1.ObjectIdentifier {
	var o asn1.ObjectIdentifier
	for _, f := range strings.Split(s, ".") {
		o = append(o, must(strconv.Atoi(f)))
	}
	return o
}

// must is for values that only a bug in this package can make fail.
func must[T any](v T, err error) T {
	if err != nil {
		panic(fmt.Sprintf("measure: internal error: %v", err))
	}
	return v
}
