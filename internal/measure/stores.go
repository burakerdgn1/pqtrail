package measure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" // #nosec G502 -- legacy key stores are test data
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" // #nosec G505 -- legacy key stores are test data
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"math/big"
	"unicode/utf16"
)

// password protects every encrypted fixture. Scanners must not know, try or
// print it.
const password = "Corpus-Passw0rd-7431"

const (
	oidPBES2      = "1.2.840.113549.1.5.13"
	oidPBKDF2     = "1.2.840.113549.1.5.12"
	oidHMACSHA256 = "1.2.840.113549.2.9"
	oidAES128CBC  = "2.16.840.1.101.3.4.1.2"
	oidAES256CBC  = "2.16.840.1.101.3.4.1.42"
	oidSHA1       = "1.3.14.3.2.26"
	oidPBE3DES    = "1.2.840.113549.1.12.1.3" // pbeWithSHAAnd3-KeyTripleDES-CBC
	oidData       = "1.2.840.113549.1.7.1"
	oidEncData    = "1.2.840.113549.1.7.6"
	oidShrouded   = "1.2.840.113549.1.12.10.1.2"
	oidCertBag    = "1.2.840.113549.1.12.10.1.3"
	oidX509Cert   = "1.2.840.113549.1.9.22.1"
	iterations    = 2048
)

// encryption is an AlgorithmIdentifier with the matching encryption function.
type encryption func(plain []byte) (algID, ciphertext []byte, err error)

var encryptions = map[string]encryption{
	"pbes2-aes-256-cbc":      pbes2(32, oidAES256CBC, true),
	"pbes2-aes-128-cbc-sha1": pbes2(16, oidAES128CBC, false),
	"pkcs12-3des":            pbe3DES,
}

func cbcEncrypt(b cipher.Block, iv, plain []byte) []byte {
	pad := b.BlockSize() - len(plain)%b.BlockSize()
	out := append([]byte(nil), plain...)
	for range pad {
		out = append(out, byte(pad)) // #nosec G115 -- at most one block
	}
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(out, out)
	return out
}

// pbes2 returns PBES2 with PBKDF2. With prf256 the PRF is HMAC-SHA-256;
// otherwise it is the ASN.1 default HMAC-SHA-1, which DER omits.
func pbes2(size int, cipherOID string, prf256 bool) encryption {
	return func(plain []byte) ([]byte, []byte, error) {
		salt, iv := random(16), random(16)
		h, prf := sha1.New, []byte(nil)
		if prf256 {
			h, prf = sha256.New, seq(oid(oidHMACSHA256), null())
		}
		k, err := pbkdf2.Key(h, password, salt, iterations, size)
		if err != nil {
			return nil, nil, err
		}
		b, err := aes.NewCipher(k)
		if err != nil {
			return nil, nil, err
		}
		alg := seq(oid(oidPBES2), seq(
			seq(oid(oidPBKDF2), seq(octets(salt), integer(iterations), prf)),
			seq(oid(cipherOID), octets(iv))))
		return alg, cbcEncrypt(b, iv, plain), nil
	}
}

func pbe3DES(plain []byte) ([]byte, []byte, error) {
	salt := random(8)
	b, err := des.NewTripleDESCipher(pkcs12KDF(sha1.New, salt, 1, 24)) // #nosec G405 -- test data
	if err != nil {
		return nil, nil, err
	}
	return seq(oid(oidPBE3DES), seq(octets(salt), integer(iterations))),
		cbcEncrypt(b, pkcs12KDF(sha1.New, salt, 2, 8), plain), nil
}

// pkcs12KDF is RFC 7292 appendix B.2 for the fixed password.
func pkcs12KDF(h func() hash.Hash, salt []byte, id byte, n int) []byte {
	v := h().BlockSize()
	fill := func(b []byte) []byte {
		out := make([]byte, (len(b)+v-1)/v*v)
		for i := range out {
			out[i] = b[i%len(b)]
		}
		return out
	}
	in := append(fill(salt), fill(append(utf16BE(password), 0, 0))...)
	d := make([]byte, v)
	for i := range d {
		d[i] = id
	}
	mod := new(big.Int).Lsh(big.NewInt(1), uint(v)*8) // #nosec G115 -- block size
	var out []byte
	for len(out) < n {
		a := append(append([]byte(nil), d...), in...)
		for range iterations {
			s := h()
			s.Write(a)
			a = s.Sum(nil)
		}
		out = append(out, a...)
		b := make([]byte, v)
		for i := range b {
			b[i] = a[i%len(a)]
		}
		add := new(big.Int).Add(new(big.Int).SetBytes(b), big.NewInt(1))
		for i := 0; i < len(in); i += v {
			x := new(big.Int).SetBytes(in[i : i+v])
			x.Add(x, add).Mod(x, mod).FillBytes(in[i : i+v])
		}
	}
	return out[:n]
}

func utf16BE(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = binary.BigEndian.AppendUint16(out, u)
	}
	return out
}

// newPKCS12 builds a PFX: certificates in an encryptedData, the private key as
// a shrouded key bag, and a MAC over both.
func newPKCS12(legacy bool, pkcs8 []byte, certs [][]byte) ([]byte, error) {
	enc, h, macOID, saltLen := encryptions["pbes2-aes-256-cbc"], sha256.New, oidSHA256, 16
	if legacy {
		enc, h, macOID, saltLen = pbe3DES, sha1.New, oidSHA1, 8
	}
	var safes, bags [][]byte
	for _, c := range certs {
		bags = append(bags, seq(oid(oidCertBag), explicit(0, seq(oid(oidX509Cert), explicit(0, octets(c))))))
	}
	if len(bags) > 0 {
		alg, ct, err := enc(seq(bags...))
		if err != nil {
			return nil, err
		}
		safes = append(safes, seq(oid(oidEncData), explicit(0, seq(integer(0), seq(oid(oidData), alg, tlv(0x80, ct))))))
	}
	if pkcs8 != nil {
		alg, ct, err := enc(pkcs8)
		if err != nil {
			return nil, err
		}
		bag := seq(oid(oidShrouded), explicit(0, seq(alg, octets(ct))))
		safes = append(safes, seq(oid(oidData), explicit(0, octets(seq(bag)))))
	}
	auth, salt := seq(safes...), random(saltLen)
	m := hmac.New(h, pkcs12KDF(h, salt, 3, h().Size()))
	m.Write(auth)
	return seq(integer(3), seq(oid(oidData), explicit(0, octets(auth))),
		seq(seq(seq(oid(macOID), null()), octets(m.Sum(nil))), octets(salt), integer(iterations))), nil
}

// newJKS builds a Java key store. JCEKS shares the outer format; its private
// key protection is not implemented, so JCEKS fixtures hold certificates only.
func newJKS(jceks bool, pkcs8 []byte, certs [][]byte) ([]byte, error) {
	magic := uint32(0xfeedfeed)
	if jceks {
		magic = 0xcececece
		if pkcs8 != nil {
			return nil, fmt.Errorf("measure: JCEKS with a private key is not supported")
		}
	}
	u32 := binary.BigEndian.AppendUint32
	str := func(b []byte, s string) []byte {
		return append(binary.BigEndian.AppendUint16(b, uint16(len(s))), s...) // #nosec G115 -- short constants
	}
	blob := func(b, v []byte) []byte { return append(u32(b, uint32(len(v))), v...) } // #nosec G115 -- fixture sizes
	const created = 1767225600000                                                    // 2026-01-01
	n := len(certs)
	if pkcs8 != nil {
		n = 1
	}
	b := u32(u32(u32(nil, magic), 2), uint32(n)) // #nosec G115 -- fixture sizes
	if pkcs8 != nil {
		b = binary.BigEndian.AppendUint64(str(u32(b, 1), "server"), created)
		b = blob(b, seq(seq(oid("1.3.6.1.4.1.42.2.17.1.1"), null()), octets(jksProtect(pkcs8))))
		b = u32(b, uint32(len(certs))) // #nosec G115 -- fixture sizes
		for _, c := range certs {
			b = blob(str(b, "X.509"), c)
		}
	} else {
		for i, c := range certs {
			b = binary.BigEndian.AppendUint64(str(u32(b, 2), fmt.Sprintf("ca-%d", i+1)), created)
			b = blob(str(b, "X.509"), c)
		}
	}
	h := sha1.New() // #nosec G401 -- defined by the format
	h.Write(utf16BE(password))
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(b)
	return h.Sum(b), nil
}

// jksProtect is the key protection of the JKS format (SHA-1 key stream).
func jksProtect(plain []byte) []byte {
	pw, salt := utf16BE(password), random(20)
	out, prev := append([]byte(nil), salt...), salt
	for i := 0; i < len(plain); i += 20 {
		d := sha1.Sum(append(append([]byte(nil), pw...), prev...)) // #nosec G401 -- defined by the format
		prev = d[:]
		for j := i; j < min(i+20, len(plain)); j++ {
			out = append(out, plain[j]^prev[j-i])
		}
	}
	sum := sha1.Sum(append(append([]byte(nil), pw...), plain...)) // #nosec G401 -- defined by the format
	return append(out, sum[:]...)
}
