package measure

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"math/big"
	"sync"
)

// key is generated key material in the encodings the fixtures need.
type key struct {
	alg     string
	signer  crypto.Signer // nil if the standard library cannot sign with it
	spki    []byte        // SubjectPublicKeyInfo
	pkcs8   []byte        // PrivateKeyInfo
	sec1    []byte        // ECPrivateKey
	secrets [][]byte      // values that must never appear in scanner output
}

// Test-only arcs below an unassigned enterprise number.
const (
	oidUnknownKey = "1.3.6.1.4.1.99999.1.1"
	oidUnknownSig = "1.3.6.1.4.1.99999.2.1"
)

// opaque describes algorithms the standard library cannot generate. Their
// keys are random strings of the right length: only the identifier and the
// structure matter here.
type opaque struct {
	oid      string
	pub, prv int
	wrap     func([]byte) []byte // content of PrivateKeyInfo.privateKey
}

var opaques = map[string]opaque{
	"ed448":             {"1.3.101.113", 57, 57, func(b []byte) []byte { return octets(b) }},
	"x448":              {"1.3.101.111", 56, 56, func(b []byte) []byte { return octets(b) }},
	"ml-kem-512":        {"2.16.840.1.101.3.4.4.1", 800, 64, kemSeed},
	"ml-kem-768":        {"2.16.840.1.101.3.4.4.2", 1184, 64, kemSeed},
	"ml-kem-1024":       {"2.16.840.1.101.3.4.4.3", 1568, 64, kemSeed},
	"slh-dsa-sha2-128s": {"2.16.840.1.101.3.4.3.20", 32, 64, nil},
	"slh-dsa-sha2-256f": {"2.16.840.1.101.3.4.3.25", 64, 128, nil},
	"unknown":           {oidUnknownKey, 48, 48, nil},
}

// kemSeed is the seed alternative of ML-KEM-PrivateKey, [0] IMPLICIT.
func kemSeed(b []byte) []byte { return tlv(0x80, b) }

var (
	keyMu    sync.Mutex
	keyCache = map[string]*key{}
)

// newKey returns the key called name of the given algorithm. Keys are cached
// per process by (alg, name): key generation dominates the running time.
func newKey(alg, name string) (*key, error) {
	keyMu.Lock()
	defer keyMu.Unlock()
	id := alg + "/" + name
	if k, ok := keyCache[id]; ok {
		return k, nil
	}
	k, err := generate(alg)
	if err != nil {
		return nil, err
	}
	k.alg = alg
	keyCache[id] = k
	return k, nil
}

func generate(alg string) (*key, error) {
	curves := map[string]elliptic.Curve{
		"p-224": elliptic.P224(), "p-256": elliptic.P256(), "p-384": elliptic.P384(), "p-521": elliptic.P521(),
	}
	mldsas := map[string]mldsa.Parameters{"ml-dsa-44": mldsa.MLDSA44(), "ml-dsa-65": mldsa.MLDSA65(), "ml-dsa-87": mldsa.MLDSA87()}
	switch alg {
	case "rsa-1024", "rsa-2048", "rsa-3072", "rsa-4096":
		var n int
		if _, err := fmt.Sscanf(alg, "rsa-%d", &n); err != nil {
			return nil, err
		}
		p, err := rsa.GenerateKey(rand.Reader, n)
		if err != nil {
			return nil, err
		}
		return fromStd(p, p.Public(), p, p.D.Bytes(), p.Primes[0].Bytes(), p.Primes[1].Bytes())
	case "p-224", "p-256", "p-384", "p-521":
		p, err := ecdsa.GenerateKey(curves[alg], rand.Reader)
		if err != nil {
			return nil, err
		}
		d, err := p.Bytes()
		if err != nil {
			return nil, err
		}
		k, err := fromStd(p, p.Public(), p, d)
		if err != nil {
			return nil, err
		}
		k.sec1, err = x509.MarshalECPrivateKey(p)
		return k, err
	case "ed25519":
		_, p, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return fromStd(p, p.Public(), p, p.Seed())
	case "x25519":
		p, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return fromStd(p, p.Public(), nil, p.Bytes())
	case "ml-dsa-44", "ml-dsa-65", "ml-dsa-87":
		p, err := mldsa.GenerateKey(mldsas[alg])
		if err != nil {
			return nil, err
		}
		return fromStd(p, p.Public(), p, p.Bytes())
	case "secp256k1":
		return secp256k1Key(), nil
	}
	o, ok := opaques[alg]
	if !ok {
		return nil, fmt.Errorf("measure: unknown key algorithm %q", alg)
	}
	pub, prv := random(o.pub), random(o.prv)
	inner := prv
	if o.wrap != nil {
		inner = o.wrap(prv)
	}
	return &key{
		spki:    seq(seq(oid(o.oid)), bits(pub)),
		pkcs8:   seq(integer(0), seq(oid(o.oid)), octets(inner)),
		secrets: [][]byte{prv},
	}, nil
}

func fromStd(priv, pub any, s crypto.Signer, secrets ...[]byte) (*key, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	p8, err := x509.MarshalPKCS8PrivateKey(priv)
	return &key{signer: s, spki: spki, pkcs8: p8, secrets: secrets}, err
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return b
}

const (
	oidECPublicKey = "1.2.840.10045.2.1"
	oidSecp256k1   = "1.3.132.0.10"
)

// secp256k1Key generates a key on a curve crypto/elliptic does not have. The
// arithmetic is plain affine math/big: slow, not constant time, test data only.
func secp256k1Key() *key {
	hex := func(s string) *big.Int { n, _ := new(big.Int).SetString(s, 16); return n }
	p := hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
	gx := hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	gy := hex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
	type point struct{ x, y *big.Int } // x == nil: infinity
	add := func(a, b point) point {
		if a.x == nil {
			return b
		}
		if b.x == nil {
			return a
		}
		var num, den *big.Int
		if a.x.Cmp(b.x) == 0 {
			if a.y.Cmp(b.y) != 0 {
				return point{}
			}
			num = new(big.Int).Mul(big.NewInt(3), new(big.Int).Mul(a.x, a.x))
			den = new(big.Int).Lsh(a.y, 1)
		} else {
			num, den = new(big.Int).Sub(b.y, a.y), new(big.Int).Sub(b.x, a.x)
		}
		l := new(big.Int).Mul(num, new(big.Int).ModInverse(den.Mod(den, p), p))
		x := new(big.Int).Mul(l, l)
		x.Sub(x, a.x).Sub(x, b.x).Mod(x, p)
		y := new(big.Int).Sub(a.x, x)
		y.Mul(y, l).Sub(y, a.y).Mod(y, p)
		return point{x, y}
	}
	d := random(32)
	d[0] &= 0x7f // below the group order
	d[31] |= 1   // not zero
	q, g, k := point{}, point{gx, gy}, new(big.Int).SetBytes(d)
	for i := k.BitLen() - 1; i >= 0; i-- {
		q = add(q, q)
		if k.Bit(i) == 1 {
			q = add(q, g)
		}
	}
	pub := append([]byte{4}, append(q.x.FillBytes(make([]byte, 32)), q.y.FillBytes(make([]byte, 32))...)...)
	alg := seq(oid(oidECPublicKey), oid(oidSecp256k1))
	return &key{
		spki:    seq(alg, bits(pub)),
		pkcs8:   seq(integer(0), alg, octets(seq(integer(1), octets(d), explicit(1, bits(pub))))),
		sec1:    seq(integer(1), octets(d), explicit(0, oid(oidSecp256k1)), explicit(1, bits(pub))),
		secrets: [][]byte{d},
	}
}
