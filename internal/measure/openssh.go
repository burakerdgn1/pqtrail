package measure

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"fmt"
	"math/big"
)

// newOpenSSH encodes k as an openssh-key-v1 blob. With encrypted set, the
// header names aes256-ctr and bcrypt and the private section is random data of
// the right length: bcrypt_pbkdf is not in the standard library and nobody
// may try a password anyway.
func newOpenSSH(k *key, encrypted bool) ([]byte, error) {
	u32 := binary.BigEndian.AppendUint32
	str := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(u32(out, uint32(len(p))), p...) // #nosec G115 -- fixture sizes
		}
		return out
	}
	mpint := func(n *big.Int) []byte {
		b := n.Bytes()
		if len(b) > 0 && b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return str(b)
	}
	var pub, priv []byte
	switch p := k.signer.(type) {
	case ed25519.PrivateKey:
		pk := []byte(p[32:])
		pub = str([]byte("ssh-ed25519"), pk)
		priv = str([]byte("ssh-ed25519"), pk, p)
	case *rsa.PrivateKey:
		e := big.NewInt(int64(p.E))
		pub = append(str([]byte("ssh-rsa")), append(mpint(e), mpint(p.N)...)...)
		priv = str([]byte("ssh-rsa"))
		for _, n := range []*big.Int{p.N, e, p.D, p.Precomputed.Qinv, p.Primes[0], p.Primes[1]} {
			priv = append(priv, mpint(n)...)
		}
	case *ecdsa.PrivateKey:
		curve := map[int]string{256: "nistp256", 384: "nistp384", 521: "nistp521"}[p.Params().BitSize]
		q, err := p.PublicKey.Bytes()
		if err != nil {
			return nil, err
		}
		d, err := p.Bytes()
		if err != nil {
			return nil, err
		}
		head := str([]byte("ecdsa-sha2-"+curve), []byte(curve), q)
		pub, priv = head, append(append([]byte(nil), head...), mpint(new(big.Int).SetBytes(d))...)
	default:
		return nil, fmt.Errorf("measure: no OpenSSH encoding for %s", k.alg)
	}
	check := random(4)
	section := append(append(append([]byte(nil), check...), check...), priv...)
	section = append(section, str([]byte("deploy@corpus"))...)
	cipherName, kdfName, kdfOpts, block := "none", "none", []byte(nil), 8
	if encrypted {
		cipherName, kdfName, block = "aes256-ctr", "bcrypt", 16
		kdfOpts = u32(str(random(16)), 24)
	}
	for i := byte(1); len(section)%block != 0; i++ {
		section = append(section, i)
	}
	if encrypted {
		section = random(len(section))
	}
	out := append([]byte("openssh-key-v1\x00"), str([]byte(cipherName), []byte(kdfName), kdfOpts)...)
	return append(u32(out, 1), str(pub, section)...), nil
}
