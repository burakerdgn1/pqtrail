package keyfiles

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // legacy keys are what the scanner must find
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // JKS integrity digest
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"pqtrail/internal/cbom"
)

// All keys are generated at run time (R5: no private key in the repository).

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

var rsaKey = sync.OnceValue(func() *rsa.PrivateKey { return must(rsa.GenerateKey(rand.Reader, 2048)) })
var ecKey = sync.OnceValue(func() *ecdsa.PrivateKey { return must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)) })

func pemOf(label string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: b})
}

func template() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(0x1234),
		Subject:      pkix.Name{CommonName: "test.invalid", Organization: []string{"Örnek, A.Ş."}},
		NotBefore:    time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		NotAfter:     time.Date(2056, 1, 2, 3, 4, 5, 0, time.UTC),
	}
}

func certFor(key crypto.Signer, alg x509.SignatureAlgorithm) []byte {
	t := template()
	t.SignatureAlgorithm = alg
	return must(x509.CreateCertificate(rand.Reader, t, t, key.Public(), key))
}

func spkiOf(pub any) []byte { return must(x509.MarshalPKIXPublicKey(pub)) }

func octets(parts ...[]byte) []byte { return derTLV(4, parts...) }

// names lists "name" of all components, with the resolution if unresolved.
func names(comps []cbom.Component) []string {
	var out []string
	for _, c := range comps {
		n := c.Name
		if c.Prop(cbom.PropResolution) != "resolved" {
			n += "!"
		}
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func wantNames(t *testing.T, comps []cbom.Component, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := names(comps); !slices.Equal(got, want) {
		t.Errorf("components\n got %q\nwant %q", got, want)
	}
}

func scanOK(t *testing.T, loc string, data []byte) []cbom.Component {
	t.Helper()
	comps, err := ScanBytes(loc, data)
	if err != nil {
		t.Fatalf("ScanBytes: %v", err)
	}
	validate(t, comps)
	return comps
}

func wantReasons(t *testing.T, err error, want ...string) {
	t.Helper()
	var se *ScanError
	if !errors.As(err, &se) || !slices.Equal(se.Reasons, want) {
		t.Errorf("error = %v, want reasons %q", err, want)
	}
}

// validate checks comps against the CycloneDX 1.7 schema and that every
// reference inside a component points to a component of the same set.
func validate(t testing.TB, comps []cbom.Component) {
	t.Helper()
	v := 1
	raw, err := cbom.Marshal(&cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.7", Version: &v, Components: comps})
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Validate(raw); err != nil {
		t.Fatalf("schema: %v", err)
	}
	refs := map[string]bool{}
	for _, c := range comps {
		refs[c.BOMRef] = true
		if c.Prop(propSource) != "keyfile" {
			t.Errorf("%s: no pqtrail:source", c.Name)
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, e := range v {
				if s, ok := e.(string); ok && strings.HasSuffix(k, "Ref") && !refs[s] {
					t.Errorf("dangling %s %q", k, s)
				}
				walk(e)
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		}
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	walk(doc)
}

func find(t *testing.T, comps []cbom.Component, name string) *cbom.Component {
	t.Helper()
	for i := range comps {
		if comps[i].Name == name {
			return &comps[i]
		}
	}
	t.Fatalf("no component %q in %q", name, names(comps))
	return nil
}

// keyFP returns relatedCryptoMaterialProperties.fingerprint.content.
func keyFP(c *cbom.Component) string {
	var fp struct{ Content string }
	_ = json.Unmarshal(c.CryptoProperties.RelatedCryptoMaterialProperties.Extra["fingerprint"], &fp)
	return fp.Content
}

func tool(t *testing.T, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not installed; the same formats are covered by fixtures built in Go", name)
	}
	return p
}

func run(t *testing.T, stdin []byte, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		// Output may contain key material and is not shown.
		t.Skipf("%s %s does not work here: %v (%d bytes on stderr)", name, args[0], err, errb.Len())
	}
	return out.Bytes()
}

// ---- builders for structures Go cannot write ----

func algIDRaw(oid string, params ...[]byte) []byte {
	return derSeq(append([][]byte{derOID(oid)}, params...)...)
}

func pbes2(prf, cipher string) []byte {
	kdf := algIDRaw(oidPBKDF2, derSeq(octets([]byte("saltsalt")), derUint([]byte{0x08, 0x00}), algIDRaw(prf, []byte{5, 0})))
	return algIDRaw(oidPBES2, derSeq(kdf, algIDRaw(cipher, octets(make([]byte, 16)))))
}

const (
	oidHMACSHA256 = "1.2.840.113549.2.9"
	oidAES256CBC  = "2.16.840.1.101.3.4.1.42"
	oidPBE3DES    = "1.2.840.113549.1.12.1.3"
	oidSHA256     = "2.16.840.1.101.3.4.2.1"
)

func encryptedInfo(alg []byte) []byte { return derSeq(alg, octets(bytes.Repeat([]byte{0xA5}, 64))) }

func ctx0(b ...[]byte) []byte { return derTLV(0xA0, b...) }

func bag(oid string, v []byte) []byte { return derSeq(derOID(oid), ctx0(v)) }

func certBag(cert []byte) []byte {
	return bag(oidCertBag, derSeq(derOID(oidX509Cert), ctx0(octets(cert))))
}

func dataInfo(b []byte) []byte { return derSeq(derOID(oidData), ctx0(octets(b))) }

func encInfo(alg []byte) []byte {
	return derSeq(derOID(oidEncryptedData), ctx0(derSeq([]byte{2, 1, 0}, derSeq(derOID(oidData), alg, derTLV(0x80, make([]byte, 48))))))
}

func macSHA256() []byte {
	return derSeq(derSeq(algIDRaw(oidSHA256, []byte{5, 0}), octets(make([]byte, 32))), octets([]byte("saltsalt")), derUint([]byte{0x08, 0x00}))
}

func pfx(mac []byte, infos ...[]byte) []byte {
	return derSeq([]byte{2, 1, 3}, dataInfo(derSeq(infos...)), mac)
}

// ber re-encodes constructed DER values with indefinite lengths and splits
// OCTET STRINGs into constructed ones.
func toBER(b []byte) []byte {
	var out []byte
	for len(b) > 0 {
		t, rest, err := der.next(b)
		if err != nil {
			panic(err)
		}
		switch {
		case t.constructed:
			out = append(out, t.raw[0], 0x80)
			out = append(out, toBER(t.body)...)
			out = append(out, 0, 0)
		case t.is(tagOctetString) && len(t.body) > 1:
			h := len(t.body) / 2
			out = append(out, 0x24, 0x80)
			out = append(out, octets(t.body[:h])...)
			out = append(out, octets(t.body[h:])...)
			out = append(out, 0, 0)
		default:
			out = append(out, t.raw...)
		}
		b = rest
	}
	return out
}

type jksEntry struct {
	tag   uint32
	key   []byte
	certs [][]byte
}

func keystoreBytes(magic uint32, entries ...jksEntry) []byte {
	var b []byte
	u32 := func(n int) { b = binary.BigEndian.AppendUint32(b, uint32(n)) }
	str := func(s string) { b = append(binary.BigEndian.AppendUint16(b, uint16(len(s))), s...) }
	b = binary.BigEndian.AppendUint32(b, magic)
	u32(2)
	u32(len(entries))
	for _, e := range entries {
		u32(int(e.tag))
		str("alias")
		b = append(b, make([]byte, 8)...)
		switch e.tag {
		case 1:
			u32(len(e.key))
			b = append(b, e.key...)
			u32(len(e.certs))
		case 3:
			b = append(b, 0xAC, 0xED, 0, 5)
		}
		for _, c := range e.certs {
			str("X.509")
			u32(len(c))
			b = append(b, c...)
		}
	}
	sum := sha1.Sum(b) //nolint:gosec // format
	return append(b, sum[:]...)
}

func sshStr(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

func sshEdBlob(pub ed25519.PublicKey) []byte { return sshStr([]byte("ssh-ed25519"), pub) }

// opensshKey builds an openssh-key-v1 file around a random private section.
func opensshKey(cipher, kdf string, blob, private []byte) []byte {
	opts := []byte{}
	if kdf == "bcrypt" {
		opts = append(sshStr([]byte("0123456789abcdef")), 0, 0, 0, 24)
	}
	b := append([]byte(opensshMagic), sshStr([]byte(cipher), []byte(kdf), opts)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	return append(b, sshStr(blob, private)...)
}

func dsaKey(t testing.TB) []byte {
	t.Helper()
	var k dsa.PrivateKey
	if err := dsa.GenerateParameters(&k.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(&k, rand.Reader); err != nil {
		t.Fatal(err)
	}
	i := func(v *big.Int) []byte { return derUint(v.Bytes()) }
	return derSeq([]byte{2, 1, 0}, i(k.P), i(k.Q), i(k.G), i(k.Y), i(k.X))
}

func mldsaKey(p mldsa.Parameters) *mldsa.PrivateKey { return must(mldsa.GenerateKey(p)) }

func generateRSA() (*rsa.PrivateKey, error)  { return rsa.GenerateKey(rand.Reader, 2048) }
func generateEC() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }
