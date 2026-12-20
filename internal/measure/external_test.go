package measure

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"hash"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The encrypted fixtures are decrypted here with code that does not come from
// this package where possible. Checks with openssl, keytool and ssh-keygen are
// an extra and are skipped if the tool is missing.

func storeFixture(t *testing.T, storeType string, withKey bool) (k *key, cert, store []byte) {
	t.Helper()
	k, err := newKey("rsa-2048", "external")
	if err != nil {
		t.Fatal(err)
	}
	b := &builder{keys: map[string]*key{"a": k}, certs: map[string][]byte{}}
	if cert, err = newCert(CertSpec{Subject: "x.corpus.test", Sig: "RSASSA-PKCS1-SHA-256"}, "x.corpus.test", k, k); err != nil {
		t.Fatal(err)
	}
	b.certs["a"] = cert
	s := StoreSpec{Type: storeType, Certs: []string{"a"}}
	if withKey {
		s.Key = "a"
	}
	if store, err = b.store(s); err != nil {
		t.Fatal(err)
	}
	return k, cert, store
}

// TestPKCS12KDFFirstBlock compares the key derivation with a separate, direct
// computation of its first block. Longer outputs are covered by openssl.
func TestPKCS12KDFFirstBlock(t *testing.T) {
	salt := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	// For n <= hash size the derivation is H^r(D || S || P) without feedback.
	repeat := func(b []byte, n int) []byte { return bytes.Repeat(b, n/len(b)+1)[:n] }
	pw := append(utf16BE(password), 0, 0)
	in := append(repeat([]byte{3}, 64), repeat(salt, 64)...)
	in = append(in, repeat(pw, (len(pw)+63)/64*64)...)
	for range iterations {
		s := sha1.Sum(in)
		in = s[:]
	}
	if got := pkcs12KDF(func() hash.Hash { return sha1.New() }, salt, 3, 20); !bytes.Equal(got, in) {
		t.Errorf("got %x want %x", got, in)
	}
}

// TestJKSDecrypts reads a JKS file back along the format description.
func TestJKSDecrypts(t *testing.T) {
	k, cert, b := storeFixture(t, "jks", true)
	body, mac := b[:len(b)-20], b[len(b)-20:]
	pw := utf16BE(password)
	if s := sha1.Sum(append(append(bytes.Clone(pw), "Mighty Aphrodite"...), body...)); !bytes.Equal(s[:], mac) {
		t.Fatal("integrity digest is wrong")
	}
	if hex.EncodeToString(b[:16]) != "feedfeed"+"00000002"+"00000001"+"00000001" {
		t.Fatalf("header %x", b[:16])
	}
	p := b[16:]
	p = p[2+int(binary.BigEndian.Uint16(p))+8:] // alias and date
	n := binary.BigEndian.Uint32(p)
	var epki struct {
		Alg  algID
		Data []byte
	}
	if !exact(p[4:4+n], &epki) || epki.Alg.OID.String() != "1.3.6.1.4.1.42.2.17.1.1" {
		t.Fatal("key entry is not an EncryptedPrivateKeyInfo")
	}
	stream, ct := epki.Data[:20], epki.Data[20:len(epki.Data)-20]
	var plain []byte
	for len(ct) > 0 {
		s := sha1.Sum(append(bytes.Clone(pw), stream...))
		stream = s[:]
		m := min(20, len(ct))
		for i := range m {
			plain = append(plain, ct[i]^stream[i])
		}
		ct = ct[m:]
	}
	if !bytes.Equal(plain, k.pkcs8) {
		t.Error("the key does not decrypt")
	}
	if !bytes.Contains(p[4+n:], cert) {
		t.Error("the chain is missing")
	}
}

// TestCertificateSignatures verifies that certificates are really signed by
// their issuers, for every algorithm the standard library accepts.
func TestCertificateSignatures(t *testing.T) {
	for _, tc := range [][2]string{
		{"rsa-2048", "RSASSA-PKCS1-SHA-256"}, {"rsa-2048", "RSASSA-PKCS1-SHA-384"}, {"rsa-2048", "RSASSA-PKCS1-SHA-512"},
		{"rsa-2048", "RSA-PSS-SHA-256"}, {"p-256", "ECDSA-SHA-256"}, {"p-384", "ECDSA-SHA-384"}, {"p-521", "ECDSA-SHA-512"},
		{"ed25519", "Ed25519"}, {"ml-dsa-44", "ML-DSA-44"}, {"ml-dsa-65", "ML-DSA-65"}, {"ml-dsa-87", "ML-DSA-87"},
	} {
		ca, err := newKey(tc[0], "external")
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := newKey("p-256", "external-leaf")
		if err != nil {
			t.Fatal(err)
		}
		caDER, err1 := newCert(CertSpec{Subject: "CA", Sig: tc[1], CA: true}, "CA", ca, ca)
		leafDER, err2 := newCert(CertSpec{Subject: "leaf", Sig: tc[1], DNS: []string{"leaf.corpus.test"}}, "CA", leaf, ca)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		caCert, err1 := x509.ParseCertificate(caDER)
		leafCert, err2 := x509.ParseCertificate(leafDER)
		if err1 != nil || err2 != nil {
			t.Fatal(tc, err1, err2)
		}
		if err := leafCert.CheckSignatureFrom(caCert); err != nil {
			t.Errorf("%v: %v", tc, err)
		}
		if !caCert.IsCA || leafCert.DNSNames[0] != "leaf.corpus.test" {
			t.Errorf("%v: extensions are missing", tc)
		}
	}
}

func tool(t *testing.T, name string, args ...string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("optional check skipped: %s is not installed", name)
	}
	out, err := exec.CommandContext(t.Context(), p, args...).CombinedOutput()
	if err != nil {
		if name == "keytool" && bytes.Contains(out, []byte("Java Runtime")) {
			t.Skip("optional check skipped: no Java runtime behind keytool")
		}
		t.Fatalf("%s %s: %v\n%s", name, args[0], err, out)
	}
	return string(out)
}

func write(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExternalOpenSSL(t *testing.T) {
	const pass = "pass:" + password
	t.Run("pkcs12", func(t *testing.T) {
		_, _, b := storeFixture(t, "pkcs12", true)
		out := tool(t, "openssl", "pkcs12", "-in", write(t, b), "-passin", pass, "-noenc", "-info")
		for _, s := range []string{"PBES2, PBKDF2, AES-256-CBC, Iteration 2048, PRF hmacWithSHA256", "BEGIN CERTIFICATE", "BEGIN PRIVATE KEY"} {
			if !strings.Contains(out, s) {
				t.Errorf("missing %q", s)
			}
		}
	})
	t.Run("pkcs12-3des", func(t *testing.T) {
		_, _, b := storeFixture(t, "pkcs12-3des", true)
		out := tool(t, "openssl", "pkcs12", "-in", write(t, b), "-passin", pass, "-noenc", "-info")
		if !strings.Contains(out, "pbeWithSHA1And3-KeyTripleDES-CBC") || !strings.Contains(out, "BEGIN PRIVATE KEY") {
			t.Error("3DES store does not open")
		}
	})
	for _, enc := range []string{"pbes2-aes-256-cbc", "pbes2-aes-128-cbc-sha1"} {
		t.Run(enc, func(t *testing.T) {
			k, err := newKey("p-256", "external")
			if err != nil {
				t.Fatal(err)
			}
			b := &builder{keys: map[string]*key{"a": k}}
			data, _, err := b.part(PartSpec{Key: "a", Format: "pkcs8", Enc: enc})
			if err != nil {
				t.Fatal(err)
			}
			tool(t, "openssl", "pkey", "-in", write(t, data), "-passin", pass, "-noout", "-check")
		})
	}
	t.Run("secp256k1", func(t *testing.T) {
		k, err := newKey("secp256k1", "external")
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range []*pem.Block{{Type: "PRIVATE KEY", Bytes: k.pkcs8}, {Type: "EC PRIVATE KEY", Bytes: k.sec1}} {
			tool(t, "openssl", "pkey", "-in", write(t, pem.EncodeToMemory(b)), "-noout", "-check")
		}
	})
}

func TestExternalKeytool(t *testing.T) {
	for _, typ := range []string{"jks", "jceks"} {
		_, _, b := storeFixture(t, typ, typ == "jks")
		out := tool(t, "keytool", "-list", "-keystore", write(t, b), "-storetype", typ, "-storepass", password)
		if !strings.Contains(out, "1 ") {
			t.Errorf("%s: %s", typ, out)
		}
	}
}

func TestExternalSSHKeygen(t *testing.T) {
	for alg, want := range map[string]string{"ed25519": "ED25519", "rsa-2048": "2048", "p-256": "ECDSA"} {
		k, err := newKey(alg, "external")
		if err != nil {
			t.Fatal(err)
		}
		for _, encrypted := range []bool{false, true} {
			b, err := newOpenSSH(k, encrypted)
			if err != nil {
				t.Fatal(err)
			}
			p := write(t, pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b}))
			if out := tool(t, "ssh-keygen", "-l", "-f", p); !strings.Contains(out, want) {
				t.Errorf("%s: %s", alg, out)
			}
			if !encrypted {
				tool(t, "ssh-keygen", "-y", "-P", "", "-f", p)
			}
		}
	}
}
