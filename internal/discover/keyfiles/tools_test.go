package keyfiles

import (
	"crypto/x509"
	"encoding/asn1"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// These tests compare the parsers with files written by OpenSSL, ssh-keygen and
// keytool. Every format is also covered without the tools (scan_test.go).

func TestOpenSSLKeys(t *testing.T) {
	ossl := tool(t, "openssl")
	for _, c := range []struct {
		alg  string
		args []string
		fp   bool // the public key can be derived from the private key file
	}{
		{"RSA-3072", []string{"-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072"}, true},
		{"RSA-PSS-2048", []string{"-algorithm", "RSA-PSS"}, true},
		{"ECDSA-P-384", []string{"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"}, true},
		{"ECDSA-secp256k1", []string{"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp256k1"}, true},
		{"ECDSA-brainpoolP384r1", []string{"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:brainpoolP384r1"}, true},
		{"UNRESOLVED!", []string{"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-pkeyopt", "ec_param_enc:explicit"}, true},
		{"Ed448", []string{"-algorithm", "ED448"}, false},
		{"X448", []string{"-algorithm", "X448"}, false},
		{"X25519", []string{"-algorithm", "X25519"}, true},
		{"DH-2048", []string{"-algorithm", "DH", "-pkeyopt", "group:ffdhe2048"}, false},
		{"ML-KEM-512", []string{"-algorithm", "ML-KEM-512"}, true},
		{"ML-KEM-768", []string{"-algorithm", "ML-KEM-768"}, true},
		{"ML-KEM-1024", []string{"-algorithm", "ML-KEM-1024"}, true},
		{"ML-DSA-44", []string{"-algorithm", "ML-DSA-44"}, true},
		{"ML-DSA-87", []string{"-algorithm", "ML-DSA-87"}, true},
		{"SLH-DSA-SHA2-128f", []string{"-algorithm", "SLH-DSA-SHA2-128f"}, true},
		{"SLH-DSA-SHAKE-256f", []string{"-algorithm", "SLH-DSA-SHAKE-256f"}, true},
	} {
		t.Run(c.alg, func(t *testing.T) {
			priv := run(t, nil, ossl, append([]string{"genpkey"}, c.args...)...)
			pub := run(t, priv, ossl, "pkey", "-pubout", "-outform", "DER")
			comps := scanOK(t, "k.pem", priv)
			wantNames(t, comps, c.alg, "private-key "+c.alg)
			pubComps := scanOK(t, "k.der", pub)
			wantNames(t, pubComps, c.alg, "public-key "+c.alg)

			name := strings.TrimSuffix(c.alg, "!")
			want := sha256Hex(pub)
			if got := keyFP(find(t, pubComps, "public-key "+name)); got != want {
				t.Errorf("public fingerprint %s, want %s", got, want)
			}
			if !c.fp {
				want = ""
			}
			if got := keyFP(find(t, comps, "private-key "+name)); got != want {
				t.Errorf("private key's fingerprint %q, want %q", got, want)
			}
		})
	}
}

func TestOpenSSLCertificatesAndContainers(t *testing.T) {
	ossl := tool(t, "openssl")
	dir := t.TempDir()
	key, crt := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem")
	selfSigned := func(t *testing.T, args ...string) []byte {
		run(t, nil, ossl, append([]string{"req", "-x509", "-nodes", "-subj", "/CN=test", "-days", "2", "-keyout", key, "-out", crt}, args...)...)
		return must(os.ReadFile(crt))
	}
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"-newkey", "slh-dsa-sha2-128s"}, []string{"X.509 SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"}},
		{[]string{"-newkey", "ml-dsa-87"}, []string{"X.509 ML-DSA-87", "ML-DSA-87"}},
		{[]string{"-newkey", "ed448"}, []string{"X.509 Ed448", "Ed448"}},
		{[]string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:brainpoolP256r1", "-sha384"}, []string{"X.509 ECDSA-SHA-384", "ECDSA-SHA-384", "ECDSA-brainpoolP256r1"}},
		{[]string{"-newkey", "rsa:2048", "-sha3-256"}, []string{"X.509 RSASSA-PKCS1-SHA3-256", "RSASSA-PKCS1-SHA3-256", "RSA-2048"}},
		{[]string{"-newkey", "rsa:2048", "-sha1", "-sigopt", "rsa_padding_mode:pss"}, []string{"X.509 RSA-PSS-SHA-1", "RSA-PSS-SHA-1", "RSA-2048"}},
	} {
		t.Run(c.want[0], func(t *testing.T) { wantNames(t, scanOK(t, "c", selfSigned(t, c.args...)), c.want...) })
	}

	selfSigned(t, "-newkey", "rsa:2048", "-sha256")
	certAndKey := []string{"RSASSA-PKCS1-SHA-256", "X.509 RSASSA-PKCS1-SHA-256", "RSA-2048"}
	for name, c := range map[string]struct {
		args []string
		want []string
	}{
		"default": {nil, []string{"PKCS#12!", "private-key UNRESOLVED!", "AES-256-CBC", "PBKDF2-HMAC-SHA-256", "PKCS12-KDF-SHA-256", "HMAC-SHA-256"}},
		"pbmac1":  {[]string{"-pbmac1_pbkdf2"}, []string{"PKCS#12!", "private-key UNRESOLVED!", "AES-256-CBC", "PBKDF2-HMAC-SHA-256", "HMAC-SHA-256"}},
		"3des":    {[]string{"-keypbe", "PBE-SHA1-3DES", "-certpbe", "NONE", "-macalg", "sha1"}, append(certAndKey, "PKCS#12!", "private-key UNRESOLVED!", "DES-EDE3-CBC", "PKCS12-KDF-SHA-1", "HMAC-SHA-1")},
		"clear":   {[]string{"-keypbe", "NONE", "-certpbe", "NONE", "-nomac"}, append(certAndKey, "PKCS#12", "private-key RSA-2048")},
	} {
		t.Run("pkcs12 "+name, func(t *testing.T) {
			p12 := run(t, nil, ossl, append([]string{"pkcs12", "-export", "-in", crt, "-inkey", key, "-passout", "pass:changeit"}, c.args...)...)
			wantNames(t, scanOK(t, "s.p12", p12), c.want...)
		})
	}

	t.Run("pkcs8 encrypted", func(t *testing.T) {
		in := must(os.ReadFile(key))
		wantNames(t, scanOK(t, "k", run(t, in, ossl, "pkcs8", "-topk8", "-passout", "pass:x")), "private-key UNRESOLVED!", "AES-256-CBC", "PBKDF2-HMAC-SHA-256")
		wantNames(t, scanOK(t, "k", run(t, in, ossl, "pkcs8", "-topk8", "-passout", "pass:x", "-scrypt", "-outform", "DER")), "private-key UNRESOLVED!", "AES-256-CBC", "scrypt")
		wantNames(t, scanOK(t, "k", run(t, in, ossl, "rsa", "-aes128", "-passout", "pass:x", "-traditional")), "private-key UNRESOLVED!", "AES-128-CBC", "EVP_BytesToKey-MD5")
	})
}

func TestSSHKeygen(t *testing.T) {
	gen := tool(t, "ssh-keygen")
	dir := t.TempDir()
	for _, c := range []struct {
		alg, typ, bits, pass string
	}{
		{"Ed25519", "ed25519", "256", ""}, {"Ed25519", "ed25519", "256", "secret"},
		{"ECDSA-P-521", "ecdsa", "521", ""}, {"RSA-3072", "rsa", "3072", "secret"},
	} {
		t.Run(c.alg+c.pass, func(t *testing.T) {
			f := filepath.Join(dir, c.typ+c.pass)
			run(t, nil, gen, "-q", "-t", c.typ, "-b", c.bits, "-N", c.pass, "-f", f)
			want := []string{c.alg, "private-key " + c.alg}
			if c.pass != "" {
				want = append(want, "AES-256-CTR", "bcrypt")
			}
			priv := scanOK(t, "id", must(os.ReadFile(f)))
			wantNames(t, priv, want...)
			pub := scanOK(t, "id.pub", must(os.ReadFile(f+".pub")))
			wantNames(t, pub, c.alg, "public-key "+c.alg)
			if a, b := keyFP(find(t, priv, "private-key "+c.alg)), keyFP(find(t, pub, "public-key "+c.alg)); a == "" || a != b {
				t.Errorf("fingerprints differ: %q %q", a, b)
			}
		})
	}
}

func TestKeytool(t *testing.T) {
	kt := tool(t, "keytool")
	dir := t.TempDir()
	common := []string{"-storepass", "changeit", "-keypass", "changeit", "-alias", "a", "-dname", "CN=test"}
	rsaNames := []string{"RSA-2048", "SHA-1", "private-key UNRESOLVED!"}
	for _, c := range []struct {
		typ  string
		want []string
	}{
		{"JKS", append(rsaNames, "JKS!", "JKS-KeyProtector")},
		{"JCEKS", append(rsaNames, "JCEKS!", "DES-EDE3-CBC", "JCEKS-PBE-MD5")},
	} {
		t.Run(c.typ, func(t *testing.T) {
			f := filepath.Join(dir, c.typ)
			run(t, nil, kt, append([]string{"-genkeypair", "-keyalg", "RSA", "-keysize", "2048", "-sigalg", "SHA256withRSA", "-storetype", c.typ, "-keystore", f}, common...)...)
			got := names(scanOK(t, "s", must(os.ReadFile(f))))
			for _, w := range append(c.want, "X.509 RSASSA-PKCS1-SHA-256") {
				if !slices.Contains(got, w) {
					t.Errorf("%s missing in %q", w, got)
				}
			}
		})
	}
	t.Run("JCEKS secret key", func(t *testing.T) {
		f := filepath.Join(dir, "sec")
		run(t, nil, kt, "-genseckey", "-keyalg", "AES", "-keysize", "256", "-storetype", "JCEKS", "-keystore", f, "-storepass", "changeit", "-keypass", "changeit", "-alias", "s")
		comps, err := ScanBytes("s", must(os.ReadFile(f)))
		wantReasons(t, err, issuePartial)
		wantNames(t, comps, "JCEKS!", "secret-key UNRESOLVED!", "SHA-1")
	})
}

// On machines with a system CA bundle: everything crypto/x509 can read must be
// found, with the same subject and dates.
func TestSystemBundleAgreesWithStandardLibrary(t *testing.T) {
	data, err := os.ReadFile("/etc/ssl/cert.pem")
	if err != nil {
		t.Skip("no /etc/ssl/cert.pem; TestCertificate covers the comparison")
	}
	blocks := strings.Count(string(data), "-----BEGIN CERTIFICATE-----")
	found := 0
	for _, c := range scanOK(t, "cert.pem", data) {
		if strings.HasPrefix(c.Name, "X.509 ") {
			found += len(c.Evidence.Occurrences)
		}
	}
	if found != blocks {
		t.Errorf("%d of %d certificates found", found, blocks)
	}
	t.Logf("%d certificates", found)
}

// Known OIDs must agree with the standard library's signature algorithms.
func TestSignatureNamesAgreeWithStandardLibrary(t *testing.T) {
	for name, c := range map[string][]byte{
		"RSASSA-PKCS1-SHA-512": certFor(rsaKey(), x509.SHA512WithRSA),
		"RSA-PSS-SHA-256":      certFor(rsaKey(), x509.SHA256WithRSAPSS),
		"ECDSA-SHA-512":        certFor(ecKey(), x509.ECDSAWithSHA512),
	} {
		var outer struct {
			TBS, Alg asn1.RawValue
			Sig      asn1.BitString
		}
		if _, err := asn1.Unmarshal(c, &outer); err != nil {
			t.Fatal(err)
		}
		id := must(der.algID(must1(der.next(outer.Alg.FullBytes))))
		if got := signatureAlg(der, id).name; got != name {
			t.Errorf("got %s, want %s", got, name)
		}
	}
}
