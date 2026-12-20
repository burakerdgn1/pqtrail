package keyfiles

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
)

// check asserts what must hold for any input: no panic (implied), normalised,
// deterministic components with the given location, and only known reasons.
func check(t *testing.T, loc string, data []byte) {
	comps, err := ScanBytes(loc, data)
	if err != nil {
		for _, r := range reasonsOf(err) {
			if !bytes.Contains([]byte(strings.Join(skipCounters, " ")), []byte(r)) {
				t.Fatalf("unknown reason %q", r)
			}
		}
		if len(reasonsOf(err)) == 0 {
			t.Fatalf("error without reasons: %v", err)
		}
	}
	a := must(json.Marshal(comps))
	if len(comps) > 0 {
		v := 1
		raw := must(cbom.Marshal(&cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.7", Version: &v, Components: comps}))
		if err := cbom.Validate(raw); err != nil {
			t.Fatal(err)
		}
	}
	again, _ := ScanBytes(loc, data)
	if !bytes.Equal(a, must(json.Marshal(again))) {
		t.Fatal("not deterministic")
	}
}

func FuzzScanBytes(f *testing.F) {
	cert := certFor(ecKey(), x509.ECDSAWithSHA256)
	f.Add("a.pem", pemOf("CERTIFICATE", cert))
	f.Add("a.der", cert)
	f.Add("k", must(x509.MarshalPKCS8PrivateKey(ecKey())))
	f.Add("k", must(x509.MarshalECPrivateKey(ecKey())))
	f.Add("s.p12", testPFX())
	f.Add("x", toBER(testPFX()))
	f.Add("a.txt", []byte("ssh-rsa AAAAB3NzaC1yc2E= x"))
	f.Fuzz(check)
}

// FuzzDER checks the TLV reader: elements stay inside the input and the
// encoder inverts the DER reader.
func FuzzDER(f *testing.F) {
	f.Add(certFor(ecKey(), 0), false)
	f.Add(toBER(testPFX()), true)
	f.Add([]byte{0x30, 0x80, 0x24, 0x80, 0, 0, 0, 0}, true)
	f.Fuzz(func(t *testing.T, b []byte, isBER bool) {
		d := decoder{ber: isBER}
		v, rest, err := d.next(b)
		if err != nil {
			return
		}
		if len(v.raw)+len(rest) != len(b) || !bytes.Equal(append(bytes.Clone(v.raw), rest...), b) || len(v.body) >= len(v.raw) {
			t.Fatal("element and rest do not add up")
		}
		if !isBER && v.tag < 31 && !bytes.Equal(derTLV(v.raw[0], v.body), v.raw) {
			t.Fatal("DER does not round trip")
		}
		_, _ = d.list(v.body)
		if o, err := d.octets(v); err == nil && len(o) > len(v.body) {
			t.Fatal("octets grew")
		}
		if s, err := oidString(v); err == nil && !isBER && !bytes.Equal(derOID(s), v.raw) {
			t.Fatalf("OID %s does not round trip", s)
		}
		_, _ = d.algID(v)
	})
}

func FuzzCertificate(f *testing.F) {
	f.Add(certFor(ecKey(), x509.ECDSAWithSHA256))
	f.Add(certFor(rsaKey(), x509.SHA256WithRSAPSS))
	f.Fuzz(func(t *testing.T, b []byte) {
		comps := CertificateComponents("h:1", &x509.Certificate{Raw: b})
		if len(comps) == 0 {
			t.Fatal("a certificate disappeared")
		}
		// What the standard library accepts must be understood here too.
		if c, err := x509.ParseCertificate(b); err == nil && bytes.Equal(c.Raw, b) && c.SignatureAlgorithm != 0 {
			for _, k := range comps {
				if k.Name == "X.509 "+unresolved {
					t.Fatalf("certificate with %v is unresolved", c.SignatureAlgorithm)
				}
			}
		}
	})
}

func FuzzPKCS12(f *testing.F) {
	f.Add(testPFX())
	f.Add(toBER(testPFX()))
	f.Add(pfx(nil, dataInfo(derSeq(bag(oidSafeBag, derSeq(bag(oidKeyBag, must(x509.MarshalPKCS8PrivateKey(ecKey())))))))))
	f.Fuzz(func(t *testing.T, b []byte) {
		c := &collector{loc: "x", prefix: "der"}
		c.pkcs12(b)
		if len(c.comps) > 0 && len(c.normalized()) == 0 {
			t.Fatal("components cannot be normalised")
		}
	})
}

func FuzzKeystore(f *testing.F) {
	cert := certFor(ecKey(), 0)
	f.Add(keystoreBytes(magicJKS, jksEntry{tag: 2, certs: [][]byte{cert}}))
	f.Add(keystoreBytes(magicJCEKS, jksEntry{tag: 1, key: encryptedInfo(algIDRaw(oidJCEKS)), certs: [][]byte{cert}}, jksEntry{tag: 3}))
	f.Fuzz(func(t *testing.T, b []byte) {
		if isKeystore(b) {
			check(t, "s.jks", b)
		}
	})
}

func FuzzOpenSSH(f *testing.F) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	f.Add(opensshKey("aes256-ctr", "bcrypt", sshEdBlob(pub), make([]byte, 16)), true)
	f.Add(opensshKey("none", "none", sshEdBlob(pub), make([]byte, 16)), true)
	f.Add(sshEdBlob(pub), false)
	f.Fuzz(func(t *testing.T, b []byte, private bool) {
		if private {
			check(t, "id", pemOf("OPENSSH PRIVATE KEY", b))
			return
		}
		k, ok := sshPublic(b)
		if ok && k.alg.resolved() {
			// The converted key must be readable as SubjectPublicKeyInfo.
			a, valid := spkiAlg(must1(der.next(k.spki)))
			if !valid || a.name != k.alg.name {
				t.Fatalf("SPKI says %q, SSH says %q", a.name, k.alg.name)
			}
		}
		check(t, "id.pub", []byte("ssh-ed25519 "+base64.StdEncoding.EncodeToString(b)))
	})
}

func FuzzPEM(f *testing.F) {
	key := string(pemOf("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(ecKey()))))
	f.Add(key)
	f.Add("x: |\n  " + strings.ReplaceAll(key, "\n", "\n  "))
	f.Add(string(must(json.Marshal(key))))
	f.Add("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----")
	f.Fuzz(func(t *testing.T, s string) { check(t, "a.txt", []byte(s)) })
}
