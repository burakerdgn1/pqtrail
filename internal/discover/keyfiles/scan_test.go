package keyfiles

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
)

func TestPrivateAndPublicKeys(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	xk := must(ecdh.X25519().GenerateKey(rand.Reader))
	odd := must(rsa.GenerateKey(rand.Reader, 1031)) // size is not a multiple of 8
	cases := []struct {
		alg  string
		size int
		priv any
		pub  any
	}{
		{"RSA-2048", 2048, rsaKey(), &rsaKey().PublicKey},
		{"RSA-1031", 1031, odd, &odd.PublicKey},
		{"ECDSA-P-256", 256, ecKey(), &ecKey().PublicKey},
		{"Ed25519", 256, ed, ed.Public()},
		{"X25519", 256, xk, xk.PublicKey()},
	}
	for _, c := range []elliptic.Curve{elliptic.P224(), elliptic.P384(), elliptic.P521()} {
		k := must(ecdsa.GenerateKey(c, rand.Reader))
		cases = append(cases, struct {
			alg  string
			size int
			priv any
			pub  any
		}{"ECDSA-" + c.Params().Name, c.Params().BitSize, k, &k.PublicKey})
	}
	for p, name := range map[mldsa.Parameters]string{mldsa.MLDSA44(): "ML-DSA-44", mldsa.MLDSA65(): "ML-DSA-65", mldsa.MLDSA87(): "ML-DSA-87"} {
		k := mldsaKey(p)
		cases = append(cases, struct {
			alg  string
			size int
			priv any
			pub  any
		}{name, 0, k, k.PublicKey()})
	}
	for _, c := range cases {
		t.Run(c.alg, func(t *testing.T) {
			p8 := must(x509.MarshalPKCS8PrivateKey(c.priv))
			want := sha256Hex(spkiOf(c.pub))
			files := map[string][]byte{"pem": pemOf("PRIVATE KEY", p8), "der": p8}
			switch k := c.priv.(type) {
			case *rsa.PrivateKey:
				files["pkcs1"] = pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k))
				files["pkcs1 der"] = x509.MarshalPKCS1PrivateKey(k)
			case *ecdsa.PrivateKey:
				files["sec1"] = append(pemOf("EC PARAMETERS", derOID("1.2.840.10045.3.1.7")), pemOf("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(k)))...)
				files["sec1 der"] = must(x509.MarshalECPrivateKey(k))
			}
			for name, data := range files {
				comps := scanOK(t, "k", data)
				wantNames(t, comps, c.alg, "private-key "+c.alg)
				key := find(t, comps, "private-key "+c.alg)
				if got := keyFP(key); got != want {
					t.Errorf("%s: fingerprint %s, want %s", name, got, want)
				}
				size := key.CryptoProperties.RelatedCryptoMaterialProperties.Size
				if (size == nil) != (c.size == 0) || size != nil && *size != c.size {
					t.Errorf("%s: size %v, want %d", name, size, c.size)
				}
			}
			for name, data := range map[string][]byte{"pem": pemOf("PUBLIC KEY", spkiOf(c.pub)), "der": spkiOf(c.pub)} {
				comps := scanOK(t, "k.pub", data)
				wantNames(t, comps, c.alg, "public-key "+c.alg)
				if got := keyFP(find(t, comps, "public-key "+c.alg)); got != want {
					t.Errorf("%s: public fingerprint %s, want %s", name, got, want)
				}
			}
		})
	}
	comps := scanOK(t, "rsa", pemOf("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&rsaKey().PublicKey)))
	if keyFP(find(t, comps, "public-key RSA-2048")) != sha256Hex(spkiOf(&rsaKey().PublicKey)) {
		t.Error("PKCS#1 public key fingerprint differs from the SPKI one")
	}
	scanOK(t, "rsa.der", x509.MarshalPKCS1PublicKey(&rsaKey().PublicKey))
}

// The algorithm assets must be identical to those of the JS/TS scanner.
func TestAlgorithmIdentityMatchesConventions(t *testing.T) {
	zero := 0
	comps := scanOK(t, "k", must(x509.MarshalPKCS8PrivateKey(rsaKey())))
	want := cbom.Component{Name: "RSA-2048", CryptoProperties: &cbom.CryptoProperties{AssetType: "algorithm",
		AlgorithmProperties: &cbom.AlgorithmProperties{Primitive: "pke", ParameterSetIdentifier: "2048", NistQuantumSecurityLevel: &zero}}}
	want.SetProp(cbom.PropResolution, "resolved")
	got := find(t, comps, "RSA-2048")
	if ref := must(cbom.StableRef(&want)); got.BOMRef != ref {
		t.Errorf("RSA-2048 ref %s, want %s", got.BOMRef, ref)
	}
	if got.Prop(cbom.PropKeySize) != "2048" {
		t.Error("no pqtrail:keySize")
	}
}

func TestPostQuantumPrivateKeys(t *testing.T) {
	random := func(n int) []byte { b := make([]byte, n); _, _ = rand.Read(b); return b }
	p8 := func(oid string, key []byte) []byte { return derSeq([]byte{2, 1, 0}, algIDRaw(oid), octets(key)) }
	spki := func(oid string, pub []byte) string { return sha256Hex(derSeq(algIDRaw(oid), derBits(pub))) }
	const mlkem512, mlkem768, mlkem1024 = "2.16.840.1.101.3.4.4.1", "2.16.840.1.101.3.4.4.2", "2.16.840.1.101.3.4.4.3"

	d768 := must(mlkem.GenerateKey768())
	d1024 := must(mlkem.GenerateKey1024())
	exp := random(1632)
	slh := random(64)
	ml := mldsaKey(mldsa.MLDSA65())
	for _, c := range []struct {
		name string
		data []byte
		want string
	}{
		{"ML-KEM-768", p8(mlkem768, derTLV(0x80, d768.Bytes())), spki(mlkem768, d768.EncapsulationKey().Bytes())},
		{"ML-KEM-768", p8(mlkem768, derSeq(octets(d768.Bytes()), octets(random(2400)))), spki(mlkem768, d768.EncapsulationKey().Bytes())},
		{"ML-KEM-1024", p8(mlkem1024, derTLV(0x80, d1024.Bytes())), spki(mlkem1024, d1024.EncapsulationKey().Bytes())},
		{"ML-KEM-512", p8(mlkem512, octets(exp)), spki(mlkem512, exp[768:768+800])},
		{"ML-DSA-65", p8("2.16.840.1.101.3.4.3.18", derSeq(octets(ml.Bytes()), octets(random(4032)))), sha256Hex(spkiOf(ml.PublicKey()))},
		{"ML-DSA-65", p8("2.16.840.1.101.3.4.3.18", octets(random(4032))), ""},
		{"SLH-DSA-SHA2-128s", p8("2.16.840.1.101.3.4.3.20", slh), spki("2.16.840.1.101.3.4.3.20", slh[32:])},
	} {
		comps := scanOK(t, "k", c.data)
		wantNames(t, comps, c.name, "private-key "+c.name)
		if got := keyFP(find(t, comps, "private-key "+c.name)); got != c.want {
			t.Errorf("%s: fingerprint %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCertificate(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ml := mldsaKey(mldsa.MLDSA65())
	for _, c := range []struct {
		der  []byte
		sig  string
		key  string
		same bool
	}{
		{certFor(rsaKey(), x509.SHA256WithRSA), "RSASSA-PKCS1-SHA-256", "RSA-2048", false},
		{certFor(rsaKey(), x509.SHA384WithRSAPSS), "RSA-PSS-SHA-384", "RSA-2048", false},
		{certFor(ecKey(), x509.ECDSAWithSHA256), "ECDSA-SHA-256", "ECDSA-P-256", false},
		{certFor(ed, 0), "Ed25519", "Ed25519", true},
		{certFor(ml, 0), "ML-DSA-65", "ML-DSA-65", true},
	} {
		want := []string{"X.509 " + c.sig, c.sig}
		if !c.same {
			want = append(want, c.key)
		}
		comps := scanOK(t, "c.pem", pemOf("CERTIFICATE", c.der))
		wantNames(t, comps, want...)
		cert := find(t, comps, "X.509 "+c.sig)
		var p map[string]any
		if err := json.Unmarshal(cert.CryptoProperties.Extra["certificateProperties"], &p); err != nil {
			t.Fatal(err)
		}
		parsed := must(x509.ParseCertificate(c.der))
		for k, v := range map[string]any{
			"subjectName": parsed.Subject.ToRDNSequence().String(), "issuerName": parsed.Issuer.ToRDNSequence().String(),
			"notValidBefore": "2026-01-02T03:04:05Z", "notValidAfter": "2056-01-02T03:04:05Z",
			"serialNumber": "1234", "certificateFormat": "X.509",
			"signatureAlgorithmRef": find(t, comps, c.sig).BOMRef, "subjectPublicKeyRef": find(t, comps, c.key).BOMRef,
		} {
			if p[k] != v {
				t.Errorf("%s: %s = %v, want %v", c.sig, k, p[k], v)
			}
		}
		if fp := p["fingerprint"].(map[string]any); fp["content"] != sha256Hex(c.der) {
			t.Error("certificate fingerprint is not the SHA-256 of the DER")
		}
		if cert.Prop(propSPKI) != sha256Hex(parsed.RawSubjectPublicKeyInfo) {
			t.Error("wrong SPKI hash")
		}
		// TLS entry point gives the same assets.
		fromTLS := CertificateComponents("host:443", parsed)
		validate(t, fromTLS)
		wantNames(t, fromTLS, want...)
		if find(t, fromTLS, "X.509 "+c.sig).BOMRef != cert.BOMRef {
			t.Error("CertificateComponents and ScanBytes disagree on the asset")
		}
	}
}

func TestCertificateComponentsDamaged(t *testing.T) {
	if CertificateComponents("x", nil) != nil {
		t.Error("nil certificate")
	}
	for _, raw := range [][]byte{nil, {0x30}, []byte("garbage")} {
		comps := CertificateComponents("x", &x509.Certificate{Raw: raw})
		validate(t, comps)
		wantNames(t, comps, "X.509 UNRESOLVED!")
	}
}

// Certificates that crypto/x509 refuses must still be inventoried.
func TestForeignCertificates(t *testing.T) {
	base := certFor(ecKey(), x509.ECDSAWithSHA256)
	p256 := derOID("1.2.840.10045.3.1.7")
	swap := func(with []byte) []byte {
		k := must(der.seq(must1(der.next(base))))
		tbs := must(der.seq(k[0]))
		var parts [][]byte
		for i, e := range tbs {
			if i == 6 {
				f := must(der.seq(e))
				parts = append(parts, derSeq(derSeq(derOID(oidEC), with), f[1].raw))
				continue
			}
			parts = append(parts, e.raw)
		}
		return derSeq(derSeq(parts...), k[1].raw, k[2].raw)
	}
	if !bytes.Equal(swap(p256), base) {
		t.Fatal("test helper changes the certificate")
	}
	comps := scanOK(t, "bp", swap(derOID("1.3.36.3.3.2.8.1.1.7")))
	wantNames(t, comps, "X.509 ECDSA-SHA-256", "ECDSA-SHA-256", "ECDSA-brainpoolP256r1")

	comps = scanOK(t, "explicit", swap(derSeq([]byte{2, 1, 1})))
	wantNames(t, comps, "X.509 ECDSA-SHA-256", "ECDSA-SHA-256", "UNRESOLVED!")
	if u := find(t, comps, "UNRESOLVED"); u.Prop(propReason) != whyExplicitEC || u.CryptoProperties.OID != oidEC {
		t.Errorf("explicit parameters: %+v", u.Properties)
	}
	comps = scanOK(t, "unknown curve", swap(derOID("1.2.3.4.5")))
	if u := find(t, comps, "UNRESOLVED"); u.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier != "1.2.3.4.5" {
		t.Error("the OID of an unknown curve is lost")
	}
}

func must1(t tlv, _ []byte, err error) tlv { return must(t, err) }

func TestUnknownOIDIsUnresolvedWithOID(t *testing.T) {
	const composite = "1.3.6.1.5.5.7.6.45"
	id := algIDRaw(composite)
	name := derSeq()
	tbs := derSeq(ctx0([]byte{2, 1, 2}), []byte{2, 1, 1}, id, name,
		derSeq(derTLV(tagUTCTime, []byte("260101000000Z")), derTLV(tagUTCTime, []byte("270101000000Z"))), name, derSeq(id, derBits([]byte("key"))))
	comps := scanOK(t, "c", derSeq(tbs, id, derBits([]byte("sig"))))
	wantNames(t, comps, "X.509 UNRESOLVED!", "UNRESOLVED!", "UNRESOLVED!")
	n := 0
	for _, c := range comps {
		if c.Name == unresolved && c.CryptoProperties.OID == composite {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d unresolved algorithms carry the OID, want 2", n)
	}
}

// Every table entry must produce a schema-valid component and a well-formed OID.
func TestTablesAreSchemaValid(t *testing.T) {
	c := &collector{loc: "x", prefix: "t"}
	check := func(oid string) {
		tv := must1(der.next(derOID(oid)))
		if got := must(oidString(tv)); got != oid {
			t.Errorf("OID %s round trips to %s", oid, got)
		}
	}
	for oid, cv := range curves {
		check(oid)
		c.addAlg(ecAlg(cv, false), "a")
		c.addAlg(ecAlg(cv, true), "a")
	}
	for oid, a := range pqAlgs {
		check(oid)
		c.addAlg(a, "a")
	}
	for _, m := range []map[string]string{rsaPKCS1Sigs, ecdsaSigs, dsaSigs} {
		for oid := range m {
			check(oid)
			c.addAlg(signatureAlg(der, algID{oid: oid}), "a")
		}
	}
	for oid, n := range cipherNames {
		check(oid)
		a, ok := cipherAlg(n)
		if !ok {
			t.Errorf("cipher %s unknown", n)
		}
		c.addAlg(a, "a")
	}
	for oid, s := range pbeSchemes {
		check(oid)
		if _, ok := cipherAlg(s.cipher); !ok {
			t.Errorf("cipher %s unknown", s.cipher)
		}
		c.protection(algID{oid: oid}, der, "f")
	}
	for oid, a := range okpAlgs {
		check(oid)
		c.addAlg(a, "a")
	}
	for oid, h := range hmacHashes {
		check(oid)
		c.addAlg(hmacAlg(h), "a")
	}
	for oid := range hashNames {
		check(oid)
	}
	validate(t, c.normalized())
	if n := len(pqAlgs); n != 34 {
		t.Errorf("%d post-quantum OIDs, want 34", n)
	}
}

func TestPEMSeveralBlocksWithLines(t *testing.T) {
	cert := pemOf("CERTIFICATE", certFor(ecKey(), x509.ECDSAWithSHA256))
	key := pemOf("EC PRIVATE KEY", must(x509.MarshalECPrivateKey(ecKey())))
	data := slices.Concat([]byte("subject=x\n"), cert, []byte("\n"), key, cert)
	comps := scanOK(t, "chain.pem", data)
	lines := func(name string) (out []int) {
		for _, o := range find(t, comps, name).Evidence.Occurrences {
			out = append(out, *o.Line)
		}
		return
	}
	n := bytes.Count(cert, []byte("\n"))
	k := bytes.Count(key, []byte("\n"))
	if got, want := lines("X.509 ECDSA-SHA-256"), []int{2, 3 + n + k}; !slices.Equal(got, want) {
		t.Errorf("certificate lines %v, want %v", got, want)
	}
	if got, want := lines("private-key ECDSA-P-256"), []int{3 + n}; !slices.Equal(got, want) {
		t.Errorf("key lines %v, want %v", got, want)
	}
}

func TestPEMInsideOtherText(t *testing.T) {
	p := string(pemOf("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(rsaKey()))))
	lines := strings.Split(strings.TrimSpace(p), "\n")
	js := make([]string, len(lines))
	arr := make([]string, len(lines))
	for i, l := range lines {
		js[i] = "  \"" + l + "\\n\" +"
		arr[i] = "  '" + l + "',"
	}
	for name, text := range map[string]string{
		"json":           string(must(json.Marshal(map[string]string{"private_key": p}))),
		"json in string": string(must(json.Marshal(string(must(json.Marshal(p)))))),
		"yaml":           "key: |\n    " + strings.Join(lines, "\n    ") + "\n",
		"js concat":      "const k =\n" + strings.Join(js, "\n") + "\n  '';",
		"js array":       "const k = [\n" + strings.Join(arr, "\n") + "\n].join('\\n');",
		"template":       "const k = `" + p + "`;",
		"comment":        "// " + strings.Join(lines, "\n// ") + "\n",
		"hash comment":   "# " + strings.Join(lines, "\n# ") + "\n",
		"crlf":           strings.Join(lines, "\r\n"),
		"cr":             strings.Join(lines, "\r"),
		"one line":       strings.Join(lines, " "),
		"env":            `KEY="` + strings.Join(lines, `\n`) + `"`,
		"after NUL":      "\x00\x01\x02" + p,
	} {
		t.Run(name, func(t *testing.T) {
			wantNames(t, scanOK(t, "a.txt", []byte(text)), "RSA-2048", "private-key RSA-2048")
		})
	}
}

func TestEncryptedKeysAreUnresolved(t *testing.T) {
	block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey()), []byte("pw"), x509.PEMCipherAES256) //nolint:staticcheck // legacy format under test
	if err != nil {
		t.Fatal(err)
	}
	comps := scanOK(t, "k", pem.EncodeToMemory(block))
	wantNames(t, comps, "private-key UNRESOLVED!", "AES-256-CBC", "EVP_BytesToKey-MD5")

	comps = scanOK(t, "k", pemOf("ENCRYPTED PRIVATE KEY", encryptedInfo(pbes2(oidHMACSHA256, oidAES256CBC))))
	wantNames(t, comps, "private-key UNRESOLVED!", "AES-256-CBC", "PBKDF2-HMAC-SHA-256")
	key := find(t, comps, "private-key UNRESOLVED")
	if key.Prop(propEnc) != "true" || !strings.Contains(key.Evidence.Occurrences[0].AdditionalContext, "kdf-iterations=2048") {
		t.Errorf("encrypted key: %+v", key)
	}

	comps = scanOK(t, "k", encryptedInfo(algIDRaw(oidPBE3DES, derSeq(octets([]byte("saltsalt")), []byte{2, 1, 9}))))
	wantNames(t, comps, "private-key UNRESOLVED!", "DES-EDE3-CBC", "PKCS12-KDF-SHA-1")

	scrypt := algIDRaw(oidPBES2, derSeq(algIDRaw(oidScrypt, derSeq(octets([]byte("salt")), derUint([]byte{0x40, 0}), []byte{2, 1, 8}, []byte{2, 1, 1})), algIDRaw(oidAES256CBC, octets(make([]byte, 16)))))
	wantNames(t, scanOK(t, "k", encryptedInfo(scrypt)), "private-key UNRESOLVED!", "AES-256-CBC", "scrypt")

	comps = scanOK(t, "k", encryptedInfo(algIDRaw("1.2.3.4")))
	wantNames(t, comps, "private-key UNRESOLVED!", "UNRESOLVED!")
	if find(t, comps, unresolved).CryptoProperties.OID != "1.2.3.4" {
		t.Error("unknown encryption OID is lost")
	}
}

func TestCSR(t *testing.T) {
	csr := must(x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, ecKey()))
	for _, data := range [][]byte{csr, pemOf("CERTIFICATE REQUEST", csr), pemOf("NEW CERTIFICATE REQUEST", csr)} {
		comps := scanOK(t, "r.csr", data)
		wantNames(t, comps, "public-key ECDSA-P-256", "ECDSA-P-256", "ECDSA-SHA-256")
	}
}

func testPFX() []byte {
	cert := certFor(rsaKey(), x509.SHA256WithRSA)
	shrouded := derSeq(bag(oidShroudedBag, encryptedInfo(pbes2(oidHMACSHA256, oidAES256CBC))))
	return pfx(macSHA256(), dataInfo(derSeq(certBag(cert))), encInfo(algIDRaw(oidPBE3DES, derSeq(octets([]byte("saltsalt")), []byte{2, 1, 9}))), dataInfo(shrouded))
}

func TestPKCS12(t *testing.T) {
	want := []string{
		"PKCS#12!", "private-key UNRESOLVED!", "X.509 RSASSA-PKCS1-SHA-256", "RSASSA-PKCS1-SHA-256", "RSA-2048",
		"DES-EDE3-CBC", "PKCS12-KDF-SHA-1", "AES-256-CBC", "PBKDF2-HMAC-SHA-256", "HMAC-SHA-256", "PKCS12-KDF-SHA-256",
	}
	d := testPFX()
	for name, data := range map[string][]byte{"der": d, "ber": toBER(d), "pem": pemOf("PKCS12", d), "pem ber": pemOf("PKCS12", toBER(d))} {
		t.Run(name, func(t *testing.T) { wantNames(t, scanOK(t, "s.p12", data), want...) })
	}
	t.Run("clear", func(t *testing.T) {
		p8 := must(x509.MarshalPKCS8PrivateKey(ecKey()))
		nested := bag(oidSafeBag, derSeq(bag(oidKeyBag, p8)))
		comps := scanOK(t, "s.p12", pfx(nil, dataInfo(derSeq(nested))))
		wantNames(t, comps, "PKCS#12", "private-key ECDSA-P-256", "ECDSA-P-256")
	})
	t.Run("pbmac1", func(t *testing.T) {
		kdf := algIDRaw(oidPBKDF2, derSeq(octets([]byte("salt")), derUint([]byte{8, 0}), []byte{2, 1, 32}, algIDRaw(oidHMACSHA256)))
		mac := derSeq(derSeq(algIDRaw(oidPBMAC1, derSeq(kdf, algIDRaw(oidHMACSHA256))), octets(make([]byte, 32))), octets([]byte("x")))
		wantNames(t, scanOK(t, "s.p12", pfx(mac, dataInfo(derSeq()))), "PKCS#12", "HMAC-SHA-256", "PBKDF2-HMAC-SHA-256")
	})
	t.Run("damaged bag", func(t *testing.T) {
		comps, err := ScanBytes("s.p12", pfx(macSHA256(), dataInfo(derSeq(certBag([]byte("nope")), certBag(certFor(ecKey(), 0))))))
		wantReasons(t, err, issuePartial)
		find(t, comps, "X.509 ECDSA-SHA-256")
	})
	t.Run("signed mode", func(t *testing.T) {
		comps, err := ScanBytes("s.p12", derSeq([]byte{2, 1, 3}, derSeq(derOID(oidSignedData), ctx0(derSeq()))))
		wantReasons(t, err, issuePartial)
		wantNames(t, comps, "PKCS#12!")
	})
}

func TestKeystores(t *testing.T) {
	cert := certFor(rsaKey(), x509.SHA256WithRSA)
	certNames := []string{"X.509 RSASSA-PKCS1-SHA-256", "RSASSA-PKCS1-SHA-256", "RSA-2048", "SHA-1"}
	trust := keystoreBytes(magicJKS, jksEntry{tag: 2, certs: [][]byte{cert}})
	wantNames(t, scanOK(t, "cacerts", trust), append(certNames, "JKS")...)

	key := jksEntry{tag: 1, key: encryptedInfo(algIDRaw(oidJKS, []byte{5, 0})), certs: [][]byte{cert, cert}}
	comps := scanOK(t, "s.jks", keystoreBytes(magicJKS, key, jksEntry{tag: 2, certs: [][]byte{cert}}))
	wantNames(t, comps, append(certNames, "JKS!", "private-key UNRESOLVED!", "JKS-KeyProtector")...)

	key.key = encryptedInfo(algIDRaw(oidJCEKS, derSeq(octets([]byte("saltsalt")), []byte{2, 1, 20})))
	comps, err := ScanBytes("s.jceks", keystoreBytes(magicJCEKS, key, jksEntry{tag: 3}))
	wantReasons(t, err, issuePartial)
	wantNames(t, comps, append(certNames, "JCEKS!", "private-key UNRESOLVED!", "DES-EDE3-CBC", "JCEKS-PBE-MD5", "secret-key UNRESOLVED!")...)

	_, err = ScanBytes("s.jks", trust[:len(trust)-100])
	wantReasons(t, err, issuePartial)
}

func TestOpenSSH(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	spki := sha256Hex(spkiOf(pub))
	plain := pemOf("OPENSSH PRIVATE KEY", opensshKey("none", "none", sshEdBlob(pub), make([]byte, 64)))
	comps := scanOK(t, "id", plain)
	wantNames(t, comps, "private-key Ed25519", "Ed25519")
	if keyFP(find(t, comps, "private-key Ed25519")) != spki {
		t.Error("OpenSSH fingerprint is not the SPKI fingerprint")
	}
	comps = scanOK(t, "id", pemOf("OPENSSH PRIVATE KEY", opensshKey("aes256-ctr", "bcrypt", sshEdBlob(pub), make([]byte, 64))))
	wantNames(t, comps, "private-key Ed25519", "Ed25519", "AES-256-CTR", "bcrypt")
	if find(t, comps, "private-key Ed25519").Prop(propEnc) != "true" {
		t.Error("not marked encrypted")
	}

	rk := &rsaKey().PublicKey
	e := binary.BigEndian.AppendUint32(nil, uint32(rk.E))[1:]
	rsaBlob := sshStr([]byte("ssh-rsa"), e, append([]byte{0}, rk.N.Bytes()...))
	ecBlob := sshStr([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), must(ecKey().PublicKey.Bytes()))
	b64 := base64.StdEncoding.EncodeToString
	text := fmt.Sprintf("# keys\nfrom=\"10.0.0.1\" ssh-rsa %s a@b\nhost ecdsa-sha2-nistp256 %s\nssh-ed25519 %s\n", b64(rsaBlob), b64(ecBlob), b64(sshEdBlob(pub)))
	comps = scanOK(t, "authorized_keys", []byte(text))
	wantNames(t, comps, "public-key RSA-2048", "RSA-2048", "public-key ECDSA-P-256", "ECDSA-P-256", "public-key Ed25519", "Ed25519")
	k := find(t, comps, "public-key RSA-2048")
	if keyFP(k) != sha256Hex(spkiOf(rk)) || *k.Evidence.Occurrences[0].Line != 2 {
		t.Error("wrong RSA fingerprint or line")
	}
	if keyFP(find(t, comps, "public-key ECDSA-P-256")) != sha256Hex(spkiOf(&ecKey().PublicKey)) {
		t.Error("wrong EC fingerprint")
	}
	comps, err := ScanBytes("README.md", []byte("add `ssh-rsa AAAAB3Nza...` to the file"))
	wantReasons(t, err, issueMarker)
	wantNames(t, comps)
}

func TestLegacyStructures(t *testing.T) {
	wantNames(t, scanOK(t, "k", pemOf("DSA PRIVATE KEY", dsaKey(t))), "DSA-1024", "private-key DSA-1024")
	p := rsaKey().N.Bytes()
	wantNames(t, scanOK(t, "dh.pem", pemOf("DH PARAMETERS", derSeq(derUint(p), []byte{2, 1, 2}))), "DH-2048")
	// {p, g} without a label could be anything.
	_, err := ScanBytes("dh", derSeq(derUint(p), []byte{2, 1, 2}))
	wantReasons(t, err, issueUnsupported)

	sec1 := derSeq([]byte{2, 1, 1}, octets(make([]byte, 32)), ctx0(derOID("1.3.132.0.10")), derTLV(0xA1, derBits([]byte{4, 1, 2})))
	comps := scanOK(t, "k", pemOf("EC PRIVATE KEY", sec1))
	wantNames(t, comps, "ECDSA-secp256k1", "private-key ECDSA-secp256k1")
	if find(t, comps, "private-key ECDSA-secp256k1").Prop(propFPSource) != "embedded" {
		t.Error("an unverified public key must be marked")
	}
	pss := derSeq(algIDRaw(oidRSAPSS), derBits(x509.MarshalPKCS1PublicKey(&rsaKey().PublicKey)))
	wantNames(t, scanOK(t, "k", pss), "RSA-PSS-2048", "public-key RSA-PSS-2048")
}

func TestUnreadableIsReported(t *testing.T) {
	cert := certFor(ecKey(), 0)
	whole := string(pemOf("CERTIFICATE", cert))
	for _, c := range []struct {
		loc    string
		data   []byte
		reason string
	}{
		{"cut.pem", []byte(whole[:len(whole)/2]), issueMalformed},
		{"a.txt", []byte(strings.Replace(whole, "MII", "!!!", 1)), issueMalformed},
		{"bad.pem", pemOf("CERTIFICATE", []byte("not a certificate")), issueMalformed},
		{"cut.der", cert[:len(cert)/2], issueMalformed},
		{"tail.der", append(slices.Clone(cert), 'x', 'y', 'z'), issueMalformed},
		{"crl.pem", pemOf("X509 CRL", derSeq(derSeq(algIDRaw(oidRSA), derSeq(), derTLV(23, []byte("260101000000Z"))), algIDRaw(oidRSA), derBits(nil))), issueUnsupported},
		{"x.p7b", derSeq(derOID(oidSignedData), ctx0(derSeq())), issueUnsupported},
		{"pgp.asc", pemOf("PGP PUBLIC KEY BLOCK", []byte("x")), issueUnsupported},
		{"main.go", []byte(`const begin = "-----BEGIN CERTIFICATE-----"`), issueMarker},
		{"doc.md", []byte("-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"), issueMarker},
		{"server.key", []byte("hello"), issueUnrecognized},
		{"empty.pem", nil, issueUnrecognized},
		{"big", make([]byte, MaxDataBytes+1), reasonTooLarge},
	} {
		comps, err := ScanBytes(c.loc, c.data)
		validate(t, comps)
		wantReasons(t, err, c.reason)
	}
	for _, s := range []string{"", "0", "0.1.0\n", "hello", "-----BEGIN %s-----", "0" + strings.Repeat(".", 47)} {
		if comps, err := ScanBytes("a.txt", []byte(s)); comps != nil || err != nil {
			t.Errorf("%q: %v %v", s, comps, err)
		}
	}
}

func TestHostileNames(t *testing.T) {
	attr := func(tag byte, v []byte) []byte { return derTLV(0x31, derSeq(derOID("2.5.4.3"), derTLV(tag, v))) }
	for _, c := range []struct {
		raw  []byte
		want string
	}{
		{derSeq(attr(tagUTF8, []byte("a,b+c"))), `CN=a\,b\+c`},
		{derSeq(attr(tagBMP, []byte{0, 'h', 0x01, 0x5f})), "CN=h\u015f"},
		{derSeq(attr(tagT61, []byte{'h', 0xfc})), "CN=hü"},
		{derSeq(attr(19, []byte("a\x00\n\x1b[31m"))), "CN=a\uFFFD\uFFFD\uFFFD[31m"},
		{derSeq(attr(tagUTF8, []byte("\xff\u202e"))), "CN=\uFFFD\uFFFD"},
		{derSeq(derTLV(0x31, derSeq(derOID("2.5.4.3"), derSeq()))), "CN=?"},
	} {
		got, ok := renderName(must1(der.next(c.raw)))
		if !ok || got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
	long, _ := renderName(must1(der.next(derSeq(attr(tagUTF8, bytes.Repeat([]byte("ş"), 1<<20))))))
	if len(long) > maxNameBytes+20 || !strings.HasSuffix(long, "(truncated)") {
		t.Errorf("long name has %d bytes", len(long))
	}
}

func TestResourceLimits(t *testing.T) {
	deep := append(bytes.Repeat([]byte{0x30, 0x80}, 1<<20), bytes.Repeat([]byte{0, 0}, 1<<20)...)
	_, err := ScanBytes("deep", deep)
	wantReasons(t, err, issueMalformed)

	many := bytes.Repeat([]byte("-----BEGIN CERTIFICATE-----\n"), maxBlocks+5)
	_, err = ScanBytes("many", many)
	wantReasons(t, err, issueLimit, issueMarker)

	var b []byte
	for range maxChildren + 1 {
		b = append(b, 5, 0)
	}
	_, err = ScanBytes("wide", derSeq(b))
	wantReasons(t, err, issueLimit)
}

func TestScanBytesDoesNotKeepOrChangeInput(t *testing.T) {
	data := slices.Concat(pemOf("CERTIFICATE", certFor(rsaKey(), 0)), pemOf("PKCS12", testPFX()))
	before := bytes.Clone(data)
	a := scanOK(t, "x", data)
	if !bytes.Equal(before, data) {
		t.Error("input changed")
	}
	want := must(json.Marshal(a))
	clear(data)
	if !bytes.Equal(want, must(json.Marshal(a))) {
		t.Error("output aliases the input")
	}
	if !bytes.Equal(want, must(json.Marshal(scanOK(t, "x", before)))) {
		t.Error("output is not deterministic")
	}
}

func TestSkipCountersCoverAllReasons(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range skipCounters {
		seen[r] = true
	}
	for _, r := range []string{issueLimit, issueMalformed, issueMarker, issuePartial, issueUnrecognized, issueUnsupported, reasonTooLarge} {
		if !seen[r] {
			t.Errorf("reason %s has no counter", r)
		}
	}
	if len(slices.Collect(maps.Keys(seen))) != len(skipCounters) {
		t.Error("duplicate counter")
	}
}

func TestRareForms(t *testing.T) {
	edPriv := make([]byte, 57)
	edPub := bytes.Repeat([]byte{7}, 57)
	v2 := derSeq([]byte{2, 1, 1}, algIDRaw(oidEd448), octets(octets(edPriv)), derTLV(0x81, []byte{0}, edPub))
	comps := scanOK(t, "k", v2)
	wantNames(t, comps, "Ed448", "private-key Ed448")
	if k := find(t, comps, "private-key Ed448"); keyFP(k) != sha256Hex(derSeq(algIDRaw(oidEd448), derBits(edPub))) || k.Prop(propFPSource) != "embedded" {
		t.Error("public key of a version 2 PKCS#8 file is not used")
	}

	p, one := derUint(rsaKey().N.Bytes()), []byte{2, 1, 1}
	wantNames(t, scanOK(t, "k", derSeq(algIDRaw(oidDSA, derSeq(p, one, one)), derBits(one))), "DSA-2048", "public-key DSA-2048")
	wantNames(t, scanOK(t, "k", derSeq(algIDRaw(oidDHX942, derSeq(p, one)), derBits(one))), "DH-2048", "public-key DH-2048")
	wantNames(t, scanOK(t, "k", derSeq(algIDRaw(oidDSA), derBits(one))), "DSA", "public-key DSA")
	wantNames(t, scanOK(t, "k", derSeq(algIDRaw(oidEC), derBits(one))), "UNRESOLVED!", "public-key UNRESOLVED!")
	wantNames(t, scanOK(t, "k", derSeq(algIDRaw(oidECDH, derOID("1.3.132.0.34")), derBits(one))), "ECDH-P-384", "public-key ECDH-P-384")

	dss := sshStr([]byte("ssh-dss"), append([]byte{0}, rsaKey().N.Bytes()...), []byte{1}, []byte{1}, []byte{1})
	wantNames(t, scanOK(t, "k", []byte("ssh-dss "+base64.StdEncoding.EncodeToString(dss))), "DSA-2048", "public-key DSA-2048")
	comps = scanOK(t, "k", pemOf("OPENSSH PRIVATE KEY", opensshKey("rot13", "md5", dss, nil)))
	wantNames(t, comps, "DSA-2048", "private-key DSA-2048", "UNRESOLVED!", "UNRESOLVED!")

	// Cipher names are free text: only known ones are repeated.
	legacy := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-31337-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----"
	comps = scanOK(t, "k", []byte(legacy))
	wantNames(t, comps, "UNRESOLVED!", "private-key UNRESOLVED!", "EVP_BytesToKey-MD5")
	if bytes.Contains(must(json.Marshal(comps)), []byte("31337")) {
		t.Error("cipher name from the file is repeated")
	}
}

// crypto/x509 ignores trailing bytes inside the outer SEQUENCE (found by
// FuzzCertificate); such a certificate works in TLS and must be reported.
func TestCertificateWithTrailingBytesInside(t *testing.T) {
	outer := must1(der.next(certFor(ecKey(), x509.ECDSAWithSHA256)))
	padded := derSeq(outer.body, []byte("0000000"))
	if _, err := x509.ParseCertificate(padded); err != nil {
		t.Skipf("the standard library has become strict: %v", err)
	}
	wantNames(t, scanOK(t, "c.der", padded), "X.509 ECDSA-SHA-256", "ECDSA-SHA-256", "ECDSA-P-256")
}

// An unreadable name must not hide the certificate.
func TestCertificateWithDamagedName(t *testing.T) {
	k := must(der.seq(must1(der.next(certFor(ecKey(), x509.ECDSAWithSHA256)))))
	tbs := must(der.seq(k[0]))
	var parts [][]byte
	for i, e := range tbs {
		if i == 5 {
			parts = append(parts, derSeq([]byte{2, 1, 1}))
			continue
		}
		parts = append(parts, e.raw)
	}
	comps, err := ScanBytes("", derSeq(derSeq(parts...), k[1].raw, k[2].raw))
	wantReasons(t, err, issueMalformed)
	validate(t, comps)
	cert := find(t, comps, "X.509 ECDSA-SHA-256")
	if bytes.Contains(cert.CryptoProperties.Extra["certificateProperties"], []byte("subjectName")) {
		t.Error("unreadable subject is reported")
	}
}
