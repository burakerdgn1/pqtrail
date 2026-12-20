package fingerprint

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"pqtrail/internal/cbom"
)

func unhashableReason(err error) string {
	var u *unhashableError
	if errors.As(err, &u) {
		return u.reason
	}
	return ""
}

func mustUnhashable(t *testing.T, c cbom.Component, reason string) {
	t.Helper()
	_, err := FromComponent(c)
	if !errors.Is(err, ErrUnhashable) {
		t.Fatalf("got %v, want ErrUnhashable (%s)", err, reason)
	}
	if got := unhashableReason(err); got != reason {
		t.Fatalf("reason %q, want %q", got, reason)
	}
}

func linePtr(n int) *int { return &n }

func certComponent(t *testing.T, source, content, spki, loc string) cbom.Component {
	t.Helper()
	raw := []byte(`{
		"type":"cryptographic-asset","bom-ref":"cert-1","name":"X.509",
		"cryptoProperties":{"assetType":"certificate","certificateProperties":{"fingerprint":{"alg":"SHA-256","content":"` + content + `"}}},
		"properties":[{"name":"pqtrail:source","value":"` + source + `"},{"name":"pqtrail:spkiSHA256","value":"` + spki + `"}],
		"evidence":{"occurrences":[{"location":"` + loc + `","line":4,"additionalContext":"x509.certificate"}]}
	}`)
	var c cbom.Component
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestFromComponentCode(t *testing.T) {
	c := cbom.Component{
		BOMRef: "crypto:md5",
		Properties: []cbom.Property{
			{Name: cbom.PropSource, Value: "jsts"},
		},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{
			{Location: "a.js", Line: linePtr(2), Offset: linePtr(1), Symbol: "crypto.createHash", AdditionalContext: "node:crypto.createHash pqtrail:snippet=" + digA},
			{Location: "a.js", Line: linePtr(9), AdditionalContext: "node:crypto.createHash pqtrail:snippet=" + digA},
		}},
	}
	locs, err := FromComponent(c)
	if err != nil {
		t.Fatal(err)
	}
	want := []Location{
		CodeLocation{Path: "a.js", Snippet: digA},
		CodeLocation{Path: "a.js", Snippet: digA},
	}
	if !reflect.DeepEqual(locs, want) {
		t.Fatalf("locations = %#v, want %#v", locs, want)
	}
	canon, err := canonical("crypto:md5", "RULE-A", ruleA, locs)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(canon, []byte(`"line"`)) {
		t.Fatalf("line leaked into canonical JSON: %s", canon)
	}

	moved := c
	moved.Evidence = &cbom.Evidence{Occurrences: []cbom.Occurrence{
		{Location: "a.js", Line: linePtr(40), AdditionalContext: "node:crypto.createHash pqtrail:snippet=" + digA},
		{Location: "a.js", Line: linePtr(41), AdditionalContext: "node:crypto.createHash pqtrail:snippet=" + digA},
	}}
	movedLocs, err := FromComponent(moved)
	if err != nil {
		t.Fatal(err)
	}
	h1, err := Fingerprint(c.BOMRef, "RULE-A", ruleA, locs)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := Fingerprint(moved.BOMRef, "RULE-A", ruleA, movedLocs)
	if err != nil || h1 != h2 {
		t.Fatalf("line change changed the fingerprint: %s vs %s (%v)", h1, h2, err)
	}

	otherPath := c
	otherPath.Evidence = &cbom.Evidence{Occurrences: []cbom.Occurrence{
		{Location: "b.js", AdditionalContext: "node:crypto.createHash pqtrail:snippet=" + digA},
		{Location: "a.js", AdditionalContext: "node:crypto.createHash pqtrail:snippet=" + digA},
	}}
	pathLocs, err := FromComponent(otherPath)
	if err != nil {
		t.Fatal(err)
	}
	h3, err := Fingerprint(c.BOMRef, "RULE-A", ruleA, pathLocs)
	if err != nil || h3 == h1 {
		t.Fatal("path change did not change the fingerprint")
	}
}

func TestFromComponentSnippetTokenWithoutSource(t *testing.T) {
	c := cbom.Component{
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{
			{Location: "a.js", AdditionalContext: "pqtrail:snippet=" + digA},
		}},
	}
	locs, err := FromComponent(c)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(locs, []Location{CodeLocation{Path: "a.js", Snippet: digA}}) {
		t.Fatalf("locations = %#v", locs)
	}
}

func TestFromComponentRejections(t *testing.T) {
	snippet := "node:crypto.createHash pqtrail:snippet=" + digA
	importC := cbom.Component{
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "import"}},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{
			{Location: "A.java", AdditionalContext: snippet},
		}},
	}
	importC.SetProp(propSPKI, bareA)
	mustUnhashable(t, importC, "import")

	mustUnhashable(t, cbom.Component{
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "jsts"}},
		Evidence:   &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: "a.js", AdditionalContext: "node:crypto.createHash"}}},
	}, "missing snippet")

	mustUnhashable(t, cbom.Component{
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "jsts"}},
		Evidence:   &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: "a.js", AdditionalContext: "pqtrail:snippet=sha256:zzzz"}}},
	}, "malformed snippet")

	mustUnhashable(t, cbom.Component{
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "jsts"}},
	}, "missing occurrences")

	noFP := certComponent(t, "keyfile", "", bareA, "a.crt")
	// empty content still unmarshals; rebuild without the fingerprint object
	noFP.CryptoProperties.Extra["certificateProperties"] = []byte(`{"subjectName":"CN=x"}`)
	mustUnhashable(t, noFP, "missing certificate fingerprint")

	badFP := certComponent(t, "keyfile", "abcd", bareA, "a.crt")
	mustUnhashable(t, badFP, "malformed certificate fingerprint")

	mustUnhashable(t, cbom.Component{
		Properties:       []cbom.Property{{Name: cbom.PropSource, Value: "keyfile"}},
		CryptoProperties: &cbom.CryptoProperties{AssetType: "related-crypto-material"},
		Evidence:         &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: "a.pem"}}},
	}, "missing spki")

	mustUnhashable(t, cbom.Component{
		Properties: []cbom.Property{
			{Name: cbom.PropSource, Value: "keyfile"},
			{Name: propSPKI, Value: "ZZ"},
		},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: "a.pem"}}},
	}, "malformed spki")

	mustUnhashable(t, cbom.Component{
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "image"}},
		Evidence:   &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: "img.tar/etc/k.pem"}}},
	}, "malformed image location")

	mustUnhashable(t, cbom.Component{
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "nope"}},
		Evidence:   &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: "a"}}},
	}, "unsupported shape")
}

func TestFromComponentKeyfileCertAndSPKI(t *testing.T) {
	cert := certComponent(t, "keyfile", bareA, bareA[:len(bareA)-1]+"b", "certs/a.crt")
	locs, err := FromComponent(cert)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(locs, []Location{CertLocation{Path: "certs/a.crt", Cert: digA}}) {
		t.Fatalf("bare hex cert = %#v", locs)
	}

	prefixed := certComponent(t, "keyfile", digA, bareA, "certs/a.crt")
	locs, err = FromComponent(prefixed)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(locs, []Location{CertLocation{Path: "certs/a.crt", Cert: digA}}) {
		t.Fatalf("prefixed cert = %#v", locs)
	}

	key := cbom.Component{
		Properties: []cbom.Property{
			{Name: cbom.PropSource, Value: "keyfile"},
			{Name: propSPKI, Value: bareA},
		},
		CryptoProperties: &cbom.CryptoProperties{AssetType: "related-crypto-material"},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{
			{Location: "keys/a.pem", Line: linePtr(1)},
			{Location: "keys/a.pem", Line: linePtr(2)},
		}},
	}
	locs, err = FromComponent(key)
	if err != nil {
		t.Fatal(err)
	}
	want := []Location{
		SPKILocation{Path: "keys/a.pem", SPKI: digA},
		SPKILocation{Path: "keys/a.pem", SPKI: digA},
	}
	if !reflect.DeepEqual(locs, want) {
		t.Fatalf("spki locations = %#v", locs)
	}
	one, err := Fingerprint("k", "R", ruleA, want[:1])
	two, err2 := Fingerprint("k", "R", ruleA, want)
	if err != nil || err2 != nil || one == two {
		t.Fatal("second identical spki location did not change the fingerprint")
	}
}

func TestFromComponentTLS(t *testing.T) {
	c := cbom.Component{
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "tls"}},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{
			{Location: "example.com:443", AdditionalContext: "tls:protocol sni=example.com versions=1.3"},
			{Location: "10.0.0.1:443", AdditionalContext: "tls:protocol"},
		}},
	}
	locs, err := FromComponent(c)
	if err != nil {
		t.Fatal(err)
	}
	want := []Location{
		TLSLocation{Endpoint: "example.com:443", ServerName: "example.com"},
		TLSLocation{Endpoint: "10.0.0.1:443", ServerName: ""},
	}
	if !reflect.DeepEqual(locs, want) {
		t.Fatalf("tls = %#v", locs)
	}
}

func TestFromComponentImage(t *testing.T) {
	cert := certComponent(t, "image", digB, bareA, "app.tar!/etc/tls/cert.pem!/nested")
	locs, err := FromComponent(cert)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(locs, []Location{ImageLocation{Image: "app.tar", Path: "etc/tls/cert.pem!/nested", Fingerprint: digB}}) {
		t.Fatalf("image cert = %#v", locs)
	}

	key := cbom.Component{
		Properties: []cbom.Property{
			{Name: cbom.PropSource, Value: "image"},
			{Name: propSPKI, Value: "sha256:" + bareA},
		},
		CryptoProperties: &cbom.CryptoProperties{AssetType: "related-crypto-material"},
		Evidence:         &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: "app.tar!/etc/k.pem"}}},
	}
	locs, err = FromComponent(key)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(locs, []Location{ImageLocation{Image: "app.tar", Path: "etc/k.pem", Fingerprint: digA}}) {
		t.Fatalf("image key = %#v", locs)
	}

	missing := key
	missing.Properties = []cbom.Property{{Name: cbom.PropSource, Value: "image"}}
	mustUnhashable(t, missing, "missing spki")

	missingCert := certComponent(t, "image", "", bareA, "app.tar!/etc/c.pem")
	missingCert.CryptoProperties.Extra["certificateProperties"] = []byte(`{}`)
	mustUnhashable(t, missingCert, "missing certificate fingerprint")
}
