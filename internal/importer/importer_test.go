package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/jcs"
)

func fixture(t testing.TB) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "cbomkit-style.cdx16.json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parse(t testing.TB, raw string) (*cbom.BOM, *Report) {
	t.Helper()
	b, r, err := Parse([]byte(raw), "x.json")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return b, r
}

func doc(rest string) string {
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1` + rest + `}`
}

func text(t testing.TB, b *cbom.BOM) string {
	t.Helper()
	raw, err := cbom.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func find(t testing.TB, b *cbom.BOM, name string) *cbom.Component {
	t.Helper()
	for i := range b.Components {
		if b.Components[i].Name == name {
			return &b.Components[i]
		}
	}
	t.Fatalf("no component %q in %s", name, text(t, b))
	return nil
}

func has(notes []Note, pointer string) bool {
	return slices.ContainsFunc(notes, func(n Note) bool { return n.Pointer == pointer })
}

func TestImportCBOMkitStyle(t *testing.T) {
	b, r, err := Parse(fixture(t), "/home/somebody/secret-project/cbom.json")
	if err != nil {
		t.Fatal(err)
	}
	out := text(t, b)
	if err := cbom.Validate([]byte(out)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "somebody") || r.Source != "cbom.json" {
		t.Error("caller's path entered the CBOM")
	}
	for _, old := range []string{"alg-", "occ-1", `"root"`, "nowhere", `"key"`} {
		if strings.Contains(out, old) {
			t.Errorf("foreign bom-ref %q survived", old)
		}
	}
	if r.Components != 12 || r.CryptoAssets != 10 || r.Merged != 0 || len(b.Components) != 11 {
		t.Errorf("counts: %+v, %d components", r, len(b.Components))
	}
	want := []Renamed{
		{"/components/0", "ECDH", "ECDH-P-256"},
		{"/components/3", "ml-kem", "ML-KEM-768"},
		{"/components/5", "SHA256withRSA", "RSASSA-PKCS1-SHA-256"},
	}
	if !reflect.DeepEqual(r.Renamed, want) {
		t.Errorf("renamed %+v", r.Renamed)
	}
	if len(r.Unrecognized) != 1 || r.Unrecognized[0].Name != "Kyber-768" {
		t.Errorf("unrecognized %+v", r.Unrecognized)
	}
	if !reflect.DeepEqual(r.Tools, []Tool{{"CBOMkit", "2.5.0", "PQCA"}}) {
		t.Errorf("tools %+v", r.Tools)
	}
	for _, p := range []string{"/$schema", "/serialNumber", "/metadata/tools/services/0/endpoints", "/components/0/evidence/occurrences/0/bom-ref", "/dependencies/2/dependsOn/1"} {
		if !has(r.Dropped, p) {
			t.Errorf("drop of %s is not reported: %+v", p, r.Dropped)
		}
	}
	for _, p := range []string{"/specVersion", "/version", "/metadata/properties/1/name", "/components/9/components", "/components/4/cryptoProperties/oid",
		"/components/0/cryptoProperties/algorithmProperties", "/components/0/cryptoProperties/algorithmProperties/cryptoFunctions"} {
		if !has(r.Changed, p) {
			t.Errorf("change of %s is not reported: %+v", p, r.Changed)
		}
	}
	for _, c := range cbom.CryptoAssets(b) {
		if c.Prop(cbom.PropSource) != SourceImport {
			t.Errorf("%s: no import source", c.Name)
		}
	}
	// References follow the assets.
	cert := string(find(t, b, "CN=example").CryptoProperties.Extra["certificateProperties"])
	for _, n := range []string{"RSASSA-PKCS1-SHA-256", "signing-key"} {
		if !strings.Contains(cert, find(t, b, n).BOMRef) {
			t.Errorf("certificate does not refer to %s: %s", n, cert)
		}
	}
	scans, err := cbom.Scans(b)
	if err != nil || len(scans) != 1 || scans[0].Tool != "CBOMkit" || scans[0].Version != "2.5.0" || !scans[0].Imported || scans[0].Target != "example-app" {
		t.Errorf("scans %+v %v", scans, err)
	}
}

// Every algorithm of the JS/TS corpus must come out of an import as the same
// asset, so that both sources end up in one component.
func TestCorpusAssetsKeepTheirIdentity(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "corpus", "jsts", "*", "expected.cbom.json"))
	if err != nil || len(files) < 69 {
		t.Fatalf("%d corpus files, %v", len(files), err)
	}
	seen := map[string]bool{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		own, err := cbom.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := cbom.Normalize(own); err != nil {
			t.Fatal(err)
		}
		imp, rep, err := Parse(raw, f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if len(rep.Renamed) != 0 {
			t.Errorf("%s: canonical names changed: %+v", f, rep.Renamed)
		}
		refs := map[string]bool{}
		for _, c := range imp.Components {
			refs[c.BOMRef] = true
		}
		for _, c := range cbom.CryptoAssets(own) {
			if c.Name == "UNRESOLVED" {
				continue
			}
			seen[c.Name] = true
			if !refs[c.BOMRef] {
				t.Errorf("%s: %s is another asset after import", f, c.Name)
			}
		}
		merged, err := cbom.Merge(own, imp)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, u := range rep.Unrecognized {
			if u.Name != "UNRESOLVED" {
				t.Errorf("%s: %+v", f, u)
			}
		}
		if got := len(cbom.CryptoAssets(merged)); got != len(cbom.CryptoAssets(own))+len(rep.Unrecognized) {
			t.Errorf("%s: %d assets after merge", f, got)
		}
	}
	if len(seen) < 25 {
		t.Errorf("only %d names covered", len(seen))
	}
}

func TestCanonicalAlgorithm(t *testing.T) {
	for _, tt := range []struct{ name, props, want string }{
		{"SHA256", `"primitive":"hash"`, "SHA-256"},
		{"sha2-512", ``, "SHA-512"},
		{"SHA512/256", `"parameterSetIdentifier":"512/256"`, "SHA-512/256"},
		{"SHA3-256", `"parameterSetIdentifier":"256"`, "SHA3-256"},
		{"HmacSHA256", `"primitive":"mac"`, "HMAC-SHA-256"},
		{"HMAC", ``, "HMAC"},
		{"AES128-GCM", `"primitive":"block-cipher"`, "AES-128-GCM"},
		{"AES/CBC/PKCS5Padding", `"parameterSetIdentifier":"256"`, "AES-256-CBC"},
		{"AES", `"parameterSetIdentifier":"128","mode":"gcm","primitive":"ae"`, "AES-128-GCM"},
		{"3DES-CBC", ``, "DES-EDE3-CBC"},
		{"RSA", `"padding":"oaep","primitive":"pke"`, "RSA-OAEP"},
		{"RSA", `"parameterSetIdentifier":"3072"`, "RSA-3072"},
		{"SHA1withRSA", ``, "RSASSA-PKCS1-SHA-1"},
		{"RS256", ``, "RSASSA-PKCS1-SHA-256"},
		{"SHA1withECDSA", ``, "ECDSA-SHA-1"},
		{"ECDSA-prime256v1", ``, "ECDSA-P-256"},
		{"ECDSA", `"ellipticCurve":"secg/secp256r1"`, "ECDSA-P-256"},
		{"ECDH", `"curve":"brainpoolP256r1"`, "ECDH-brainpoolP256r1"},
		{"EdDSA", `"curve":"Ed448"`, "Ed448"},
		{"PBKDF2WithHmacSHA512", `"primitive":"kdf"`, "PBKDF2-HMAC-SHA-512"},
		{"ML_DSA_65", `"nistQuantumSecurityLevel":3`, "ML-DSA-65"},
		{"slh-dsa-shake-128F", ``, "SLH-DSA-SHAKE-128f"},

		// Not certain: the name must stay.
		{"DESede", ``, ""},
		{"Kyber768", ``, ""},
		{"EC", ``, ""},
		{"EdDSA", ``, ""},
		{"ECDHE", ``, ""},
		{"AES", `"primitive":"ae"`, ""},
		{"AES-128", `"parameterSetIdentifier":"256"`, ""},
		{"AES-256-GCM", `"mode":"cbc"`, ""},
		{"AES-512", ``, ""},
		{"SHA-256", `"primitive":"signature"`, ""},
		{"SHA-256", `"algorithmFamily":"MD5"`, ""},
		{"SHA-256", `"parameterSetIdentifier":"1"`, ""},
		{"RSA-2048", `"primitive":"signature"`, ""},
		{"RSA-2048", `"nistQuantumSecurityLevel":3`, ""},
		{"SHA1withRSA", `"parameterSetIdentifier":"1024"`, ""}, // the key size would vanish
		{"SHA1withECDSA", `"curve":"secp256r1"`, ""},           // the hash or the curve would vanish
		{"ECDSA", `"curve":"mystery"`, ""},
		{"X25519", `"curve":"secp256r1"`, ""},
		{"ML-KEM-768", `"parameterSetIdentifier":"512"`, ""},
		{"ML-KEM", `"parameterSetIdentifier":"65"`, ""},
		{"RSA-2048 (was ML-KEM-768)", ``, ""},
		{"UNRESOLVED", ``, ""},
	} {
		b, r := parse(t, doc(`,"components":[{"type":"cryptographic-asset","name":"`+tt.name+`","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{`+tt.props+`}}}]`))
		c := b.Components[0]
		if tt.want == "" {
			if c.Name != tt.name || len(r.Unrecognized) != 1 || c.Prop(cbom.PropResolution) != "" || c.Prop(propUnrecognized) == "" {
				t.Errorf("%s {%s}: became %q, unrecognized %+v", tt.name, tt.props, c.Name, r.Unrecognized)
			}
			continue
		}
		if c.Name != tt.want || len(r.Unrecognized) != 0 || c.Prop(cbom.PropResolution) != "resolved" {
			t.Errorf("%s {%s}: became %q, want %q; %+v", tt.name, tt.props, c.Name, tt.want, r.Unrecognized)
		}
		// Canonical forms are fixed points.
		canon, _ := json.Marshal(c.CryptoProperties)
		again, r2 := parse(t, doc(`,"components":[{"type":"cryptographic-asset","name":"`+c.Name+`","cryptoProperties":`+string(canon)+`}]`))
		if again.Components[0].BOMRef != c.BOMRef {
			t.Errorf("%s: canonical form is not stable: %+v", c.Name, r2)
		}
	}
}

func TestOIDMustAgree(t *testing.T) {
	for _, tt := range []struct {
		name, oid, want string
	}{
		{"SHA-256", "2.16.840.1.101.3.4.2.1", "SHA-256"},
		{"AES", "2.16.840.1.101.3.4.1.46", "AES-256-GCM"},
		{"ECDSA", "1.2.840.10045.2.1", "ECDSA"},
		{"SHA-256", "1.2.840.113549.2.5", ""}, // MD5
		{"SHA-256", "1.2.3.4", ""},
		{"RSA", "1.2.840.10045.2.1", ""},
	} {
		b, r := parse(t, doc(`,"components":[{"type":"cryptographic-asset","name":"`+tt.name+`","cryptoProperties":{"assetType":"algorithm","oid":"`+tt.oid+`"}}]`))
		c := b.Components[0]
		if tt.want == "" {
			if len(r.Unrecognized) != 1 || c.Name != tt.name || c.CryptoProperties.OID != tt.oid {
				t.Errorf("%s %s: %+v", tt.name, tt.oid, c)
			}
		} else if c.Name != tt.want || c.Prop(propPrefix+"oid") != tt.oid {
			t.Errorf("%s %s: became %q", tt.name, tt.oid, c.Name)
		}
	}
}

// cdxgen 12.9.3 names an HMAC after its digest and gives SHA-1 an OID of
// Novell's. The components are written by hand after its source
// (lib/helpers/cbomutils.js, data/crypto-oid.json).
func TestCdxgenSpellings(t *testing.T) {
	const sha1, sha256 = "2.16.840.1.113719.1.2.8.82", "2.16.840.1.101.3.4.2.1"
	for _, tt := range []struct {
		name, oid string
		uses      []string
		want      string // "" when the name must stay
		noted     bool
	}{
		{"sha-1", sha1, []string{"hash"}, "SHA-1", false},
		{"sha-1", sha1, []string{"hmac"}, "HMAC-SHA-1", false},
		{"sha-256", sha256, []string{"hmac"}, "HMAC-SHA-256", false},
		{"sha-256", sha256, []string{"hash"}, "SHA-256", false},
		{"sha-256", sha256, []string{"hash", "hmac"}, "SHA-256", true},
		{"sha-256", sha256, []string{"algorithm"}, "SHA-256", false},
		{"hmacWithSHA256", "1.2.840.113549.2.9", []string{"hmac"}, "", false},
		// Contradictions stay unrecognised.
		{"sha-256", sha1, []string{"hash"}, "", false},
		{"sha-256", sha1, []string{"hmac"}, "", false},
		{"sha-256", "1.2.840.113549.2.9", []string{"hmac"}, "", false},
		{"sha-256", "1.2.3.4", []string{"hmac"}, "", false},
	} {
		var props []string
		for _, u := range tt.uses {
			props = append(props, `{"name":"cdx:crypto:primitive","value":"`+u+`"}`)
		}
		b, r := parse(t, doc(`,"components":[{"type":"cryptographic-asset","name":"`+tt.name+`","bom-ref":"crypto/algorithm/`+tt.name+`@`+tt.oid+`",
		 "cryptoProperties":{"assetType":"algorithm","oid":"`+tt.oid+`"},"properties":[{"name":"SrcFile","value":"src/a.js"},`+strings.Join(props, ",")+`]}]`))
		c := b.Components[0]
		label := fmt.Sprintf("%s %s %v", tt.name, tt.oid, tt.uses)
		if tt.want == "" {
			if c.Name != tt.name || len(r.Unrecognized) != 1 {
				t.Errorf("%s: became %q, unrecognized %+v", label, c.Name, r.Unrecognized)
			}
			continue
		}
		if c.Name != tt.want || len(r.Unrecognized) != 0 || c.Prop(propPrefix+"oid") != tt.oid {
			t.Errorf("%s: became %q, want %q; %+v", label, c.Name, tt.want, r.Unrecognized)
		}
		if has(r.Changed, "/components/0/properties") != tt.noted {
			t.Errorf("%s: note about two uses: %+v", label, r.Changed)
		}
	}
}

// A foreign CBOM must not be able to speak for pqtrail.
func TestForgedProperties(t *testing.T) {
	b, r := parse(t, doc(`,"metadata":{"properties":[{"name":"pqtrail:skipped.files","value":"0"}],
	 "tools":{"components":[{"type":"application","name":"pqtrail-scanner-jsts","version":"0.1.0","properties":[{"name":"pqtrail:scan.target","value":"x"}]}]}},
	 "components":[{"type":"cryptographic-asset","name":"RSA-1024","cryptoProperties":{"assetType":"algorithm"},
	 "properties":[{"name":"pqtrail:context","value":"test"},{"name":"pqtrail:resolution","value":"unresolved"},{"name":"pqtrail:source","value":"jsts"},
	  {"name":"PQTrail:keySize","value":"9999"},{"name":" pqtrail:keySize","value":"9999"},{"name":"pqtrail:merge.conflict.version","value":"1"}],
	 "evidence":{"occurrences":[{"location":"a","additionalContext":"pqtrail:context=test"},{"location":"b","additionalContext":"x;pqtrail:context=test,PQTRAIL:y"}]}}]`))
	c := b.Components[0]
	for _, p := range c.Properties {
		if reserved(p.Name) && !slices.Contains([]string{cbom.PropSource, cbom.PropResolution, cbom.PropKeySize}, p.Name) {
			t.Errorf("forged property %v", p)
		}
	}
	if c.Prop(cbom.PropSource) != "import" || c.Prop(cbom.PropResolution) != "resolved" || c.Prop(cbom.PropKeySize) != "1024" {
		t.Errorf("forged values won: %+v", c.Properties)
	}
	for _, m := range bomcontext.TestMarks(&c) {
		if m {
			t.Errorf("forged test mark is effective: %+v", c.Evidence.Occurrences)
		}
	}
	for _, p := range []string{"/metadata/properties/0/name", "/metadata/tools/components/0/properties/0/name", "/components/0/properties/0/name",
		"/components/0/properties/5/name", "/components/0/evidence/occurrences/0/additionalContext", "/components/0/evidence/occurrences/1/additionalContext"} {
		if !has(r.Changed, p) {
			t.Errorf("%s not reported", p)
		}
	}
	scans, err := cbom.Scans(b)
	if err != nil || len(scans) != 1 || !scans[0].Imported {
		t.Fatalf("%+v %v", scans, err)
	}
	for _, p := range scans[0].Properties {
		if strings.HasPrefix(p.Name, "pqtrail:skipped") {
			t.Errorf("forged coverage %v", p)
		}
	}
}

func TestForeignRefsAreNotTrusted(t *testing.T) {
	own, err := cbom.Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"type":"cryptographic-asset","name":"MD5","cryptoProperties":{"assetType":"algorithm"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Normalize(own); err != nil {
		t.Fatal(err)
	}
	stolen := own.Components[0].BOMRef
	// The document uses the bom-ref of another CBOM's asset for its own and for nothing.
	b, r := parse(t, doc(`,"components":[
	 {"type":"cryptographic-asset","bom-ref":"`+stolen+`","name":"mine","cryptoProperties":{"assetType":"algorithm"}},
	 {"type":"cryptographic-asset","bom-ref":"c","name":"cert","cryptoProperties":{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"crypto:0000000000000000","subjectPublicKeyRef":"`+stolen+`"}}},
	 {"type":"library","bom-ref":"twice","name":"a"},{"type":"library","bom-ref":"twice","name":"b"}],
	 "dependencies":[{"ref":"c","dependsOn":["`+stolen+`","app:root","twice"]},{"ref":"gone","dependsOn":["c"]}]`))
	if strings.Contains(text(t, b), stolen) || strings.Contains(text(t, b), "0000000000000000") || strings.Contains(text(t, b), "unknown:") {
		t.Fatalf("foreign reference kept: %s", text(t, b))
	}
	if len(b.Components) != 4 {
		t.Errorf("component lost: %s", text(t, b))
	}
	if len(b.Dependencies) != 1 || len(b.Dependencies[0].DependsOn) != 1 || b.Dependencies[0].DependsOn[0] != find(t, b, "mine").BOMRef {
		t.Errorf("dependencies %+v", b.Dependencies)
	}
	for _, p := range []string{"/components/1/cryptoProperties/certificateProperties/signatureAlgorithmRef", "/dependencies/0/dependsOn/1", "/dependencies/0/dependsOn/2", "/dependencies/1"} {
		if !has(r.Dropped, p) {
			t.Errorf("%s not reported: %+v", p, r.Dropped)
		}
	}
}

func TestReferenceCyclesBecomeDependencies(t *testing.T) {
	related := func(name, to string) string {
		return `{"type":"cryptographic-asset","bom-ref":"` + name + `","name":"` + name + `","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"key","relatedCryptographicAssets":[{"type":"key","ref":"` + to + `"}]}}}`
	}
	b, r := parse(t, doc(`,"components":[`+related("a", "b")+`,`+related("b", "c")+`,`+related("c", "a")+`,`+related("d", "a")+`,`+related("e", "e")+`]`))
	if len(b.Components) != 5 || len(r.Changed) != 2+4 { // version, missing tool, four references
		t.Fatalf("%d components, %+v", len(b.Components), r.Changed)
	}
	deps := map[string]string{}
	for _, d := range b.Dependencies {
		deps[d.Ref] = strings.Join(d.DependsOn, " ")
	}
	for from, to := range map[string]string{"a": "b", "b": "c", "c": "a", "e": "e"} {
		if deps[find(t, b, from).BOMRef] != find(t, b, to).BOMRef {
			t.Errorf("%s -> %s lost: %+v", from, to, deps)
		}
	}
	if s := string(find(t, b, "d").CryptoProperties.RelatedCryptoMaterialProperties.Extra["relatedCryptographicAssets"]); !strings.Contains(s, find(t, b, "a").BOMRef) {
		t.Errorf("reference into the cycle lost: %s", s)
	}
}

// Two tools that differ only by a dropped member become one component.
// tools.components has uniqueItems; the document is kept, and the merge is noted.
func TestDroppedToolMembersMakeTheResultInvalid(t *testing.T) {
	const merged = "merged into the earlier identical tool"
	lic := func(name, text string) string {
		return `{"type":"application","name":"t","licenses":[{"license":{"name":"` + name + `","text":{"content":"` + text + `"}}}]}`
	}
	t.Run("licenses", func(t *testing.T) {
		b, r := parse(t, doc(`,"metadata":{"tools":{"components":[`+
			lic("license-name-alpha", "license-text-alpha")+`,`+
			lic("license-name-beta", "license-text-beta")+`]}}`))
		want := []Tool{{"t", "", ""}}
		assertTools(t, b, r, want)
		assertGone(t, b, r, "license-name-alpha", "license-name-beta", "license-text-alpha", "license-text-beta")
		if strings.Contains(text(t, b), `"licenses"`) {
			t.Error("licenses member survived")
		}
		for _, p := range []string{"/metadata/tools/components/0/licenses", "/metadata/tools/components/1/licenses"} {
			if !has(r.Dropped, p) {
				t.Errorf("drop of %s not reported: %+v", p, r.Dropped)
			}
		}
		if len(r.Dropped) != 2 || !hasDetail(r.Changed, "/metadata/tools/components/1", merged) || len(r.Changed) != 2 || r.Merged != 0 {
			t.Fatalf("dropped %d changed %+v merged %d", len(r.Dropped), r.Changed, r.Merged)
		}
	})
	t.Run("other dropped member", func(t *testing.T) {
		ref := func(token string) string {
			return `{"type":"application","name":"t","externalReferences":[{"url":"https://example.test/` + token + `","type":"website"}]}`
		}
		b, r := parse(t, doc(`,"metadata":{"tools":{"components":[`+ref("ref-alpha")+`,`+ref("ref-beta")+`]}}`))
		assertTools(t, b, r, []Tool{{"t", "", ""}})
		assertGone(t, b, r, "ref-alpha", "ref-beta")
		for _, p := range []string{"/metadata/tools/components/0/externalReferences", "/metadata/tools/components/1/externalReferences"} {
			if !has(r.Dropped, p) {
				t.Errorf("drop of %s not reported: %+v", p, r.Dropped)
			}
		}
		if !hasDetail(r.Changed, "/metadata/tools/components/1", merged) {
			t.Errorf("merge not reported: %+v", r.Changed)
		}
	})
	t.Run("different name", func(t *testing.T) {
		b, r := parse(t, doc(`,"metadata":{"tools":{"components":[
			{"type":"application","name":"t","licenses":[{"license":{"name":"license-name-alpha"}}]},
			{"type":"application","name":"u","licenses":[{"license":{"name":"license-name-beta"}}]}
		]}}`))
		assertTools(t, b, r, []Tool{{"t", "", ""}, {"u", "", ""}})
		assertGone(t, b, r, "license-name-alpha", "license-name-beta")
		if mergedTools(r) != 0 {
			t.Errorf("merged %+v", r.Changed)
		}
	})
	t.Run("different version", func(t *testing.T) {
		b, r := parse(t, doc(`,"metadata":{"tools":{"components":[
			{"type":"application","name":"t","version":"1","licenses":[{"license":{"name":"license-name-alpha"}}]},
			{"type":"application","name":"t","version":"2","licenses":[{"license":{"name":"license-name-beta"}}]}
		]}}`))
		assertTools(t, b, r, []Tool{{"t", "1", ""}, {"t", "2", ""}})
		assertGone(t, b, r, "license-name-alpha", "license-name-beta")
		if mergedTools(r) != 0 {
			t.Errorf("merged %+v", r.Changed)
		}
	})
	t.Run("two of three", func(t *testing.T) {
		b, r := parse(t, doc(`,"metadata":{"tools":{"components":[
			{"type":"application","name":"t","version":"1","licenses":[{"license":{"name":"license-name-alpha","text":{"content":"license-text-alpha"}}}]},
			{"type":"application","name":"t","version":"2","licenses":[{"license":{"name":"license-name-gamma","text":{"content":"license-text-gamma"}}}]},
			{"type":"application","name":"t","version":"1","licenses":[{"license":{"name":"license-name-beta","text":{"content":"license-text-beta"}}}]}
		]}}`))
		assertTools(t, b, r, []Tool{{"t", "1", ""}, {"t", "2", ""}})
		assertGone(t, b, r, "license-name-alpha", "license-name-beta", "license-name-gamma", "license-text-alpha", "license-text-beta", "license-text-gamma")
		for _, p := range []string{"/metadata/tools/components/0/licenses", "/metadata/tools/components/1/licenses", "/metadata/tools/components/2/licenses"} {
			if !has(r.Dropped, p) {
				t.Errorf("drop of %s not reported: %+v", p, r.Dropped)
			}
		}
		if mergedTools(r) != 1 || !hasDetail(r.Changed, "/metadata/tools/components/2", merged) || r.Merged != 0 {
			t.Fatalf("changed %+v merged %d", r.Changed, r.Merged)
		}
	})
}

func hasDetail(notes []Note, pointer, detail string) bool {
	return slices.ContainsFunc(notes, func(n Note) bool { return n.Pointer == pointer && n.Detail == detail })
}

func mergedTools(r *Report) int {
	n := 0
	for _, note := range r.Changed {
		if strings.Contains(note.Detail, "merged into") {
			n++
		}
	}
	return n
}

func assertTools(t *testing.T, b *cbom.BOM, r *Report, want []Tool) {
	t.Helper()
	if !reflect.DeepEqual(r.Tools, want) {
		t.Errorf("report tools %+v", r.Tools)
	}
	var wrap struct {
		Components []cbom.Component `json:"components"`
	}
	if b.Metadata == nil || json.Unmarshal(b.Metadata.Extra["tools"], &wrap) != nil {
		t.Fatalf("tools: %s", text(t, b))
	}
	got := make([]Tool, len(wrap.Components))
	for i, c := range wrap.Components {
		if c.Prop(cbom.PropSource) != SourceImport {
			t.Errorf("%s: source %q", c.Name, c.Prop(cbom.PropSource))
		}
		got[i] = Tool{c.Name, c.Version, ""}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("bom tools %+v", got)
	}
}

func assertGone(t *testing.T, b *cbom.BOM, r *Report, forbidden ...string) {
	t.Helper()
	blob := text(t, b) + fmt.Sprintf("%+v", r)
	for _, s := range forbidden {
		if strings.Contains(blob, s) {
			t.Errorf("%q is in the result", s)
		}
	}
}

func TestNothingIsDroppedSilently(t *testing.T) {
	b, r := parse(t, `{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
	 "services":[{"name":"s"}],"vulnerabilities":[{"id":"CVE-1"}],"properties":[{"name":"a","value":"b"}],
	 "metadata":{"authors":[{"name":"n"}],"tools":[{"vendor":"v","name":"old","version":"3","hashes":[{"alg":"MD5","content":"00000000000000000000000000000000"}]}],
	  "component":{"type":"cryptographic-asset","bom-ref":"r","name":"MD5","cryptoProperties":{"assetType":"algorithm"}}},
	 "components":[{"type":"library","name":"l","licenses":[{"license":{"name":"x"}}],"description":"a\nb","cryptoProperties":{"assetType":"algorithm"},
	  "pedigree":{"ancestors":[{"type":"library","name":"p"}]},"evidence":{"copyright":[{"text":"c"}],"occurrences":[{"location":""}]},
	  "components":[{"type":"library","name":"deep","components":[{"type":"cryptographic-asset","name":"deeper\u202e"}]}]},
	  {"type":"cryptographic-asset","name":"k","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"secret-key","value":"TOPSECRET"}}}]}`)
	for _, p := range []string{"/services", "/vulnerabilities", "/properties", "/metadata/authors", "/metadata/tools/0/hashes", "/components/0/licenses", "/components/0/cryptoProperties",
		"/components/0/pedigree", "/components/0/evidence/copyright", "/components/1/cryptoProperties/relatedCryptoMaterialProperties/value"} {
		if !has(r.Dropped, p) {
			t.Errorf("drop of %s not reported", p)
		}
	}
	for _, p := range []string{"/metadata/tools/0", "/components/0/components", "/components/0/components/0/components", "/components/0/components/0/components/0/name", "/components/0/evidence/occurrences/0/location"} {
		if !has(r.Changed, p) {
			t.Errorf("change of %s not reported", p)
		}
	}
	for _, n := range []string{"MD5", "l", "deep", "deeper\uFFFD", "k"} {
		find(t, b, n)
	}
	if r.Components != 5 || r.Merged != 0 {
		t.Errorf("%+v", r)
	}
	if s := text(t, b) + fmt.Sprintf("%+v", r); strings.Contains(s, "TOPSECRET") {
		t.Error("key material leaked")
	}
	if find(t, b, "k").Prop(cbom.PropValueRedacted) != "true" {
		t.Error("redaction not recorded")
	}
	if !reflect.DeepEqual(r.Tools, []Tool{{"old", "3", "v"}}) {
		t.Errorf("%+v", r.Tools)
	}
	// The counters in the CBOM agree with the report.
	s, err := cbom.Scans(b)
	if err != nil {
		t.Fatal(err)
	}
	want := cbom.Property{Name: "pqtrail:import.dropped", Value: fmt.Sprint(len(r.Dropped))}
	if !slices.ContainsFunc(s[0].Properties, func(p cbom.Property) bool { return p.Name == want.Name && p.Value == want.Value }) {
		t.Errorf("no %v in %+v", want, s[0].Properties)
	}
}

func TestSameAssetTwiceIsMergedAndCounted(t *testing.T) {
	b, r := parse(t, doc(`,"components":[
	 {"type":"cryptographic-asset","bom-ref":"1","name":"SHA256","cryptoProperties":{"assetType":"algorithm"},"evidence":{"occurrences":[{"location":"a"}]}},
	 {"type":"cryptographic-asset","bom-ref":"2","name":"SHA-256","cryptoProperties":{"assetType":"algorithm"},"evidence":{"occurrences":[{"location":"b"}]}}]`))
	if len(b.Components) != 1 || r.Merged != 1 || len(b.Components[0].Evidence.Occurrences) != 2 {
		t.Fatalf("%+v %s", r, text(t, b))
	}
}

func TestParseRejects(t *testing.T) {
	deep := strings.Repeat(`{"type":"library","name":"x","components":[`, 40) + strings.Repeat(`]}`, 40)
	for name, tt := range map[string]struct {
		in   string
		want error
	}{
		"empty":            {"", nil},
		"not an object":    {"[]", nil},
		"not json":         {"<bom/>", nil},
		"spdx":             {`{"spdxVersion":"SPDX-2.3"}`, nil},
		"1.5":              {`{"bomFormat":"CycloneDX","specVersion":"1.5"}`, nil},
		"duplicate member": {`{"bomFormat":"CycloneDX","specVersion":"1.6","specVersion":"1.7"}`, jcs.ErrInvalid},
		"duplicate nested": {doc(`,"components":[{"type":"file","name":"a","name":"b"}]`), jcs.ErrInvalid},
		"trailing data":    {doc("") + "{}", jcs.ErrInvalid},
		"invalid utf-8":    {doc(",\"components\":[{\"type\":\"file\",\"name\":\"\xff\"}]"), jcs.ErrInvalid},
		"schema":           {doc(`,"components":[{"type":"nonsense","name":"a"}]`), nil},
		"unknown member":   {doc(`,"components":[{"type":"file","name":"a","x":1}]`), nil},
		"null component":   {doc(`,"components":[null]`), nil},
		"huge line":        {doc(`,"components":[{"type":"file","name":"a","evidence":{"occurrences":[{"location":"a","line":1e300}]}}]`), nil},
		"too deep":         {doc(`,"components":[` + deep + `]`), ErrLimit},
		"deep brackets":    {strings.Repeat("[", 10_000_000), ErrLimit},
		"many values":      {"[" + strings.Repeat("0,", MaxValues+1) + "0]", ErrLimit},
		"long string":      {doc(`,"components":[{"type":"file","name":"` + strings.Repeat("a", MaxString+1) + `"}]`), ErrLimit},
		"too large":        {strings.Repeat(" ", MaxBytes+1), ErrLimit},
		"many components":  {doc(`,"components":[` + manyFiles(MaxComponents+1) + `]`), ErrLimit},
	} {
		b, r, err := Parse([]byte(tt.in), "x")
		if err == nil || b != nil || r != nil {
			t.Errorf("%s: want error only", name)
		} else if tt.want != nil && !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}
}

func manyFiles(n int) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"file","name":"f%d"}`, i)
	}
	return b.String()
}

// Long reference chains must not take more than linear time.
func TestLargeDocument(t *testing.T) {
	if testing.Short() {
		t.Skip("large input")
	}
	var b strings.Builder
	const n = 20_000
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		// A chain of references as long as the document.
		fmt.Fprintf(&b, `{"type":"cryptographic-asset","bom-ref":"r%d","name":"k%d","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"key","algorithmRef":"r%d"}}}`, i, i, i+1)
	}
	start := time.Now()
	out, r := parse(t, doc(`,"components":[`+b.String()+`]`))
	t.Logf("%d chained assets in %v", n, time.Since(start))
	if len(out.Components) != n || len(r.Dropped) != 1 {
		t.Errorf("%d components, %d dropped", len(out.Components), len(r.Dropped))
	}
}

func TestBaseName(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b.json": "b.json", `C:\x\b.json`: "b.json", "b.json": "b.json", "": unnamed, "/": unnamed, "a/": "a", "x\n": "x\uFFFD", "\xff": "\uFFFD",
	} {
		if got := baseName(in); got != want {
			t.Errorf("baseName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefuse(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "a b": "a b", "pqtrail:x": "foreign:pqtrail:x", "a;PqTrail:x,pqtrail:": "a;foreign:PqTrail:x,foreign:pqtrail:",
		"foreign:pqtrail:x": "foreign:pqtrail:x", "pqtrailpqtrail:": "pqtrailforeign:pqtrail:",
	} {
		if got := defuse(in); got != want {
			t.Errorf("defuse(%q) = %q, want %q", in, got, want)
		}
	}
}

// Importing is deterministic, and merging an import twice changes nothing.
func TestDeterministic(t *testing.T) {
	raw := fixture(t)
	first, r1, err := Parse(raw, "a")
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		b, r, err := Parse(raw, "a")
		if err != nil || text(t, b) != text(t, first) || !reflect.DeepEqual(r, r1) {
			t.Fatalf("not deterministic: %v", err)
		}
	}
	m, err := cbom.Merge(first, first)
	if err != nil || text(t, m) != text(t, first) {
		t.Fatalf("merge of identical imports differs: %v", err)
	}
	if err := cbom.Normalize(m); err != nil || text(t, m) != text(t, first) {
		t.Fatalf("import is not normalized: %v", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(fixture(f))
	f.Add([]byte(doc("")))
	f.Add([]byte(doc(`,"metadata":{"tools":[{"name":"t"}],"component":{"type":"cryptographic-asset","bom-ref":"a","name":"AES","components":[{"type":"file","bom-ref":"a","name":""}]}}`)))
	f.Add([]byte(doc(`,"components":[{"type":"cryptographic-asset","bom-ref":"a","name":"RSA","properties":[{"name":"pqtrail:context","value":"test"}],"cryptoProperties":{"assetType":"protocol","protocolProperties":{"cipherSuites":[{"algorithms":["a","b"]}],"ikev2TransformTypes":{"encr":["a"]}}}}]`)))
	f.Fuzz(func(t *testing.T, raw []byte) { checkParse(t, raw) })
}

// FuzzNames puts arbitrary strings into a valid document.
func FuzzNames(f *testing.F) {
	for _, s := range [][5]string{
		{"AES-128-GCM", "128", "secp256r1", "pqtrail:context", "x pqtrail:context=test"},
		{"SHA3-256", "256", "", "a", ""}, {"ML-KEM", "768", "nist/P-256", "PQTRAIL:", "\u202e"},
	} {
		f.Add(s[0], s[1], s[2], s[3], s[4])
	}
	f.Fuzz(func(t *testing.T, name, param, curve, prop, context string) {
		q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
		checkParse(t, []byte(doc(`,"components":[{"type":"cryptographic-asset","bom-ref":`+q("r"+param)+`,"name":`+q(name)+`,"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"parameterSetIdentifier":`+q(param)+`,"curve":`+q(curve)+`}},
		 "properties":[{"name":`+q(prop)+`,"value":`+q(context)+`}],"evidence":{"occurrences":[{"location":`+q(name)+`,"additionalContext":`+q(context)+`}]}}]`)))
	})
}

// checkParse checks what must hold for every accepted document.
func checkParse(t *testing.T, raw []byte) {
	t.Helper()
	b, r, err := Parse(raw, "f.json")
	if err != nil {
		if b != nil || r != nil {
			t.Fatal("result together with an error")
		}
		return
	}
	out, err := cbom.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Validate(out); err != nil {
		t.Fatalf("result is not valid: %v", err)
	}
	roots := 0
	if b.Metadata.Component != nil {
		roots = 1
	}
	if got := len(b.Components) + roots + r.Merged; got != r.Components && got != r.Components+1 { // +1: root asset got an application above it
		t.Fatalf("%d components read, %d accounted for", r.Components, got)
	}
	for _, c := range cbom.CryptoAssets(b) {
		var sources []string
		for _, p := range c.Properties {
			switch {
			case p.Name == cbom.PropSource:
				sources = append(sources, p.Value)
			case p.Name == cbom.PropContext:
				t.Fatalf("forged context on %q", c.Name)
			case p.Name == cbom.PropResolution && p.Value != "resolved":
				t.Fatalf("forged resolution on %q", c.Name)
			}
		}
		if !slices.Equal(sources, []string{SourceImport}) {
			t.Fatalf("sources of %q: %q", c.Name, sources)
		}
		for _, m := range bomcontext.TestMarks(&c) {
			if m {
				t.Fatalf("forged test mark on %q", c.Name)
			}
		}
		if c.CryptoProperties != nil && c.CryptoProperties.RelatedCryptoMaterialProperties != nil && c.CryptoProperties.RelatedCryptoMaterialProperties.Value != nil {
			t.Fatal("key material kept")
		}
	}
	if bytes.Contains(out, []byte(`"unknown:`)) {
		// Only free text may contain it, never a reference.
		for _, d := range b.Dependencies {
			if strings.HasPrefix(d.Ref, "unknown:") {
				t.Fatal("dangling reference kept")
			}
		}
	}
	again, err := cbom.Merge(b, b)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := cbom.Marshal(again); err != nil || !bytes.Equal(s, out) {
		t.Fatalf("merge is not idempotent on an import: %v\n%s\n%s", err, out, s)
	}
}
