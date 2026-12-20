package fingerprint

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
)

func TestStampWritesFingerprintAndKeepsSnippet(t *testing.T) {
	files := loadDir(t, filepath.Join("testdata", "isolated"))
	keyed := map[string][]byte{}
	for name, body := range files {
		keyed["example/"+name] = body
	}
	const ctx = "node:crypto.createHash pqtrail:snippet=" + digA
	code := cbom.Component{
		Type: cbom.TypeCryptoAsset, BOMRef: "crypto:md5", Name: "MD5",
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "jsts"}},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{
			{Location: "src/hash.js", AdditionalContext: ctx},
		}},
	}
	cert := certComponent(t, "keyfile", bareA, bareA, "server.crt")
	bom := &cbom.BOM{Components: []cbom.Component{code, cert}}
	err := Stamp(bom, []EvalFinding{
		{Policy: "example", RuleID: "RULE-A", AssetRef: "crypto:md5", Severity: "critical"},
		{Policy: "example", RuleID: "RULE-A", AssetRef: cert.BOMRef, Severity: "low", Deadline: "2035-12-31"},
	}, map[string]map[string][]byte{"example": keyed})
	if err != nil {
		t.Fatal(err)
	}
	content, err := ContentHash(keyed, "RULE-A")
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"crypto:md5", cert.BOMRef} {
		c := componentByRef(t, bom, ref)
		if c.Prop(PropRuleContent+".RULE-A") != content {
			t.Fatalf("%s content %q", ref, c.Prop(PropRuleContent+".RULE-A"))
		}
		locs, err := FromComponent(c)
		if err != nil {
			t.Fatal(err)
		}
		fp, err := Fingerprint(ref, "RULE-A", content, locs)
		if err != nil {
			t.Fatal(err)
		}
		if c.Prop(PropFindingFingerprint) != "RULE-A "+fp {
			t.Fatalf("%s fingerprint %q, want RULE-A %s", ref, c.Prop(PropFindingFingerprint), fp)
		}
	}
	got := componentByRef(t, bom, "crypto:md5")
	if got.Evidence.Occurrences[0].AdditionalContext != ctx {
		t.Fatalf("snippet context changed: %q", got.Evidence.Occurrences[0].AdditionalContext)
	}
}

func TestStampRejectsCertificateWithoutFingerprint(t *testing.T) {
	cert := certComponent(t, "keyfile", "not-a-digest", bareA, "server.crt")
	bom := &cbom.BOM{Components: []cbom.Component{cert}}
	err := Stamp(bom, []EvalFinding{{Policy: "example", RuleID: "RULE-A", AssetRef: cert.BOMRef}}, map[string]map[string][]byte{
		"example": {"example/rules.rego": []byte("package p\n")},
	})
	if !errors.Is(err, ErrUnhashable) {
		t.Fatalf("got %v, want ErrUnhashable", err)
	}
	rejected := componentByRef(t, bom, cert.BOMRef)
	if rejected.Prop(PropFindingFingerprint) != "" {
		t.Fatal("fingerprint written after rejection")
	}
}

func TestStampSkipsKeyfileAlgorithmWithoutSPKI(t *testing.T) {
	alg := cbom.Component{
		Type: cbom.TypeCryptoAsset, BOMRef: "crypto:ecdsa", Name: "ECDSA-SHA-256",
		CryptoProperties: &cbom.CryptoProperties{AssetType: "algorithm"},
		Properties:       []cbom.Property{{Name: cbom.PropSource, Value: "keyfile"}},
		Evidence:         &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: "server.crt"}}},
	}
	bom := &cbom.BOM{Components: []cbom.Component{alg}}
	err := Stamp(bom, []EvalFinding{{Policy: "example", RuleID: "RULE-A", AssetRef: alg.BOMRef}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	skipped := componentByRef(t, bom, alg.BOMRef)
	if skipped.Prop(PropFindingFingerprint) != "" {
		t.Fatal("unhashable algorithm was stamped")
	}
}

func TestStampSkipsImportAndMergedAlgorithm(t *testing.T) {
	alg := cbom.Component{
		Type: cbom.TypeCryptoAsset, BOMRef: "crypto:curve", Name: "EC-unknown",
		CryptoProperties: &cbom.CryptoProperties{AssetType: "algorithm"},
		Properties: []cbom.Property{
			{Name: cbom.PropSource, Value: "keyfile"},
			{Name: cbom.PropSource, Value: "tls"},
		},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: "server.crt"}}},
	}
	imported := cbom.Component{
		Type: cbom.TypeCryptoAsset, BOMRef: "crypto:import",
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "import"}},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{{
			Location: "a.js", AdditionalContext: "pqtrail:snippet=" + digA,
		}}},
	}
	bom := &cbom.BOM{Components: []cbom.Component{alg, imported}}
	err := Stamp(bom, []EvalFinding{
		{Policy: "example", RuleID: "RULE-A", AssetRef: alg.BOMRef},
		{Policy: "example", RuleID: "RULE-A", AssetRef: imported.BOMRef},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{alg.BOMRef, imported.BOMRef} {
		got := componentByRef(t, bom, ref)
		if got.Prop(PropFindingFingerprint) != "" {
			t.Fatalf("%s was stamped", ref)
		}
	}
}

func TestStampTwoRules(t *testing.T) {
	files := loadDir(t, filepath.Join("testdata", "isolated"))
	keyed := map[string][]byte{}
	for name, body := range files {
		keyed["example/"+name] = body
	}
	// RULE-B is not a literal in this pack, so its content hash is the fallback.
	code := cbom.Component{
		Type: cbom.TypeCryptoAsset, BOMRef: "crypto:md5",
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "jsts"}},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{
			{Location: "a.js", AdditionalContext: "pqtrail:snippet=" + digA},
		}},
	}
	bom := &cbom.BOM{Components: []cbom.Component{code}}
	findings := []EvalFinding{
		{Policy: "example", RuleID: "RULE-A", AssetRef: code.BOMRef},
		{Policy: "example", RuleID: "RULE-B", AssetRef: code.BOMRef},
	}
	if err := Stamp(bom, findings, map[string]map[string][]byte{"example": keyed}); err != nil {
		t.Fatal(err)
	}
	c := componentByRef(t, bom, code.BOMRef)
	var fps int
	for _, p := range c.Properties {
		if p.Name == PropFindingFingerprint {
			fps++
			if !strings.HasPrefix(p.Value, "RULE-A ") && !strings.HasPrefix(p.Value, "RULE-B ") {
				t.Fatalf("unexpected fingerprint %q", p.Value)
			}
		}
	}
	if fps != 2 {
		t.Fatalf("fingerprints = %d, want 2", fps)
	}
	if c.Prop(PropRuleContent+".RULE-A") == "" || c.Prop(PropRuleContent+".RULE-B") == "" {
		t.Fatalf("content properties: %+v", c.Properties)
	}
	if c.Prop(PropRuleContent+".RULE-A") == c.Prop(PropRuleContent+".RULE-B") {
		t.Fatal("isolated rule and fallback hashed the same")
	}
}

func TestStampNilBOM(t *testing.T) {
	if err := Stamp(nil, []EvalFinding{{Policy: "p", RuleID: "R", AssetRef: "a"}}, nil); err == nil {
		t.Fatal("nil CBOM returned nil")
	}
}

func componentByRef(t *testing.T, bom *cbom.BOM, ref string) cbom.Component {
	t.Helper()
	for _, c := range bom.Components {
		if c.BOMRef == ref {
			return c
		}
	}
	t.Fatalf("missing %s", ref)
	return cbom.Component{}
}
