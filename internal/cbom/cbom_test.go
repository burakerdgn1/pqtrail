package cbom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"pqtrail/internal/jcs"
)

var update = flag.Bool("update", false, "rewrite golden files")

func readTestdata(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustParse(t testing.TB, data []byte) *BOM {
	t.Helper()
	b, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return b
}

func mustDigest(t testing.TB, b *BOM) string {
	t.Helper()
	d, err := Digest(b)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	return d
}

func TestSchemaCompilesOffline(t *testing.T) {
	if _, err := schema(); err != nil {
		t.Fatalf("embedded schema does not compile: %v", err)
	}
}

func TestSchemaValidation(t *testing.T) {
	tests := []struct {
		file      string
		wantValid bool
	}{
		{"valid_minimal.json", true},
		{"valid_deprecated_curve.json", true},
		{"scan_input.json", true},
		{"scan_normalized.golden.json", true},
		{"invalid_specversion.json", false},
		{"invalid_primitive.json", false},
		{"invalid_family.json", false},
		{"invalid_assettype.json", false},
		{"invalid_elliptic_curve.json", false},
		{"invalid_additional_property.json", false},
		{"invalid_bomformat.json", false},
		{"invalid_missing_assettype.json", false},
		{"invalid_negative_line.json", false},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			err := Validate(readTestdata(t, tt.file))
			if tt.wantValid && err != nil {
				t.Fatalf("want valid, got %v", err)
			}
			if !tt.wantValid && err == nil {
				t.Fatal("want validation error, got nil")
			}
		})
	}
}

func TestSchemaValidationErrorKinds(t *testing.T) {
	err := Validate(readTestdata(t, "invalid_primitive.json"))
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("want *jsonschema.ValidationError, got %T %v", err, err)
	}
	if err := Validate([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","specVersion":"1.6"}`)); !errors.Is(err, jcs.ErrInvalid) {
		t.Fatalf("duplicate keys: want jcs.ErrInvalid, got %v", err)
	}
	if err := Validate(make([]byte, MaxSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestParseRejects(t *testing.T) {
	tests := map[string][]byte{
		"duplicate key":   []byte(`{"bomFormat":"CycloneDX","bomFormat":"CycloneDX"}`),
		"nested dup":      []byte(`{"components":[{"name":"a","name":"b"}]}`),
		"trailing data":   []byte(`{"bomFormat":"CycloneDX"} {}`),
		"not an object":   []byte(`[]`),
		"invalid utf8":    []byte("{\"bomFormat\":\"\xff\"}"),
		"wrong type":      []byte(`{"components":{}}`),
		"fractional line": []byte(`{"components":[{"evidence":{"occurrences":[{"location":"a","line":1.5}]}}]}`),
		"empty":           nil,
		"too large":       make([]byte, MaxSize+1),
	}
	for name, in := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(in); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestParsePreservesUnknownFields(t *testing.T) {
	for _, f := range []string{"unknown_fields.json", "scan_input.json", "valid_deprecated_curve.json", "valid_minimal.json"} {
		t.Run(f, func(t *testing.T) {
			in := readTestdata(t, f)
			want, err := jcs.Canonicalize(in)
			if err != nil {
				t.Fatal(err)
			}
			got, err := Marshal(mustParse(t, in))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("round trip changed the document:\ngot  %s\nwant %s", got, want)
			}
		})
	}
	b := mustParse(t, readTestdata(t, "unknown_fields.json"))
	if _, ok := b.Extra["x-top-level-extension"]; !ok {
		t.Error("top-level extension not kept in Extra")
	}
	if _, ok := b.Metadata.Extra["tools"]; !ok {
		t.Error("metadata.tools not kept in Extra")
	}
}

func TestStableRef(t *testing.T) {
	b := mustParse(t, readTestdata(t, "valid_minimal.json"))
	c := CryptoAssets(b)
	if len(c) != 1 {
		t.Fatalf("CryptoAssets: got %d", len(c))
	}
	// Independently computed expectation (literal JCS text).
	canon := `{"cryptoProperties":{"algorithmProperties":{"algorithmFamily":"SHA-2","parameterSetIdentifier":"256","primitive":"hash"},"assetType":"algorithm"},"name":"SHA-256","resolution":"resolved"}`
	sum := sha256.Sum256([]byte(canon))
	want := "crypto:" + hex.EncodeToString(sum[:])[:16]
	got, err := StableRef(&c[0])
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("StableRef = %s, want %s", got, want)
	}
	if err := Normalize(b); err != nil {
		t.Fatal(err)
	}
	if b.Dependencies[1].Ref != "file:src/a.ts" || b.Dependencies[1].DependsOn[0] != want {
		t.Fatalf("dependency not rewritten: %+v", b.Dependencies)
	}
}

func normalizeGolden(t *testing.T, input, goldenName string) (*BOM, []byte) {
	t.Helper()
	b := mustParse(t, readTestdata(t, input))
	if err := Normalize(b); err != nil {
		t.Fatal(err)
	}
	got, err := Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", goldenName)
	if *update {
		if err := os.WriteFile(golden, append(got, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := bytes.TrimSuffix(readTestdata(t, goldenName), []byte("\n"))
	if !bytes.Equal(got, want) {
		t.Fatalf("normalized output differs from %s (run with -update):\ngot  %s\nwant %s", goldenName, got, want)
	}
	return b, got
}

func TestNormalizeGoldenUnknownFields(t *testing.T) {
	b, got := normalizeGolden(t, "unknown_fields.json", "unknown_fields_normalized.golden.json")
	if _, ok := b.Extra["x-top-level-extension"]; !ok {
		t.Error("top-level extension lost by Normalize")
	}
	if !strings.Contains(string(got), `"x-vendor":{"keep":[1,2.5,"é"]}`) {
		t.Errorf("component extension lost or altered by Normalize: %s", got)
	}
}

func TestNormalizeGolden(t *testing.T) {
	b, got := normalizeGolden(t, "scan_input.json", "scan_normalized.golden.json")

	s := string(got)
	if strings.Contains(s, "crypto:tmp") || strings.Contains(s, "crypto:key1") {
		t.Error("temporary refs survived Normalize")
	}
	if strings.Contains(s, "c2VjcmV0") {
		t.Error("key material survived Normalize")
	}
	if err := Validate(got); err != nil {
		t.Fatalf("normalized BOM is not schema valid: %v", err)
	}

	refs := map[string]bool{b.Metadata.Component.BOMRef: true}
	for _, c := range b.Components {
		refs[c.BOMRef] = true
	}
	for _, d := range b.Dependencies {
		for _, r := range append([]string{d.Ref}, d.DependsOn...) {
			if !refs[r] {
				t.Errorf("dependency ref %q does not resolve", r)
			}
		}
	}

	assets := CryptoAssets(b)
	if len(assets) != 3 {
		t.Fatalf("want 3 crypto assets after merging duplicates, got %d", len(assets))
	}
	var sha, key *Component
	for i := range assets {
		switch assets[i].Name {
		case "SHA-256":
			sha = &assets[i]
		case "hmac-secret":
			key = &assets[i]
		}
	}
	if sha == nil || key == nil {
		t.Fatal("missing expected assets")
	}
	occ := sha.Evidence.Occurrences
	if len(occ) != 3 || occ[0].Location != "src/a.ts" || *occ[0].Line != 1 || *occ[1].Line != 3 || occ[2].Location != "src/b.ts" {
		t.Fatalf("occurrences not merged/sorted: %+v", occ)
	}
	if _, ok := sha.Extra["description"]; !ok {
		t.Error("unknown component member lost during merge")
	}
	if key.Prop(PropValueRedacted) != "true" || key.CryptoProperties.RelatedCryptoMaterialProperties.Value != nil {
		t.Error("key value not redacted")
	}
	if key.CryptoProperties.RelatedCryptoMaterialProperties.Size == nil {
		t.Error("non-secret related material fields must be kept")
	}
}

func shuffle(r *rand.Rand, b *BOM) {
	r.Shuffle(len(b.Components), func(i, j int) { b.Components[i], b.Components[j] = b.Components[j], b.Components[i] })
	r.Shuffle(len(b.Dependencies), func(i, j int) { b.Dependencies[i], b.Dependencies[j] = b.Dependencies[j], b.Dependencies[i] })
	for i := range b.Components {
		c := &b.Components[i]
		r.Shuffle(len(c.Properties), func(i, j int) { c.Properties[i], c.Properties[j] = c.Properties[j], c.Properties[i] })
		if c.Evidence != nil {
			o := c.Evidence.Occurrences
			r.Shuffle(len(o), func(i, j int) { o[i], o[j] = o[j], o[i] })
		}
	}
	for i := range b.Dependencies {
		d := b.Dependencies[i].DependsOn
		r.Shuffle(len(d), func(i, j int) { d[i], d[j] = d[j], d[i] })
	}
}

func TestNormalizeDeterministic(t *testing.T) {
	in := readTestdata(t, "scan_input.json")
	ref := mustParse(t, in)
	if err := Normalize(ref); err != nil {
		t.Fatal(err)
	}
	want := mustDigest(t, ref)
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 50 {
		b := mustParse(t, in)
		shuffle(r, b)
		if err := Normalize(b); err != nil {
			t.Fatal(err)
		}
		if got := mustDigest(t, b); got != want {
			t.Fatalf("iteration %d: digest %s, want %s", i, got, want)
		}
	}
}

func TestNormalizeIdempotent(t *testing.T) {
	for _, f := range []string{"scan_input.json", "valid_minimal.json", "valid_deprecated_curve.json"} {
		t.Run(f, func(t *testing.T) {
			b := mustParse(t, readTestdata(t, f))
			if err := Normalize(b); err != nil {
				t.Fatal(err)
			}
			first := mustDigest(t, b)
			out, err := Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			again := mustParse(t, out)
			if err := Normalize(again); err != nil {
				t.Fatal(err)
			}
			if got := mustDigest(t, again); got != first {
				t.Fatalf("not idempotent: %s vs %s", got, first)
			}
		})
	}
}

func TestNormalizeErrors(t *testing.T) {
	// The same temporary ref used for two different assets is ambiguous.
	in := `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[
	 {"type":"cryptographic-asset","bom-ref":"crypto:x","name":"MD5","cryptoProperties":{"assetType":"algorithm"}},
	 {"type":"cryptographic-asset","bom-ref":"crypto:x","name":"SHA-1","cryptoProperties":{"assetType":"algorithm"}}]}`
	if err := Normalize(mustParse(t, []byte(in))); err == nil {
		t.Fatal("want ambiguity error")
	}
	if err := Normalize(nil); err == nil {
		t.Fatal("want nil error")
	}
}

func TestNormalizeRedactsNested(t *testing.T) {
	in := `{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"application","bom-ref":"lib","name":"lib",
	 "components":[{"type":"cryptographic-asset","bom-ref":"k","name":"k","cryptoProperties":{"assetType":"related-crypto-material",
	 "relatedCryptoMaterialProperties":{"type":"private-key","value":"TOPSECRET"}}}]}]}`
	b := mustParse(t, []byte(in))
	if err := Normalize(b); err != nil {
		t.Fatal(err)
	}
	out, err := Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "TOPSECRET") || !strings.Contains(string(out), PropValueRedacted) {
		t.Fatalf("nested key material not redacted: %s", out)
	}
}

func TestMerge(t *testing.T) {
	a := mustParse(t, readTestdata(t, "valid_minimal.json"))
	b := mustParse(t, readTestdata(t, "scan_input.json"))
	beforeA, beforeB := mustDigest(t, a), mustDigest(t, b)

	m, err := Merge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if mustDigest(t, a) != beforeA || mustDigest(t, b) != beforeB {
		t.Fatal("Merge modified its inputs")
	}
	if m.SerialNumber != "" {
		t.Error("merged BOM must not reuse a serialNumber")
	}
	// valid_minimal's SHA-256 (src/a.ts:3:14) is already in scan_input; the
	// files are the same too.
	assets := CryptoAssets(m)
	if len(assets) != 3 {
		t.Fatalf("want 3 assets after dedup, got %d", len(assets))
	}
	files := 0
	for _, c := range m.Components {
		if c.Type == TypeFile {
			files++
		}
	}
	if files != 2 {
		t.Fatalf("want 2 file components, got %d", files)
	}
	for _, c := range assets {
		if c.Name == "SHA-256" && len(c.Evidence.Occurrences) != 3 {
			t.Fatalf("occurrences not unioned: %+v", c.Evidence.Occurrences)
		}
	}
	// Merging is order independent for the component graph.
	m2, err := Merge(b, a)
	if err != nil {
		t.Fatal(err)
	}
	c1, _ := json.Marshal(m.Components)
	c2, _ := json.Marshal(m2.Components)
	d1, _ := json.Marshal(m.Dependencies)
	d2, _ := json.Marshal(m2.Dependencies)
	if !bytes.Equal(c1, c2) || !bytes.Equal(d1, d2) {
		t.Fatal("Merge(a,b) and Merge(b,a) differ in components/dependencies")
	}
	// Merging a BOM with itself is a no-op after normalization.
	self, err := Merge(b, b)
	if err != nil {
		t.Fatal(err)
	}
	nb, _ := clone(b)
	if err := Normalize(nb); err != nil {
		t.Fatal(err)
	}
	nb.SerialNumber = ""
	if mustDigest(t, self) != mustDigest(t, nb) {
		t.Fatal("Merge(b,b) != Normalize(b)")
	}
	if _, err := Merge(); err == nil {
		t.Fatal("Merge() must fail")
	}
}

func TestPropAndSetProp(t *testing.T) {
	c := Component{Properties: []Property{{Name: PropResolution, Value: "resolved"}, {Name: PropAPI, Value: "x"}}}
	if c.Prop(PropResolution) != "resolved" || c.Prop("missing") != "" {
		t.Fatal("Prop")
	}
	c.SetProp(PropAPI, "y")
	if c.Prop(PropAPI) != "y" || len(c.Properties) != 2 {
		t.Fatalf("SetProp: %+v", c.Properties)
	}
	if CryptoAssets(nil) != nil {
		t.Fatal("CryptoAssets(nil)")
	}
}

func FuzzParse(f *testing.F) {
	for _, name := range []string{"valid_minimal.json", "scan_input.json", "valid_deprecated_curve.json"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`{"components":[{"type":"file","name":"a"},{"type":"file","bom-ref":"b","name":"a"}],"dependencies":[{"ref":"b"}]}`))
	f.Add([]byte(`{"components":[null,{"evidence":{"occurrences":[{"line":null}]}}],"version":1e2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := Parse(data)
		if err != nil {
			return
		}
		m1, err := Marshal(b)
		if err != nil {
			t.Fatalf("Marshal after Parse: %v", err)
		}
		b2, err := Parse(m1)
		if err != nil {
			t.Fatalf("Parse(Marshal(b)): %v\n%s", err, m1)
		}
		m2, err := Marshal(b2)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(m1, m2) {
			t.Fatalf("Parse/Marshal not stable:\n%s\n%s", m1, m2)
		}
		if err := Normalize(b2); err != nil {
			return
		}
		n1, err := Marshal(b2)
		if err != nil {
			t.Fatal(err)
		}
		b4, err := Parse(n1)
		if err != nil {
			t.Fatalf("Parse(normalized): %v", err)
		}
		if err := Normalize(b4); err != nil {
			t.Fatalf("Normalize of normalized BOM failed: %v", err)
		}
		n2, err := Marshal(b4)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(n1, n2) {
			t.Fatalf("Normalize not idempotent:\n%s\n%s", n1, n2)
		}
	})
}
