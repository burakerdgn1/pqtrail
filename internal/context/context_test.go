package bomcontext

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
	"pqtrail/internal/mosca"
)

const example = `{
  "version": "pqtrail-context/v0.1",
  "quantumThreatYear": 2030,
  "organization": { "sector": "finance", "protectionNeed": "very-high" },
  "defaults": { "criticality": "normal", "dataShelfLifeYears": 5, "migrationYears": 3 },
  "rules": [
    { "glob": "apps/backend/src/vault/**", "criticality": "critical", "dataShelfLifeYears": 15 },
    { "glob": "**/*.test.ts", "criticality": "none" }
  ]
}`

func TestParseExample(t *testing.T) {
	f, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if ThreatYear(f) != 2030 || f.Organization.ProtectionNeed != "very-high" || len(f.Rules) != 2 {
		t.Fatalf("unexpected parse: %+v", f)
	}
	if *f.Rules[0].DataShelfLifeYears != 15 || f.Rules[0].MigrationYears != nil {
		t.Fatalf("rule 0: %+v", f.Rules[0])
	}
}

func TestParseFillsDefaults(t *testing.T) {
	// Default() is the context without a file; a file that omits testCode
	// means "production" instead (TestTestCodeIsInCanonicalForm).
	f, err := Parse([]byte(`{"version":"pqtrail-context/v0.1","testCode":"none"}`))
	if err != nil {
		t.Fatal(err)
	}
	d1, err := Digest(f)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := Digest(Default())
	if err != nil {
		t.Fatal(err)
	}
	d3, err := Digest(nil)
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 || d2 != d3 {
		t.Fatalf("digests differ: %s %s %s", d1, d2, d3)
	}
	c, err := Canonical(nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"defaults":{"criticality":"normal","dataShelfLifeYears":5,"migrationYears":3},"quantumThreatYear":2030,"testCode":"none","version":"pqtrail-context/v0.1"}`
	if string(c) != want {
		t.Fatalf("canonical:\n got %s\nwant %s", c, want)
	}
	if !strings.HasPrefix(d1, "sha256:") || len(d1) != 7+64 {
		t.Fatalf("digest format: %s", d1)
	}
}

func TestDigestStableAcrossFormatting(t *testing.T) {
	a, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	var m any
	if err := json.Unmarshal([]byte(example), &m); err != nil {
		t.Fatal(err)
	}
	compact, _ := json.Marshal(m)
	b, err := Parse(compact)
	if err != nil {
		t.Fatal(err)
	}
	da, _ := Digest(a)
	db, _ := Digest(b)
	if da != db {
		t.Fatal("digest depends on formatting")
	}
	b.Rules[1].Criticality = "high"
	if dc, _ := Digest(b); dc == da {
		t.Fatal("digest ignores rule change")
	}
}

func TestParseRejects(t *testing.T) {
	v := `"version":"pqtrail-context/v0.1"`
	cases := map[string]string{
		"not json":            `nope`,
		"array":               `[]`,
		"empty":               ``,
		"wrong version":       `{"version":"pqtrail-context/v0.2"}`,
		"missing version":     `{}`,
		"unknown top":         `{` + v + `,"extra":1}`,
		"unknown nested":      `{` + v + `,"defaults":{"foo":1}}`,
		"unknown rule member": `{` + v + `,"rules":[{"glob":"a","x":1}]}`,
		"case-folded name":    `{"Version":"pqtrail-context/v0.1"}`,
		"duplicate member":    `{` + v + `,` + v + `}`,
		"null member":         `{` + v + `,"defaults":null}`,
		"null rule":           `{` + v + `,"rules":[null]}`,
		"trailing data":       `{` + v + `} {}`,
		"bad criticality":     `{` + v + `,"defaults":{"criticality":"extreme"}}`,
		"upper criticality":   `{` + v + `,"rules":[{"glob":"a","criticality":"NONE"}]}`,
		"empty criticality":   `{` + v + `,"rules":[{"glob":"a","criticality":""}]}`,
		"empty protection":    `{` + v + `,"organization":{"protectionNeed":""}}`,
		"duplicate in rule":   `{` + v + `,"rules":[{"glob":"a","glob":"b"}]}`,
		"negative years":      `{` + v + `,"defaults":{"dataShelfLifeYears":-1}}`,
		"too many years":      `{` + v + `,"rules":[{"glob":"a","migrationYears":101}]}`,
		"fractional years":    `{` + v + `,"defaults":{"migrationYears":1.5}}`,
		"string years":        `{` + v + `,"defaults":{"migrationYears":"3"}}`,
		"threat too early":    `{` + v + `,"quantumThreatYear":2023}`,
		"threat too late":     `{` + v + `,"quantumThreatYear":2101}`,
		"threat zero":         `{` + v + `,"quantumThreatYear":0}`,
		"empty glob":          `{` + v + `,"rules":[{"glob":""}]}`,
		"missing glob":        `{` + v + `,"rules":[{"criticality":"high"}]}`,
		"absolute glob":       `{` + v + `,"rules":[{"glob":"/etc/**"}]}`,
		"dotdot glob":         `{` + v + `,"rules":[{"glob":"../x"}]}`,
		"partial doublestar":  `{` + v + `,"rules":[{"glob":"a/b**"}]}`,
		"bad protection need": `{` + v + `,"organization":{"protectionNeed":"ultra"}}`,
		"rules not array":     `{` + v + `,"rules":{}}`,
		"defaults not object": `{` + v + `,"defaults":[]}`,
		"version not scalar":  `{"version":{}}`,
		"invalid utf8":        "{\"version\":\"\xff\"}",
	}
	for name, in := range cases {
		if f, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted: %+v", name, f)
		}
	}
	big := `{` + v + `,"organization":{"sector":"` + strings.Repeat("a", MaxBytes) + `"}}`
	if _, err := Parse([]byte(big)); err == nil {
		t.Error("oversized file accepted")
	}
}

func TestParseBoundaries(t *testing.T) {
	v := `"version":"pqtrail-context/v0.1"`
	for _, in := range []string{
		`{` + v + `,"quantumThreatYear":2024}`,
		`{` + v + `,"quantumThreatYear":2100}`,
		`{` + v + `,"defaults":{"dataShelfLifeYears":0,"migrationYears":100}}`,
		`{` + v + `,"rules":[]}`,
		`{` + v + `,"organization":{}}`,
	} {
		if _, err := Parse([]byte(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"**", "a", true},
		{"**", "a/b/c", true},
		{"**", "", true},
		{"a/**", "a", true}, // ** matches zero segments
		{"a/**", "a/b/c", true},
		{"a/**", "ab/c", false},
		{"**/b", "b", true},
		{"**/b", "a/x/b", true},
		{"**/b", "a/x/bb", false},
		{"a/**/b", "a/b", true},
		{"a/**/b", "a/x/y/b", true},
		{"a/**/b", "a/x/y/c", false},
		{"**/*.test.ts", "src/a.test.ts", true},
		{"**/*.test.ts", "a.test.ts", true},
		{"**/*.test.ts", "src/a.test.tsx", false},
		{"*.ts", "src/a.ts", false}, // * does not cross '/'
		{"*.ts", "a.ts", true},
		{"*.ts", ".ts", true},
		{"src/*", "src/a/b", false},
		{"src/*", "src/a", true},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"a?c", "a/c", false}, // ? does not match '/'
		{"a?c", "aüc", true},  // ? is one rune
		{"*a*b*", "xaybz", true},
		{"*a*b*", "xbya", false},
		{"a*", "a", true},
		{"[ab]", "[ab]", true}, // no character classes
		{"[ab]", "a", false},
		{"a\\b", "a\\b", true}, // no escaping
		{"apps/backend/src/vault/**", "apps/backend/src/vault/keys/k.ts", true},
		{"apps/backend/src/vault/**", "apps/backend/src/vaults/k.ts", false},
		{"src/a.ts", "./src/a.ts", true},
		{"src/a.ts", "src/a.ts/", false},
		{"**/**", "a/b", true},
		{"**/x/**", "a/x", true},
		{"**/x/**", "a/y", false},
		{"/abs", "/abs", false},  // invalid glob matches nothing
		{"a/**b", "a/xb", false}, // invalid glob
		{"", "", false},
	}
	for _, c := range cases {
		if got := Match(c.glob, c.path); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.glob, c.path, got, c.want)
		}
	}
}

func TestGlobPathological(t *testing.T) {
	g := strings.Repeat("**/", 200) + "x"
	p := strings.Repeat("a/", 500) + "y"
	if Match(g, p) {
		t.Fatal("unexpected match")
	}
	if !Match(strings.Repeat("*a", 100), strings.Repeat("a", 2000)) {
		t.Fatal("expected match")
	}
}

func occ(locs ...string) *cbom.Evidence {
	e := &cbom.Evidence{}
	for _, l := range locs {
		e.Occurrences = append(e.Occurrences, cbom.Occurrence{Location: l})
	}
	return e
}

func asset(ref, name, primitive string, ev *cbom.Evidence, props ...cbom.Property) cbom.Component {
	return cbom.Component{
		Type: cbom.TypeCryptoAsset, BOMRef: ref, Name: name,
		CryptoProperties: &cbom.CryptoProperties{AssetType: "algorithm",
			AlgorithmProperties: &cbom.AlgorithmProperties{Primitive: primitive}},
		Evidence: ev, Properties: props,
	}
}

func testBOM() *cbom.BOM {
	test := cbom.Property{Name: PropContext, Value: "test"}
	return &cbom.BOM{Components: []cbom.Component{
		{Type: cbom.TypeFile, BOMRef: "file:x", Name: "x"},
		asset("crypto:vault", "RSA-2048", "pke", occ("apps/backend/src/vault/k.ts", "apps/web/a.ts")),
		asset("crypto:testonly", "ECDSA-P-256", "signature", occ("src/sig.test.ts")),
		asset("crypto:hash", "SHA-256", "hash", occ("apps/backend/src/vault/h.ts")),
		asset("crypto:marked", "Ed25519", "signature", occ("fixtures/a.ts"), test),
		asset("crypto:marked-vault", "X25519", "key-agree", occ("apps/backend/src/vault/t.ts"), test),
		asset("crypto:noloc", "DH-2048", "key-agree", nil),
		asset("", "RSA", "pke", nil),
	}}
}

func TestAnnotate(t *testing.T) {
	f, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	f.TestCode = TestCodeNone
	want := map[string]AssetContext{
		"crypto:vault": {Criticality: "critical", DataShelfLifeYears: 15, MigrationYears: 3,
			Mosca: &mosca.Result{X: 15, Y: 3, Z: 4, AtRisk: true}},
		"crypto:testonly": {Criticality: "none", DataShelfLifeYears: 5, MigrationYears: 3,
			Mosca: &mosca.Result{X: 5, Y: 3, Z: 4, AtRisk: true}},
		"crypto:hash": {Criticality: "critical", DataShelfLifeYears: 15, MigrationYears: 3},
		"crypto:marked": {Criticality: "none", DataShelfLifeYears: 5, MigrationYears: 3,
			Mosca: &mosca.Result{X: 5, Y: 3, Z: 4, AtRisk: true}},
		// test marker loses against an explicitly matching rule
		"crypto:marked-vault": {Criticality: "critical", DataShelfLifeYears: 15, MigrationYears: 3,
			Mosca: &mosca.Result{X: 15, Y: 3, Z: 4, AtRisk: true}},
		"crypto:noloc": {Criticality: "normal", DataShelfLifeYears: 5, MigrationYears: 3,
			Mosca: &mosca.Result{X: 5, Y: 3, Z: 4, AtRisk: true}},
	}
	check := func() {
		t.Helper()
		if got := Annotate(f, testBOM(), 2026); !reflect.DeepEqual(got, want) {
			gj, _ := json.Marshal(got)
			wj, _ := json.Marshal(want)
			t.Fatalf("Annotate:\n got %s\nwant %s", gj, wj)
		}
	}
	check()
	// Without the opt-in only the marked asset that no rule matches differs.
	f.TestCode = TestCodeProduction
	m := want["crypto:marked"]
	m.Criticality = "normal"
	want["crypto:marked"] = m
	check()
}

func TestAnnotateDefaultAndLaterRuleWins(t *testing.T) {
	got := Annotate(nil, testBOM(), 2029)
	if c := got["crypto:marked"]; c.Criticality != "none" || c.Mosca == nil || c.Mosca.Z != 1 {
		t.Fatalf("default marked: %+v", c)
	}
	if c := got["crypto:vault"]; c.Criticality != "normal" || c.DataShelfLifeYears != 5 {
		t.Fatalf("default vault: %+v", c)
	}
	f, err := Parse([]byte(`{"version":"pqtrail-context/v0.1","quantumThreatYear":2035,"testCode":"none",
		"defaults":{"criticality":"high","dataShelfLifeYears":1,"migrationYears":1},
		"rules":[{"glob":"apps/**","criticality":"critical","migrationYears":9},
		         {"glob":"apps/web/**","criticality":"normal"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	got = Annotate(f, testBOM(), 2030)
	// vault occurrence: critical,1,9; web occurrence: normal,1,9 → max
	if c := got["crypto:vault"]; c.Criticality != "critical" || c.MigrationYears != 9 ||
		*c.Mosca != (mosca.Result{X: 1, Y: 9, Z: 5, AtRisk: true}) {
		t.Fatalf("vault: %+v %+v", c, c.Mosca)
	}
	// No rule matches src/sig.test.ts and the component carries no
	// pqtrail:context marker, so the file's defaults apply: a file name alone
	// never lowers criticality.
	if c := got["crypto:testonly"]; c.Criticality != "high" || c.DataShelfLifeYears != 1 || c.MigrationYears != 1 ||
		*c.Mosca != (mosca.Result{X: 1, Y: 1, Z: 5, AtRisk: false}) {
		t.Fatalf("testonly: %+v %+v", c, c.Mosca)
	}
	// Marked as test code, opted in and no rule matches: none despite defaults "high".
	if c := got["crypto:marked"]; c.Criticality != "none" || c.Mosca.AtRisk {
		t.Fatalf("marked: %+v %+v", c, c.Mosca)
	}
}

func TestLaterRuleWinsOnSameOccurrence(t *testing.T) {
	b := &cbom.BOM{Components: []cbom.Component{asset("a", "RSA", "pke", occ("apps/web/a.ts"))}}
	for _, c := range []struct{ rules, want string }{
		{`{"glob":"apps/**","criticality":"critical"},{"glob":"apps/web/**","criticality":"normal"}`, "normal"},
		{`{"glob":"apps/web/**","criticality":"normal"},{"glob":"apps/**","criticality":"critical"}`, "critical"},
		// A later rule only overrides what it sets.
		{`{"glob":"apps/**","criticality":"critical"},{"glob":"**","migrationYears":9}`, "critical"},
	} {
		f, err := Parse([]byte(`{"version":"pqtrail-context/v0.1","rules":[` + c.rules + `]}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := Annotate(f, b, 2026)["a"].Criticality; got != c.want {
			t.Errorf("%s: %s, want %s", c.rules, got, c.want)
		}
	}
}

func TestOccurrenceMarker(t *testing.T) {
	ev := func(ctx ...string) *cbom.Evidence {
		e := &cbom.Evidence{}
		for _, c := range ctx {
			e.Occurrences = append(e.Occurrences, cbom.Occurrence{Location: "x.ts", AdditionalContext: c})
		}
		return e
	}
	prop := func(v string) cbom.Property { return cbom.Property{Name: PropContext, Value: v} }
	for _, c := range []struct {
		name  string
		ev    *cbom.Evidence
		props []cbom.Property
		want  string
	}{
		{"all occurrences test", ev("pqtrail:context=test", "node:crypto.sign; pqtrail:context=test"), nil, "none"},
		{"one production occurrence", ev("pqtrail:context=test", "node:crypto.sign"), nil, "normal"},
		// Merged component: the union of properties must not hide production use.
		{"merged with property", ev("pqtrail:context=test", "node:crypto.sign"), []cbom.Property{prop("test")}, "normal"},
		{"conflicting properties", ev("a", "b"), []cbom.Property{prop("production"), prop("test")}, "normal"},
		{"property only", ev("a"), []cbom.Property{prop("test")}, "none"},
		{"property, no occurrences", nil, []cbom.Property{prop("test")}, "none"},
		{"substring is no marker", ev("xpqtrail:context=testing"), nil, "normal"},
	} {
		b := &cbom.BOM{Components: []cbom.Component{asset("a", "RSA", "pke", c.ev, c.props...)}}
		if got := Annotate(nil, b, 2026)["a"].Criticality; got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestPolicyInput(t *testing.T) {
	f, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	in := PolicyInput(f, Annotate(f, testBOM(), 2026))
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	_ = json.Unmarshal(raw, &back)
	if back["quantumThreatYear"].(float64) != 2030 {
		t.Fatalf("threat year: %v", back["quantumThreatYear"])
	}
	org := back["organization"].(map[string]any)
	if org["sector"] != "finance" || org["protectionNeed"] != "very-high" {
		t.Fatalf("organization: %v", org)
	}
	v := back["assets"].(map[string]any)["crypto:vault"].(map[string]any)
	m := v["mosca"].(map[string]any)
	if v["criticality"] != "critical" || m["atRisk"] != true || m["z"].(float64) != 4 {
		t.Fatalf("vault: %v", v)
	}
	if _, ok := back["assets"].(map[string]any)["crypto:hash"].(map[string]any)["mosca"]; ok {
		t.Fatal("hash has mosca")
	}
	if _, ok := in["quantumThreatYear"].(json.Number); !ok {
		t.Fatalf("numbers should be json.Number, got %T", in["quantumThreatYear"])
	}
	empty := PolicyInput(nil, nil)
	if len(empty["assets"].(map[string]any)) != 0 || len(empty["organization"].(map[string]any)) != 0 {
		t.Fatalf("empty: %v", empty)
	}
}

func TestMergeIgnoresTestUsesNextToRealOnes(t *testing.T) {
	test := AssetContext{Criticality: CriticalityNone, DataShelfLifeYears: 30, MigrationYears: 9}
	real := AssetContext{Criticality: CriticalityNormal, DataShelfLifeYears: 5, MigrationYears: 3}
	for _, got := range []AssetContext{merge(test, real), merge(real, test), merge(merge(test, real), test)} {
		if got != real {
			t.Errorf("got %+v, want the production use %+v", got, real)
		}
	}
	other := AssetContext{Criticality: CriticalityNone, DataShelfLifeYears: 1, MigrationYears: 10}
	if got := merge(test, other); got.DataShelfLifeYears != 30 || got.MigrationYears != 10 {
		t.Errorf("two test uses: got %+v, want the larger values", got)
	}
}
