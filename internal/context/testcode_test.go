package bomcontext

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
)

const marked = "node:crypto.createECDH pqtrail:context=test"

func uses(locAndContext ...string) *cbom.Evidence {
	e := &cbom.Evidence{}
	for i := 0; i < len(locAndContext); i += 2 {
		line := i/2 + 1
		e.Occurrences = append(e.Occurrences, cbom.Occurrence{Location: locAndContext[i], Line: &line, AdditionalContext: locAndContext[i+1]})
	}
	return e
}

func parse(t testing.TB, members string) *File {
	t.Helper()
	f, err := Parse([]byte(`{"version":"pqtrail-context/v0.1"` + members + `}`))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func ecdh(ev *cbom.Evidence) *cbom.BOM {
	return &cbom.BOM{Components: []cbom.Component{asset("a", "ECDH-P-256", "key-agree", ev)}}
}

// Review F2 C3: the scanned repository chooses its folder names, so a path
// mark must not override the operator's context file unless it opts in.
func TestTestCodeMarkNeedsOptIn(t *testing.T) {
	b := ecdh(uses("src/fixtures/payments/vault.js", marked))
	const strict = `,"defaults":{"criticality":"critical","dataShelfLifeYears":15}`
	for _, c := range []struct {
		name string
		f    *File
		want string
	}{
		{"no context file", nil, "none"},
		{"file omits testCode", parse(t, strict), "critical"},
		{"production", parse(t, strict+`,"testCode":"production"`), "critical"},
		{"opt-in", parse(t, strict+`,"testCode":"none"`), "none"},
		{"file without defaults", parse(t, ""), "normal"},
	} {
		if got := Annotate(c.f, b, 2026)["a"].Criticality; got != c.want {
			t.Errorf("%s: criticality %s, want %s", c.name, got, c.want)
		}
	}
}

func TestTestCodeIsInCanonicalForm(t *testing.T) {
	for _, c := range []struct {
		f    *File
		want string
	}{
		{nil, "none"}, {parse(t, ""), "production"}, {parse(t, `,"testCode":"none"`), "none"},
		{&File{Version: Version}, "production"},
	} {
		raw, err := Canonical(c.f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"testCode":"`+c.want+`"`) {
			t.Errorf("canonical form lacks testCode %s: %s", c.want, raw)
		}
	}
	for _, bad := range []string{`"test"`, `"None"`, `""`, `null`, `true`, `["none"]`} {
		if _, err := Parse([]byte(`{"version":"pqtrail-context/v0.1","testCode":` + bad + `}`)); err == nil {
			t.Errorf("testCode %s accepted", bad)
		}
	}
	if _, err := Canonical(&File{Version: Version, TestCode: "maybe"}); err == nil {
		t.Error("invalid testCode accepted by Canonical")
	}
}

// Review F2 C9 and A16: a rule that matches a marked use wins over the mark,
// whatever the rule sets, and its values count for the asset.
func TestRuleWinsOverTestMark(t *testing.T) {
	// C9: rule for a fixtures folder, production use elsewhere.
	f := parse(t, `,"quantumThreatYear":2036,"testCode":"none","rules":[{"glob":"src/fixtures/vault/**","dataShelfLifeYears":30}]`)
	got := Annotate(f, ecdh(uses("src/fixtures/vault/a.js", marked, "src/app/b.js", "x")), 2026)["a"]
	if got.Criticality != "normal" || got.DataShelfLifeYears != 30 || !got.Mosca.AtRisk {
		t.Errorf("C9: %+v %+v", got, got.Mosca)
	}
	// A16: defaults 1+1 years, rule test/** gives 30 years.
	for _, mode := range []string{"", `,"testCode":"none"`} {
		f = parse(t, mode+`,"defaults":{"dataShelfLifeYears":1,"migrationYears":1},"rules":[{"glob":"test/**","dataShelfLifeYears":30}]`)
		got = Annotate(f, ecdh(uses("src/a.js", "x", "test/vault.js", marked)), 2026)["a"]
		if got.Criticality != "normal" || got.DataShelfLifeYears != 30 || !got.Mosca.AtRisk {
			t.Errorf("A16 (%s): %+v %+v", mode, got, got.Mosca)
		}
	}
	// Without a matching rule the mark still applies and lends nothing.
	f = parse(t, `,"testCode":"none","defaults":{"dataShelfLifeYears":9},"rules":[{"glob":"src/**","dataShelfLifeYears":2}]`)
	got = Annotate(f, ecdh(uses("src/a.js", "x", "test/vault.js", marked)), 2026)["a"]
	if got.DataShelfLifeYears != 2 {
		t.Errorf("unruled test use lent its shelf life: %+v", got)
	}
}

// Review F2 A6: macOS stores file names decomposed (NFD); operators type
// composed characters (NFC).
func TestGlobIgnoresUnicodeNormalization(t *testing.T) {
	const nfc, nfd = "müşteri", "mu\u0308s\u0327teri"
	for _, c := range [][2]string{{nfc + "/**", nfd + "/a.ts"}, {nfd + "/**", nfc + "/a.ts"}, {"m??teri/*", nfd + "/a.ts"}} {
		if !Match(c[0], c[1]) {
			t.Errorf("%+q does not match %+q", c[0], c[1])
		}
	}
}

// Review F2 A13: the canonical form carries the filled defaults and can be
// larger than the file; it has the same limit and must fail at load time.
func TestCanonicalSizeCheckedByParse(t *testing.T) {
	rule := func(n int) string { return `{"glob":"` + strings.Repeat("a", n) + `"}` }
	head := `{"version":"pqtrail-context/v0.1","rules":[`
	var b strings.Builder
	b.WriteString(head)
	for b.Len()+1100 < MaxBytes-1100 {
		b.WriteString(rule(1000) + ",")
	}
	b.WriteString(rule(1000) + "]}")
	pad := MaxBytes - b.Len()
	raw := strings.Replace(b.String(), head, head+rule(pad/2-12)+","+rule(pad-(pad/2-12)-24)+",", 1)
	if len(raw) > MaxBytes || len(raw) < MaxBytes-20 {
		t.Fatalf("test input has %d bytes", len(raw))
	}
	f, err := Parse([]byte(raw))
	if err == nil {
		c, _ := Canonical(f)
		t.Fatalf("accepted %d bytes although the canonical form has %d", len(raw), len(c))
	}
	if !strings.Contains(err.Error(), "defaults") {
		t.Errorf("unclear error: %v", err)
	}
}

// Review F2 A12: cost must not be rules x locations x path depth.
func BenchmarkAnnotateManyRules(b *testing.B) {
	var rules, occs []string
	for i := range 2000 {
		rules = append(rules, fmt.Sprintf(`{"glob":"**/r%d/*.ts","criticality":"high"}`, i))
	}
	for i := range 500 {
		occs = append(occs, strings.Repeat("d/", 100)+fmt.Sprintf("f%d.ts", i), "x")
	}
	f, bom := parse(b, `,"rules":[`+strings.Join(rules, ",")+`]`), ecdh(uses(occs...))
	for b.Loop() {
		Annotate(f, bom, 2026)
	}
}

func TestAnalyzeExplainsItself(t *testing.T) {
	b := &cbom.BOM{Components: []cbom.Component{
		asset("path", "ECDH-P-256", "key-agree", uses("z/test/b.js", marked, "a/test/b.js", marked)),
		asset("rule", "RSA-2048", "pke", uses("demo/a.js", "x", "demo/test/a.js", marked)),
		asset("both", "SHA-256", "hash", uses("demo/a.js", "x", "lib/test/a.js", marked)),
		asset("real", "MD5", "hash", uses("src/a.js", "x", "lib/test/a.js", marked)),
	}}
	const rules = `,"rules":[{"glob":"demo/**","criticality":"none"},{"glob":"Src/**","criticality":"critical"}]`
	a := Analyze(parse(t, `,"testCode":"none"`+rules), b, 2026)
	if want := []int{3, 0}; !reflect.DeepEqual(a.RuleUses, want) || !reflect.DeepEqual(a.UnmatchedRules(), []int{1}) {
		t.Errorf("rule uses %v (unmatched %v), want %v", a.RuleUses, a.UnmatchedRules(), want)
	}
	if want := (map[string]NoneReason{"path": {Path: true}, "rule": {Rule: true}, "both": {Path: true, Rule: true}}); !reflect.DeepEqual(a.None, want) {
		t.Errorf("reasons %+v, want %+v", a.None, want)
	}
	list := func(a *Analysis) (s string) {
		for _, u := range a.TestUses {
			s += fmt.Sprintf("%s:%s:%d ", u.AssetRef, u.Location, u.Treatment)
		}
		return s
	}
	if got, want := list(a), "path:a/test/b.js:0 real:lib/test/a.js:0 both:lib/test/a.js:0 path:z/test/b.js:0 rule:demo/test/a.js:1 "; got != want {
		t.Errorf("test uses %s, want %s", got, want)
	}
	a = Analyze(parse(t, rules), b, 2026)
	if got, want := list(a), "rule:demo/test/a.js:1 path:a/test/b.js:2 real:lib/test/a.js:2 both:lib/test/a.js:2 path:z/test/b.js:2 "; got != want {
		t.Errorf("test uses %s, want %s", got, want)
	}
	if len(a.None) != 1 || !a.None["rule"].Rule {
		t.Errorf("reasons without opt-in: %+v", a.None)
	}
	a = Analyze(parse(t, `,"defaults":{"criticality":"none"}`), b, 2026)
	if len(a.None) != 4 || a.None["path"] != (NoneReason{Default: true}) {
		t.Errorf("reasons with default none: %+v", a.None)
	}
}
