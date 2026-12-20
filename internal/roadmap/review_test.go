package roadmap

import (
	"strings"
	"testing"

	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/policy"
)

func row(t *testing.T, md, first string) string {
	t.Helper()
	for _, l := range strings.Split(md, "\n") {
		if strings.HasPrefix(l, "| "+first+" |") {
			return l
		}
	}
	t.Fatalf("no row for %s in\n%s", first, md)
	return ""
}

// Review F2 C10: info findings keep their year after the deadline and assets
// without finding or quantum risk are not listed; the text must say both.
func TestTextMatchesGrouping(t *testing.T) {
	b := &cbom.BOM{Components: []cbom.Component{asset("a", "ECDH-P-256", "key-agree", "test/a.js")}}
	const date = "2036-06-01"
	md := string(Markdown(build(t, b, []*policy.Result{result(t, b, "p", date, fnd("A", "info", "2035-12-31", "a"))}, nil, date)))
	if !strings.Contains(md, "By 2035 (1)") {
		t.Fatal("grouping changed")
	}
	for _, want := range []string{"Findings of severity info", "Assets without a finding that are not quantum-vulnerable are not listed"} {
		if !strings.Contains(md, want) {
			t.Errorf("text does not say %q", want)
		}
	}
	if !strings.Contains(row(t, md, "ECDH-P-256"), "| 2035-12-31 (passed) |") {
		t.Errorf("passed deadline not shown as passed: %s", row(t, md, "ECDH-P-256"))
	}
}

// Review F2 C11: "—" in the Mosca column reads as "no quantum risk".
func TestUnresolvedAsymmetricIsNotSilent(t *testing.T) {
	b := &cbom.BOM{Components: []cbom.Component{
		asset("s", "UNRESOLVED", "signature", "a.js"),
		asset("h", "UNRESOLVED", "hash", "b.js"),
		asset("u", "UNRESOLVED", "unknown", "c.js"),
	}}
	r := build(t, b, []*policy.Result{result(t, b, "p", day, fnd("SIG", "medium", "", "s"), fnd("HASH", "medium", "", "h"))},
		bomcontext.Annotate(nil, b, 2026), day)
	md := string(Markdown(r))
	for _, l := range strings.Split(md, "\n") {
		if strings.Contains(l, "SIG: medium") && !strings.Contains(l, "| unknown (unresolved) |") {
			t.Errorf("unresolved signature: %s", l)
		}
		if strings.Contains(l, "HASH: medium") && strings.Contains(l, "unknown") {
			t.Errorf("unresolved hash cannot be at risk: %s", l)
		}
	}
	if !strings.Contains(md, "| Mosca: unknown | 2 ") {
		t.Errorf("summary does not count unresolved assets:\n%.900s", md)
	}
}

// Review F2 C3: locations carry the test-code mark.
func TestLocationsCarryTestMark(t *testing.T) {
	b := &cbom.BOM{Components: []cbom.Component{asset("a", "ECDH-P-256", "key-agree", "src/fixtures/a.js", "src/b.js")}}
	b.Components[0].Evidence.Occurrences[0].AdditionalContext = "x pqtrail:context=test"
	f := fnd("A", "info", "2035-12-31", "a")
	f.Locations = []policy.Location{{Location: "src/fixtures/a.js", Line: 1}, {Location: "src/b.js", Line: 2}}
	r := build(t, b, []*policy.Result{result(t, b, "p", day, f)}, nil, day)
	if got := row(t, string(Markdown(r)), "ECDH-P-256"); !strings.Contains(got, "| src/b.js:2, src/fixtures/a.js:1 (test code) |") {
		t.Errorf("locations: %s", got)
	}
	raw, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), `"testCode":true`) != 1 {
		t.Errorf("roadmap.json: %s", raw)
	}
}

// Review F2 C12.
func TestMentionsNeutralised(t *testing.T) {
	b := &cbom.BOM{Components: []cbom.Component{asset("a", "ECDH-@acme/team a@b.example", "key-agree", "@x/a.js")}}
	md := string(Markdown(build(t, b, nil, bomcontext.Annotate(nil, b, 2026), day)))
	if !strings.Contains(md, "acme/team") {
		t.Fatal("asset not listed")
	}
	if strings.Contains(md, "@") {
		t.Errorf("raw @ in\n%s", md)
	}
}
