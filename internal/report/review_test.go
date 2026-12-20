package report

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
)

// Review F2 C8: every table of the signed report must neutralise untrusted
// text in the same way as the roadmap.
func TestUntrustedTextIsInertEverywhere(t *testing.T) {
	const evil = "https://evil.example/x www.evil.example @acme/team a@b.example &#x202e;q ~~x~~ \u202e\u200b\u3164 $x$ `c` | <b>"
	loc := []Location{{File: evil, Line: 1, API: evil}}
	d := Data{Target: evil, Commit: evil, ScannerVersion: evil, CBOMDigest: evil, Engine: evil, EvaluationDate: evil,
		ContextDigest: evil, ResultDigest: evil, Coverage: []string{evil},
		Policies: []Policy{{evil, evil, evil}},
		Assets:   []Asset{{Name: evil, Primitive: evil, Resolved: true, Locations: loc}, {Name: evil, Primitive: evil, API: evil, Locations: loc}},
		Findings: []Finding{{RuleID: evil, Severity: evil, Deadline: evil, Message: evil, AssetName: evil, Source: evil, Criticality: evil, Locations: loc}}}
	s := string(Render(d))
	escaped := regexp.MustCompile("\\\\[!-/:-@\\[-`{-~]")
	for _, l := range strings.Split(s, "\n") {
		if !strings.Contains(l, "acme") {
			continue
		}
		if m := regexp.MustCompile("://|(?i:www\\.)|[&~`<>$]").FindString(escaped.ReplaceAllString(l, "§")); m != "" {
			t.Errorf("active %q in %s", m, l)
		}
		if strings.ContainsAny(l, "\u202e\u200b\u3164") {
			t.Errorf("invisible character in %+q", l)
		}
		if strings.Contains(l, "@acme") || strings.Contains(l, "a@b") {
			t.Errorf("mention or address in %s", l)
		}
	}
	if strings.Count(s, "acme") < 15 {
		t.Fatalf("test covers only %d places", strings.Count(s, "acme"))
	}
}

func analysis(t *testing.T, ctx string, marked int) *bomcontext.Analysis {
	t.Helper()
	var f *bomcontext.File
	if ctx != "" {
		var err error
		if f, err = bomcontext.Parse([]byte(ctx)); err != nil {
			t.Fatal(err)
		}
	}
	ev := &cbom.Evidence{}
	for i := range marked {
		ev.Occurrences = append(ev.Occurrences, cbom.Occurrence{Location: fmt.Sprintf("test/%03d@x.js", i), AdditionalContext: "x pqtrail:context=test"})
	}
	return bomcontext.Analyze(f, &cbom.BOM{Components: []cbom.Component{{Type: cbom.TypeCryptoAsset, BOMRef: "a", Name: "MD5", Evidence: ev}}}, 2026)
}

func render(a *bomcontext.Analysis, given bool) string {
	return string(Render(Data{Context: a, ContextGiven: given}))
}

func TestContextListsAreBounded(t *testing.T) {
	rules := strings.Repeat(`{"glob":"nope/**"},`, maxRules+4) + `{"glob":"test/00*","criticality":"high"}`
	s := render(analysis(t, `{"version":"pqtrail-context/v0.1","testCode":"none","rules":[`+rules+`]}`, maxTestUses+15), true)
	for _, want := range []string{
		"54 of 55 rules match no use", "5 more rules are not shown, 4 of them without a matching use",
		"65 uses of cryptography", "- 55 treated as test code", "- 10 matched by a rule", "15 more uses are not shown, 5 of them treated as test code",
		"| Uses marked as test code | 65, 55 of them treated as test code;",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if n := strings.Count(s, "| test code, criticality none |"); n != maxTestUses {
		t.Errorf("%d uses listed, want %d", n, maxTestUses)
	}
}

func TestContextSectionsNameTheSource(t *testing.T) {
	const file = `{"version":"pqtrail-context/v0.1"`
	for name, c := range map[string]struct {
		s         string
		want, not []string
	}{
		"no file":   {render(analysis(t, "", 1), false), []string{"No context file was given", "1 use of cryptography", "1 asset has criticality none", "path that looks like test code 1"}, []string{"The context file enables", "Supplied by"}},
		"file":      {render(analysis(t, file+"}", 1), true), []string{"Supplied by the operator", "- 1 treated as production code", "No asset has criticality none"}, []string{"No context file", "treated as test code because"}},
		"opt-in":    {render(analysis(t, file+`,"testCode":"none"}`, 2), true), []string{"The context file enables this", "derived from the path"}, []string{"No context file"}},
		"unmarked":  {render(analysis(t, "", 0), false), []string{"No use is in a file whose path looks like test code."}, []string{"| Treated as |"}},
		"all rules": {render(analysis(t, file+`,"organization":{"sector":"a|b"},"rules":[{"glob":"**","criticality":"none"}]}`, 3), true), []string{"operator rule 1", `| a\|b |`, "- 3 matched by a rule"}, []string{"treated as test code because", "(no match)"}},
	} {
		for _, w := range c.want {
			if !strings.Contains(c.s, w) {
				t.Errorf("%s: missing %q in\n%s", name, w, c.s)
			}
		}
		for _, w := range c.not {
			if strings.Contains(c.s, w) {
				t.Errorf("%s: unexpected %q", name, w)
			}
		}
	}
}
