package roadmap

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"pqtrail/internal/cbom"
	"pqtrail/internal/policy"
)

var (
	escaped = regexp.MustCompile(`\\[!-/:-@\[-` + "`" + `{-~]`)
	active  = regexp.MustCompile("[`<>\\[\\]*_~!]|://|(?i:www\\.)")
)

// checkCells verifies that no untrusted text broke out of its table cell.
func checkCells(t *testing.T, md []byte) {
	t.Helper()
	if !utf8.Valid(md) {
		t.Fatal("Markdown is not valid UTF-8")
	}
	cols := 0
	for _, l := range strings.Split(string(md), "\n") {
		for _, c := range l {
			if !unicode.IsPrint(c) {
				t.Fatalf("unprintable %U in %q", c, l)
			}
		}
		if !strings.HasPrefix(l, "|") {
			cols = 0
			continue
		}
		plain := escaped.ReplaceAllString(l, "§") // placeholder: do not join the neighbours
		n := strings.Count(plain, "|")
		if cols == 0 {
			cols = n
		}
		if n != cols || !strings.HasSuffix(plain, "|") {
			t.Fatalf("row has %d columns, want %d: %q", n, cols, l)
		}
		if active.MatchString(plain) {
			t.Fatalf("active content in %q", l)
		}
	}
}

func TestMarkdownNeutralisesUntrustedText(t *testing.T) {
	md := Markdown(sampleRoadmap(t))
	checkCells(t, md)
	if !bytes.Contains(md, []byte(`\<img src=x\>\|`)) || !bytes.Contains(md, []byte(`\\u202e`)) {
		t.Fatalf("hostile name not shown escaped:\n%s", md)
	}
	if got := cell(strings.Repeat("|", 1000)); got != strings.Repeat(`\|`, maxCellRunes)+"…" {
		t.Fatalf("long cell: %d bytes", len(got))
	}
}

func FuzzRoadmap(f *testing.F) {
	f.Add("RSA-2048", "src/a.ts", "R-1", "2031-12-31", "medium", 3)
	f.Add("a|b\n# <b>", "[x](http://y)", "`", "", "info", -1)
	f.Add("\\", "\\|", "www.x.y", "2026-01-01", "critical", 0)
	f.Add("\xff\u202e&lt;", "", "", "0000-01-01", "low", 1)
	f.Fuzz(func(t *testing.T, name, loc, rule, deadline, sev string, line int) {
		c := asset("crypto:1", name, "pke")
		c.Evidence = &cbom.Evidence{Occurrences: []cbom.Occurrence{{Location: loc, Line: &line}}}
		b := &cbom.BOM{Components: []cbom.Component{c}}
		d, err := cbom.Digest(b)
		if err != nil {
			return
		}
		res := &policy.Result{Policy: PolicyBaFin, EvaluationDate: day, CBOMDigest: d, Findings: []policy.Finding{
			{RuleID: rule, Severity: sev, Deadline: deadline, AssetRef: "crypto:1"},
			{RuleID: rule, Severity: "low", AssetRef: loc},
		}}
		r, err := Build(b, []*policy.Result{res}, nil, day)
		if err != nil {
			return
		}
		n := 0
		for _, g := range r.Groups {
			for _, it := range g.Items {
				n += len(it.Findings)
			}
		}
		if n != 2 {
			t.Fatalf("%d findings on the roadmap, want 2", n)
		}
		checkCells(t, Markdown(r))
		if _, err := JSON(r); err != nil {
			t.Skip("not representable in JCS")
		}
	})
}
