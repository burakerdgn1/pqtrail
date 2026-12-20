package cbomkit

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// A catalogue row: rule id without prefix, severity, deadline, section, page.
type catalogueRow [5]string

var (
	findingRe   = regexp.MustCompile(`"TR02102-1-([A-Z0-9-]+)", "([a-z]+)", "([0-9-]*)",`)
	sourceRe    = regexp.MustCompile(`a, (tr|pqtrail_source|mceliece_note)\("([^"]*)"(?:, "([^"]*)")?\)`)
	testRowRe   = regexp.MustCompile(`(?m)^\t\["([A-Z0-9-]+)", "([a-z]+)", "([0-9-]*)", (?:(?:tr|own)_src\("([^"]*)"(?:, "([^"]*)")?\)|\{.*?"section": "([^"]*)", "page": "([^"]*)"\})`)
	readmeRowRe = regexp.MustCompile(`(?m)^\| TR02102-1-([A-Z0-9-]+) \| .* \| ([a-z]+) \| ([0-9–-]+) \| ([^|]+) \| ([^|]+) \|$`)
)

func sortedRows(m map[catalogueRow]bool) []string {
	var out []string
	for r := range m {
		out = append(out, strings.Join(r[:], " | "))
	}
	sort.Strings(out)
	return out
}

// TestCatalogue: the rules of tr-02102-1, the source-derived table in
// catalogue_test.rego and the README catalogue list the same (rule, severity,
// deadline, section, page) tuples. A rule without a pinned citation fails.
func TestCatalogue(t *testing.T) {
	dir := filepath.Join(policyRoot, "tr-02102-1")
	rules := string(readFile(t, filepath.Join(dir, "rules.rego")))
	fromRules := map[catalogueRow]bool{}
	calls := 0
	for _, block := range strings.Split(rules, "\nfindings contains f if {")[1:] {
		calls++
		f, s := findingRe.FindStringSubmatch(block), sourceRe.FindStringSubmatch(block)
		if f == nil || s == nil {
			t.Fatalf("rule %d: no literal finding or source:\n%.300s", calls, block)
		}
		fromRules[catalogueRow{f[1], f[2], f[3], s[2], s[3]}] = true
	}
	if calls < 60 {
		t.Fatalf("only %d rules found", calls)
	}

	fromTest := map[catalogueRow]bool{}
	for _, m := range testRowRe.FindAllStringSubmatch(string(readFile(t, filepath.Join(dir, "catalogue_test.rego"))), -1) {
		fromTest[catalogueRow{m[1], m[2], m[3], m[4] + m[6], m[5] + m[7]}] = true
	}
	fromReadme := map[catalogueRow]bool{}
	for _, m := range readmeRowRe.FindAllStringSubmatch(string(readFile(t, filepath.Join(dir, "README.md"))), -1) {
		fromReadme[catalogueRow{m[1], m[2], strings.Trim(m[3], "–"), m[4], strings.Trim(m[5], "–")}] = true
	}
	for name, got := range map[string]map[catalogueRow]bool{"catalogue_test.rego": fromTest, "README.md": fromReadme} {
		for _, r := range sortedRows(fromRules) {
			if !got[catalogueRow(strings.Split(r, " | "))] {
				t.Errorf("%s: missing %s", name, r)
			}
		}
		for _, r := range sortedRows(got) {
			if !fromRules[catalogueRow(strings.Split(r, " | "))] {
				t.Errorf("%s: no such rule: %s", name, r)
			}
		}
	}
}

// The bundles are self-contained, so the classification of post-quantum and
// classical schemes is copied. The copies must not drift apart.
func TestSharedClassification(t *testing.T) {
	block := func(bundle, name string) string {
		src := string(readFile(t, filepath.Join(policyRoot, bundle, "classify.rego")))
		begin, end := strings.Index(src, "# BEGIN shared "+name), strings.Index(src, "# END shared "+name)
		if begin < 0 || end < begin {
			t.Fatalf("%s: no block %q", bundle, name)
		}
		return src[begin:end]
	}
	for name, bundles := range map[string][]string{
		"classification":        {"tr-02102-1", "bafin-am-11-2026", "nis-cg-roadmap"},
		"quantum vulnerability": {"bafin-am-11-2026", "nis-cg-roadmap"},
	} {
		for _, b := range bundles[1:] {
			if block(b, name) != block(bundles[0], name) {
				t.Errorf("%s: block %q differs from %s", b, name, bundles[0])
			}
		}
	}
}
