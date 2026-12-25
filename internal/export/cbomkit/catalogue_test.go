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
	for _, bundle := range []string{"tr-02102-1", "tr-02102-1@2026-01.1", "tr-02102-1@2026-01.2"} {
		t.Run(bundle, func(t *testing.T) { testCatalogue(t, filepath.Join(policyRoot, bundle)) })
	}
}

func testCatalogue(t *testing.T, dir string) {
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
//
// The block of tr-02102-1@2026-01.2 is newer (review of CBOMkit PR 467). The
// packs published before it keep the older block; their next versions carry
// the newer one. The newer block is compared from its line "# Rules of this
// block:" on, because the comment above that line says which block it is.
func TestSharedClassification(t *testing.T) {
	block := func(bundle, name, from string) string {
		src := string(readFile(t, filepath.Join(policyRoot, bundle, "classify.rego")))
		begin, end := strings.Index(src, "# BEGIN shared "+name), strings.Index(src, "# END shared "+name)
		if begin < 0 || end < begin {
			t.Fatalf("%s: no block %q", bundle, name)
		}
		if from != "" {
			i := strings.Index(src[begin:end], from)
			if i < 0 {
				t.Fatalf("%s: block %q has no line %q", bundle, name, from)
			}
			begin += i
		}
		return src[begin:end]
	}
	groups := []struct {
		name, from string
		bundles    []string
	}{
		{"classification", "", []string{"tr-02102-1", "bafin-am-11-2026", "nis-cg-roadmap",
			"tr-02102-1@2026-01.1", "bafin-am-11-2026@2026-12-07.1", "pqc-leitlinie-de", "bsi-ecc-hinweis"}},
		{"classification", "\n# Rules of this block:\n", []string{"tr-02102-1@2026-01.2",
			"bafin-am-11-2026@2026-12-07.2", "pqc-leitlinie-de@2026-09-11.1", "bsi-ecc-hinweis@2026-12-18.1"}},
		{"quantum vulnerability", "", []string{"bafin-am-11-2026", "nis-cg-roadmap", "bafin-am-11-2026@2026-12-07.1", "pqc-leitlinie-de", "bsi-ecc-hinweis",
			"bafin-am-11-2026@2026-12-07.2", "pqc-leitlinie-de@2026-09-11.1", "bsi-ecc-hinweis@2026-12-18.1"}},
	}
	for _, g := range groups {
		want := block(g.bundles[0], g.name, g.from)
		if len(want) < 1000 {
			t.Fatalf("%s: block %q has only %d bytes", g.bundles[0], g.name, len(want))
		}
		for _, b := range g.bundles[1:] {
			if block(b, g.name, g.from) != want {
				t.Errorf("%s: block %q differs from %s", b, g.name, g.bundles[0])
			}
		}
	}
	// The two classification blocks are different, and every pack with a
	// classification block is listed above.
	if block("tr-02102-1@2026-01.2", "classification", "") == block("tr-02102-1@2026-01.1", "classification", "") {
		t.Error("tr-02102-1@2026-01.2 carries the older block")
	}
	listed := map[string]bool{}
	for _, g := range groups {
		if g.name == "classification" {
			for _, b := range g.bundles {
				listed[b] = true
			}
		}
	}
	paths, err := filepath.Glob(filepath.Join(policyRoot, "*", "classify.rego"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no classify.rego: %v", err)
	}
	for _, p := range paths {
		bundle := filepath.Base(filepath.Dir(p))
		if strings.Contains(string(readFile(t, p)), "# BEGIN shared classification") && !listed[bundle] {
			t.Errorf("%s: classification block not compared", bundle)
		}
	}
}
