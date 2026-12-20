package bomcontext

import (
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
)

// matchDP is the textbook definition of matching: ok[i][j] = pat[i:] matches
// path[j:]. It serves as a reference for the faster glob.match.
func matchDP(g, p string) bool {
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	pat, path := strings.Split(norm.NFC.String(g), "/"), strings.Split(norm.NFC.String(p), "/")
	n, m := len(pat), len(path)
	ok := make([][]bool, n+1)
	for i := range ok {
		ok[i] = make([]bool, m+1)
	}
	ok[n][m] = true
	for i := n - 1; i >= 0; i-- {
		for j := m; j >= 0; j-- {
			if pat[i] == "**" {
				ok[i][j] = ok[i+1][j] || (j < m && ok[i][j+1])
			} else {
				ok[i][j] = j < m && ok[i+1][j+1] && matchSegment([]rune(pat[i]), []rune(path[j]))
			}
		}
	}
	return ok[0][0]
}

func FuzzGlobReference(f *testing.F) {
	f.Add("**/a/b/**/b/c/**/d", "x/a/b/b/b/c/c/d")
	f.Add("a/**/a", "a")
	f.Add("a/**/**/b?", "a/b/b1")
	f.Add("**/a/**/a", "a")
	f.Fuzz(func(t *testing.T, g, p string) {
		if len(g) > 200 || len(p) > 200 {
			return
		}
		if want := ValidateGlob(g) == nil && matchDP(g, p); Match(g, p) != want {
			t.Fatalf("Match(%q, %q) = %v, want %v", g, p, !want, want)
		}
	})
}

// The fuzzer rarely repeats segments; enumerate small patterns and paths.
func TestGlobMatchesReference(t *testing.T) {
	gen := func(alphabet []string, max int) []string {
		out, last := []string{}, []string{""}
		for range max {
			var next []string
			for _, l := range last {
				for _, a := range alphabet {
					next = append(next, strings.TrimPrefix(l+"/"+a, "/"))
				}
			}
			out, last = append(out, next...), next
		}
		return out
	}
	paths := gen([]string{"a", "b"}, 5)
	for _, g := range gen([]string{"a", "b", "**", "*"}, 5) {
		for _, p := range paths {
			if want := matchDP(g, p); Match(g, p) != want {
				t.Fatalf("Match(%q, %q) = %v, want %v", g, p, !want, want)
			}
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(example))
	f.Add([]byte(`{"version":"pqtrail-context/v0.1"}`))
	f.Add([]byte(`{"version":"pqtrail-context/v0.1","rules":[{"glob":"**/a?*"}]}`))
	f.Add([]byte(`{"version":"pqtrail-context/v0.1","version":"x"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		ctx, err := Parse(raw)
		if err != nil {
			return
		}
		c1, err := Canonical(ctx)
		if err != nil {
			t.Fatalf("canonical of parsed file: %v", err)
		}
		// The canonical form must itself parse to the same canonical form.
		again, err := Parse(c1)
		if err != nil {
			t.Fatalf("canonical form does not parse: %v\n%s", err, c1)
		}
		c2, err := Canonical(again)
		if err != nil || string(c1) != string(c2) {
			t.Fatalf("canonical not idempotent:\n%s\n%s", c1, c2)
		}
		_ = Annotate(ctx, testBOM(), 2026)
	})
}

func FuzzGlob(f *testing.F) {
	f.Add("**/*.test.ts", "src/a.test.ts")
	f.Add("a/**/b?c*", "a/x/y/bxcz")
	f.Add("*a*a*a*b", "aaaaaaaaaaaaaaaaaaaa")
	f.Add("**/**/x", "./a/b")
	f.Fuzz(func(t *testing.T, g, p string) {
		m := Match(g, p)
		if m && ValidateGlob(g) != nil {
			t.Fatal("invalid glob matched")
		}
		// "**" prefixed globs match a superset.
		if m && ValidateGlob("**/"+g) == nil && !Match("**/"+g, p) {
			t.Fatalf("**/%q does not match %q but %q does", g, p, g)
		}
	})
}
