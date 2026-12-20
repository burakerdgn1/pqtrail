package mdtext

import (
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"src/a.ts":              "src/a.ts",
		"SHA-512/256":           "SHA-512/256",
		"müşteri 日本":            "müşteri 日本",
		"a|b\\":                 `a\|b\\`,
		"a\r\nb\tc":             "a  b c",
		"<b>`x`</b>":            "\\<b\\>\\`x\\`\\</b\\>",
		"[x](y)!":               `\[x\]\(y\)\!`,
		"a_b*c~d#e$f":           `a\_b\*c\~d\#e\$f`,
		"&#x202e;":              `\&\#x202e;`,
		"https://x":             `https\://x`,
		"www.x Www.y wWw.z":     `www\.x Www\.y wWw\.z`,
		"@noble/curves":         `\\u0040noble/curves`,
		"a@b.example":           `a\\u0040b.example`,
		"a\u202eb":              `a\\u202eb`,
		"a\u200b\u2066\u00adb":  `a\\u200b\\u2066\\u00adb`,
		"\u3164\u115f\ufe0f":    `\\u3164\\u115f\\ufe0f`,
		"\u2800\u00a0\u2028":    `\\u2800\\u00a0\\u2028`,
		"\x1b[8m\x00":           `\\u001b\[8m\\u0000`,
		"x\U000e0041\U000e0100": `x\\u{e0041}\\u{e0100}`,
		"\xff":                  "�",
		"":                      "",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%+q) = %s, want %s", in, got, want)
		}
	}
}

func TestCell(t *testing.T) {
	if got := Cell(""); got != "—" {
		t.Errorf("empty: %q", got)
	}
	for _, c := range []string{"|", "ü", "\xff", "\u202e"} {
		if got := Cell(strings.Repeat(c, MaxRunes)); got != strings.Repeat(Text(c), MaxRunes) {
			t.Errorf("%q: cut although not too long", c)
		}
		if got := Cell(strings.Repeat(c, MaxRunes+1)); got != strings.Repeat(Text(c), MaxRunes)+"…" {
			t.Errorf("%q: %d bytes", c, len(got))
		}
	}
}

var (
	escaped = regexp.MustCompile("\\\\[!-/:-@\\[-`{-~]")
	active  = regexp.MustCompile("[`<>\\[\\]()*_~!&#$|@\\\\]|://|(?i:www\\.)")
)

func FuzzText(f *testing.F) {
	for _, s := range []string{"a|b\\", "\\|", "\\\\|", "http://www.x", "wwww.www.", ":\\//", "@a", "\\@", "\xff\u202e&lt;", "\u3164", "`", "$`$"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, out := range []string{Text(s), Cell(s)} {
			if !utf8.ValidString(out) {
				t.Fatalf("not UTF-8: %q", out)
			}
			for _, c := range out {
				if !unicode.IsPrint(c) || unicode.In(c, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
					t.Fatalf("invisible %U in %+q", c, out)
				}
			}
			// The placeholder keeps the neighbours of an escape apart.
			if m := active.FindString(escaped.ReplaceAllString(out, "§")); m != "" {
				t.Fatalf("active %q in %q (from %q)", m, out, s)
			}
			// Text next to it in the cell must not be escaped by our output.
			if trail := len(out) - len(strings.TrimRight(out, `\`)); trail%2 != 0 {
				t.Fatalf("trailing escape in %q", out)
			}
		}
	})
}
