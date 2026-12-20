// Package mdtext makes untrusted text inert in generated Markdown. Asset
// names, file names and API names come from the scanned repository and end up
// in signed reports, so they must not become markup, links or mentions, break
// out of a table cell, or hide or reorder what the reader sees.
package mdtext

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// MaxRunes is the length at which Cell cuts a value.
const MaxRunes = 300

var escaper = func() *strings.Replacer {
	var pairs []string
	for _, c := range "\\`|<>[]()*_~&#!$" {
		pairs = append(pairs, string(c), "\\"+string(c))
	}
	// GitHub turns bare URLs into links; see also wwwDot.
	pairs = append(pairs, "://", `\://`)
	return strings.NewReplacer(pairs...)
}()

var wwwDot = regexp.MustCompile(`(?i)(www)\.`)

// Cell returns s for a table cell: inert, on one line, cut after MaxRunes
// characters with "…", and "—" when empty.
func Cell(s string) string {
	if s == "" {
		return "—"
	}
	n := 0
	for i := range s {
		if n == MaxRunes {
			return Text(s[:i]) + "…"
		}
		n++
	}
	return Text(s)
}

// Text is Cell without a length limit and without a sign for empty text.
//
// Characters the reader could not see, and "@", appear as \uXXXX. Escaping
// "@" as \@ or &#64; would not help: both are plain "@" again in the rendered
// text, which is where GitHub looks for mentions and e-mail addresses.
func Text(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '\n' || c == '\r' || c == '\t':
			b.WriteByte(' ')
		case c != '@' && visible(c):
			b.WriteRune(c)
		case c > 0xffff:
			fmt.Fprintf(&b, `\u{%x}`, c)
		default:
			fmt.Fprintf(&b, `\u%04x`, c)
		}
	}
	return wwwDot.ReplaceAllString(escaper.Replace(b.String()), `$1\.`)
}

// visible excludes control, format (bidirectional, zero-width), private-use,
// unassigned and special space characters, and letters and marks that are
// rendered as nothing (fillers, variation selectors, blank Braille).
func visible(c rune) bool {
	return unicode.IsPrint(c) && c != '\u2800' &&
		!unicode.In(c, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}
