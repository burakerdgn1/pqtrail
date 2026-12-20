package main

import (
	"strconv"
	"strings"
	"unicode"
)

// Names and versions in signed statements come from the producer and, for the
// target name and file paths, from the scanned repository. Printed raw they
// could forge whole lines or hide real ones (review-F2 A9).

func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar })
}

// safe returns s if it consists of printable characters and quoted otherwise.
func safe(s string) string {
	if printable(s) {
		return s
	}
	return strconv.Quote(s)
}

// safeLines escapes control and invisible characters but keeps line breaks
// and tabs, for error texts that span lines.
func safeLines(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		q := strconv.QuoteRune(r)
		b.WriteString(q[1 : len(q)-1])
	}
	return b.String()
}
