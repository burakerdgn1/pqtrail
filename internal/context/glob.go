package bomcontext

import (
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// maxGlobLen bounds a rule glob.
const maxGlobLen = 1024

// ValidateGlob checks a rule glob. Globs are '/'-separated, root-relative
// paths: no leading '/', no empty, "." or ".." segments, and "**" only as a
// whole segment. '*' matches any run of characters within a segment, '?'
// exactly one character within a segment, "**" zero or more whole segments.
// There is no escaping and no character classes; every other character
// (including '[' and '\') is literal. Matching is case-sensitive.
func ValidateGlob(g string) error {
	if g == "" {
		return errors.New("empty glob")
	}
	if len(g) > maxGlobLen {
		return errors.New("glob too long")
	}
	if !utf8.ValidString(g) {
		return errors.New("glob is not valid UTF-8")
	}
	if strings.HasPrefix(g, "/") {
		return errors.New("glob must be root-relative (no leading '/')")
	}
	for _, seg := range strings.Split(g, "/") {
		switch {
		case seg == "":
			return errors.New("glob has an empty segment")
		case seg == "." || seg == "..":
			return errors.New("glob has a '.' or '..' segment")
		case seg != "**" && strings.Contains(seg, "**"):
			return errors.New("'**' must be a whole segment")
		}
	}
	return nil
}

// Match reports whether the '/'-separated relative path p matches glob g.
// A leading "./" of p is ignored. Invalid globs match nothing. Both sides are
// compared in Unicode normalization form C: some file systems (macOS) store
// "ü" as two code points, while operators type one.
func Match(g, p string) bool {
	if ValidateGlob(g) != nil {
		return false
	}
	return compileGlob(g).match(splitPath(p))
}

// segment is one path or pattern segment. wild marks a pattern with '*' or
// '?'; only then are the runes compared one by one.
type segment struct {
	s    string
	r    []rune
	wild bool
}

// splitPath prepares a location for glob.match.
func splitPath(p string) []segment {
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	parts := strings.Split(norm.NFC.String(p), "/")
	out := make([]segment, len(parts))
	for i, s := range parts {
		r := []rune(s)
		out[i] = segment{s: string(r), r: r}
	}
	return out
}

// glob is a valid glob split at its "**" segments: head is anchored at the
// start, tail at the end, and the parts of mid follow each other in between.
// Without "**" (open false) head is the whole pattern.
type glob struct {
	open       bool
	head, tail []segment
	mid        [][]segment
}

func compileGlob(g string) *glob {
	parts := [][]segment{nil}
	for _, s := range strings.Split(norm.NFC.String(g), "/") {
		if s == "**" {
			parts = append(parts, nil)
			continue
		}
		last := len(parts) - 1
		parts[last] = append(parts[last], segment{s: s, r: []rune(s), wild: strings.ContainsAny(s, "*?")})
	}
	c := &glob{head: parts[0]}
	if n := len(parts); n > 1 {
		c.open, c.tail = true, parts[n-1]
		for _, m := range parts[1 : n-1] {
			if len(m) > 0 {
				c.mid = append(c.mid, m)
			}
		}
	}
	return c
}

// match needs no backtracking over "**": taking the leftmost place for every
// middle part leaves the most room for the parts after it. Anchored parts are
// compared first, so most rules are rejected after one segment.
func (g *glob) match(path []segment) bool {
	if !g.open {
		return len(path) == len(g.head) && hasPrefix(path, g.head)
	}
	if len(path) < len(g.head)+len(g.tail) || !hasPrefix(path, g.head) || !hasPrefix(path[len(path)-len(g.tail):], g.tail) {
		return false
	}
	rest := path[len(g.head) : len(path)-len(g.tail)]
	for _, m := range g.mid {
		for !hasPrefix(rest, m) {
			if len(rest) == 0 {
				return false
			}
			rest = rest[1:]
		}
		rest = rest[len(m):]
	}
	return true
}

func hasPrefix(path, pat []segment) bool {
	if len(path) < len(pat) {
		return false
	}
	for i := range pat {
		if pat[i].wild {
			if !matchSegment(pat[i].r, path[i].r) {
				return false
			}
		} else if pat[i].s != path[i].s {
			return false
		}
	}
	return true
}

// matchSegment matches one segment with '*' and '?' (rune-wise) using the
// classic linear greedy algorithm with single backtrack point.
func matchSegment(p, r []rune) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(r) {
		switch {
		case pi < len(p) && (p[pi] == '?' || (p[pi] != '*' && p[pi] == r[si])):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
