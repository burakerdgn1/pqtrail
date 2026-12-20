package measure

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"pqtrail/internal/cbom"
)

// ScanFunc runs the scanner under measurement on one example. The integrator
// adapts keyfiles.ScanDir (Input.Root), image scanning (Input.Archive) and
// tlsscan.Scan (Input.Targets) to it. The returned BOM is not modified.
type ScanFunc func(ctx context.Context, in Input) (*cbom.BOM, error)

// Counts are the counters of measure.ts plus those for the open points of the
// contract. Found = TP + FP.
type Counts struct {
	TP                      int `json:"tp"`
	FP                      int `json:"fp"`
	FN                      int `json:"fn"`
	Found                   int `json:"found"`
	FoundUnresolved         int `json:"foundUnresolved"`
	ExpectedUnresolved      int `json:"expectedUnresolved"`
	ExpectedUnresolvedFound int `json:"expectedUnresolvedFound"`
	Unscored                int `json:"unscored"`   // findings the contract leaves open
	Duplicates              int `json:"duplicates"` // same asset at the same position again
	MustSkip                int `json:"mustSkip"`   // unreadable inputs
	Skipped                 int `json:"skipped"`    // of those, named in the BOM's skip list
}

func (c *Counts) add(d Counts) {
	c.TP += d.TP
	c.FP += d.FP
	c.FN += d.FN
	c.Found += d.Found
	c.FoundUnresolved += d.FoundUnresolved
	c.ExpectedUnresolved += d.ExpectedUnresolved
	c.ExpectedUnresolvedFound += d.ExpectedUnresolvedFound
	c.Unscored += d.Unscored
	c.Duplicates += d.Duplicates
	c.MustSkip += d.MustSkip
	c.Skipped += d.Skipped
}

// Rate is a ratio; with an empty denominator it has no value ("n/a", JSON
// null), because "nothing was measured" is not a perfect score.
type Rate struct{ Num, Den int }

// Value returns the ratio; ok is false if the denominator is empty.
func (r Rate) Value() (v float64, ok bool) {
	if r.Den == 0 {
		return 0, false
	}
	return float64(r.Num) / float64(r.Den), true
}

func (r Rate) String() string {
	if v, ok := r.Value(); ok {
		return fmt.Sprintf("%.4f", v)
	}
	return "n/a"
}

// MarshalJSON implements json.Marshaler.
func (r Rate) MarshalJSON() ([]byte, error) {
	if v, ok := r.Value(); ok {
		return json.Marshal(v)
	}
	return []byte("null"), nil
}

// Metrics are counts with the derived rates.
type Metrics struct {
	Examples int `json:"examples"`
	Counts
	Precision      Rate `json:"precision"`
	Recall         Rate `json:"recall"`
	UnresolvedRate Rate `json:"unresolvedRate"`
}

func (m *Metrics) add(c Counts) {
	m.Examples++
	m.Counts.add(c)
	m.Precision = Rate{m.TP, m.TP + m.FP}
	m.Recall = Rate{m.TP, m.TP + m.FN}
	m.UnresolvedRate = Rate{m.FoundUnresolved, m.Found}
}

// Example is the result of one example.
type Example struct {
	ID             string `json:"id"`
	Split          string `json:"split"`
	Category       string `json:"category"`
	Counts         `json:"counts"`
	FalsePositives []string `json:"falsePositives,omitempty"`
	FalseNegatives []string `json:"falseNegatives,omitempty"`
	// Violations are breaches of the common contract that precision and
	// recall do not show: schema, pqtrail:source, secrets in the output,
	// nondeterminism, unexpected scanner errors.
	Violations []string `json:"violations,omitempty"`
}

// SplitReport is the result for one split of one source.
type SplitReport struct {
	Total      Metrics             `json:"total"`
	ByCategory map[string]*Metrics `json:"byCategory"`
}

// Report is the measurement of one source.
type Report struct {
	Source   string                  `json:"source"`
	Splits   map[string]*SplitReport `json:"splits"` // dev, heldout
	Examples []Example               `json:"examples"`
}

// Measure builds every recipe in its own temporary directory, scans it and
// compares. All recipes must belong to one source. A scanner error counts the
// expected items of that example as missed; only failures of the measurement
// itself are returned as error.
func Measure(ctx context.Context, recipes []*Recipe, scan ScanFunc) (*Report, error) {
	if len(recipes) == 0 || scan == nil {
		return nil, errors.New("measure: no recipes or no scanner")
	}
	rep := &Report{Source: recipes[0].Source, Splits: map[string]*SplitReport{}}
	for _, r := range recipes {
		if r.Source != rep.Source {
			return nil, fmt.Errorf("measure: recipes of %s and %s in one report", rep.Source, r.Source)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ex, err := measureOne(ctx, r, scan)
		if err != nil {
			return nil, err
		}
		rep.Examples = append(rep.Examples, *ex)
		s := rep.Splits[r.Split]
		if s == nil {
			s = &SplitReport{ByCategory: map[string]*Metrics{}}
			rep.Splits[r.Split] = s
		}
		s.Total.add(ex.Counts)
		if s.ByCategory[r.Category] == nil {
			s.ByCategory[r.Category] = &Metrics{}
		}
		s.ByCategory[r.Category].add(ex.Counts)
	}
	return rep, nil
}

func measureOne(ctx context.Context, r *Recipe, scan ScanFunc) (ex *Example, err error) {
	dir, err := os.MkdirTemp("", "pqtrail-measure-")
	if err != nil {
		return nil, err
	}
	// Generated private keys must not outlive the measurement.
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	f, err := Build(ctx, r, dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, scanErr := scan(ctx, f.Input)
	again, againErr := scan(ctx, f.Input)
	ex, err = f.Evaluate(b, scanErr)
	if err != nil {
		return nil, err
	}
	if !sameOutput(b, scanErr, again, againErr) {
		ex.Violations = append(ex.Violations, "two scans of the same input differ")
	}
	return ex, nil
}

func sameOutput(a *cbom.BOM, aErr error, b *cbom.BOM, bErr error) bool {
	if (aErr == nil) != (bErr == nil) || (a == nil) != (b == nil) {
		return false
	}
	if a == nil {
		return true
	}
	x, err1 := cbom.Marshal(a)
	y, err2 := cbom.Marshal(b)
	return (err1 == nil) == (err2 == nil) && bytes.Equal(x, y)
}

// Evaluate compares the output of a scanner for f with the expectation.
func (f *Fixture) Evaluate(b *cbom.BOM, scanErr error) (*Example, error) {
	ex := &Example{ID: f.recipe.ID, Split: f.recipe.Split, Category: f.recipe.Category}
	text := ""
	if scanErr != nil {
		text = scanErr.Error()
		if !f.recipe.AllowError {
			ex.Violations = append(ex.Violations, "scanner error")
		}
	}
	if b == nil {
		if scanErr == nil {
			ex.Violations = append(ex.Violations, "scanner returned neither a BOM nor an error")
		}
		b = &cbom.BOM{}
	} else {
		raw, err := cbom.Marshal(b)
		if err != nil {
			return nil, fmt.Errorf("measure: %s: encode scanner output: %w", f.recipe.ID, err)
		}
		text += "\n" + string(raw)
		ex.Violations = append(ex.Violations, f.contract(b, raw)...)
	}
	if f.leaks(text) {
		// Never say which value: the report is an output, too.
		ex.Violations = append(ex.Violations, "SECRET in scanner output")
	}
	found, dup, err := items(b, f.locate)
	if err != nil {
		return nil, fmt.Errorf("measure: %s: %w", f.recipe.ID, err)
	}
	ex.Counts, ex.FalsePositives, ex.FalseNegatives = compare(f.Expected, found, f.unscored)
	ex.Duplicates = dup
	for _, s := range f.recipe.MustSkip {
		ex.MustSkip++
		if f.skipListed(b, s) {
			ex.Skipped++
		}
	}
	return ex, nil
}

// compare matches multisets, as measure.ts does. Exact expectations are served
// before those with a wildcard, so the order of the items does not matter.
func compare(expected, found, unscored []Item) (c Counts, fps, fns []string) {
	const unresolved = "unresolved"
	exp := slices.Clone(expected)
	slices.SortStableFunc(exp, func(a, b Item) int {
		rank := func(i Item) int { return strings.Count(i.Name+" "+i.Primitive, "*") }
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.String(), b.String()))
	})
	rest := slices.Clone(found)
	for _, e := range exp {
		if e.Resolution == unresolved {
			c.ExpectedUnresolved++
		}
		i := slices.IndexFunc(rest, e.matches)
		if i < 0 {
			c.FN++
			fns = append(fns, e.String())
			continue
		}
		rest = slices.Delete(rest, i, i+1)
		c.TP++
		if e.Resolution == unresolved {
			c.ExpectedUnresolvedFound++
			c.FoundUnresolved++
		}
	}
	for _, f := range rest {
		if slices.ContainsFunc(unscored, func(p Item) bool { return p.unscored(f) }) {
			c.Unscored++
			continue
		}
		c.FP++
		if f.Resolution == unresolved {
			c.FoundUnresolved++
		}
		fps = append(fps, f.String())
	}
	c.Found = c.TP + c.FP
	slices.Sort(fps)
	slices.Sort(fns)
	return c, fps, fns
}

func (f *Fixture) contract(b *cbom.BOM, raw []byte) []string {
	var out []string
	if err := cbom.Validate(raw); err != nil {
		out = append(out, "output does not validate against CycloneDX 1.7")
	}
	for i := range b.Components {
		c := &b.Components[i]
		if c.Type == cbom.TypeCryptoAsset && c.Prop(cbom.PropSource) != f.Input.Source {
			out = append(out, fmt.Sprintf("asset %q: pqtrail:source is %q, want %q", c.Name, c.Prop(cbom.PropSource), f.Input.Source))
			break
		}
	}
	return out
}

// leaks reports whether text contains a generated secret: verbatim, as hex, or
// as base64 at any of the three alignments.
func (f *Fixture) leaks(text string) bool {
	// Undo the line breaks of PEM, also where JSON has escaped them.
	text = strings.NewReplacer(`\r`, "", `\n`, "", "\r", "", "\n", "").Replace(text)
	lower := strings.ToLower(text)
	for _, s := range f.secrets {
		if bytes.Equal(s, []byte(password)) && strings.Contains(text, password) ||
			strings.Contains(lower, hex.EncodeToString(s)) {
			return true
		}
		for skip := range 3 {
			// A quarter of a long secret is a leak as well.
			part := s[skip:]
			part = part[:min(len(part), 30)/3*3]
			if strings.Contains(text, base64.StdEncoding.EncodeToString(part)) ||
				strings.Contains(text, base64.URLEncoding.EncodeToString(part)) {
				return true
			}
		}
	}
	return false
}

// skipListed reports whether a pqtrail:<source>.skipped.* metadata property
// names the file or server.
func (f *Fixture) skipListed(b *cbom.BOM, place string) bool {
	want := f.addrs[place]
	if want == "" {
		want, _, _ = strings.Cut(place, "@")
	}
	if b.Metadata == nil {
		return false
	}
	var props []cbom.Property
	if err := json.Unmarshal(b.Metadata.Extra["properties"], &props); err != nil {
		return false
	}
	return slices.ContainsFunc(props, func(p cbom.Property) bool {
		return strings.HasPrefix(p.Name, "pqtrail:") && strings.Contains(p.Name, ".skipped.") && strings.Contains(p.Value, want)
	})
}

// Passed reports whether a split reaches the thresholds. A rate without a
// value does not pass.
func (s *SplitReport) Passed(minRecall, minPrecision float64) bool {
	r, okR := s.Total.Recall.Value()
	p, okP := s.Total.Precision.Value()
	return okR && okP && r >= minRecall && p >= minPrecision
}

// WriteText prints the report. Held-out examples appear as numbers only,
// unless details is set: printing their items would disclose them to the
// authors of the scanners.
func (r *Report) WriteText(w io.Writer, details bool) error {
	var b strings.Builder
	for _, ex := range r.Examples {
		hidden := ex.Split == SplitHeldOut && !details
		if ex.FP == 0 && ex.FN == 0 && len(ex.Violations) == 0 || hidden {
			continue
		}
		fmt.Fprintf(&b, "MISMATCH %s/%s\n", r.Source, ex.ID)
		for _, l := range []struct {
			tag   string
			lines []string
		}{{"FP", ex.FalsePositives}, {"FN", ex.FalseNegatives}, {"VIOLATION", ex.Violations}} {
			for _, s := range l.lines {
				fmt.Fprintf(&b, "  %s %s\n", l.tag, s)
			}
		}
	}
	for _, split := range []string{SplitDev, SplitHeldOut} {
		s := r.Splits[split]
		if s == nil {
			fmt.Fprintf(&b, "%s %s: not measured\n", r.Source, split)
			continue
		}
		for _, c := range slices.Sorted(maps.Keys(s.ByCategory)) {
			fmt.Fprintf(&b, "%s %s category %-12s %s\n", r.Source, split, c, s.ByCategory[c])
		}
		violations := 0
		for _, ex := range r.Examples {
			if ex.Split == split {
				violations += len(ex.Violations)
			}
		}
		fmt.Fprintf(&b, "%s %s TOTAL %s violations=%d\n", r.Source, split, &s.Total, violations)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func (m *Metrics) String() string {
	return fmt.Sprintf("examples=%d TP=%d FP=%d FN=%d precision=%s recall=%s unresolvedRate=%s (%d/%d) "+
		"expectedUnresolvedFound=%d/%d unscored=%d duplicates=%d skipListed=%d/%d",
		m.Examples, m.TP, m.FP, m.FN, m.Precision, m.Recall, m.UnresolvedRate, m.FoundUnresolved, m.Found,
		m.ExpectedUnresolvedFound, m.ExpectedUnresolved, m.Unscored, m.Duplicates, m.Skipped, m.MustSkip)
}
