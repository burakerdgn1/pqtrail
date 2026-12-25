package bomcontext

import (
	"cmp"
	"slices"

	"pqtrail/internal/cbom"
	"pqtrail/internal/mosca"
)

// Analysis is a context applied to a CBOM, with the facts a reader needs to
// judge it: which rules had an effect and why assets got criticality none.
type Analysis struct {
	File   *File // defaults filled in
	Assets map[string]AssetContext
	// RuleUses counts per rule of File.Rules the uses (occurrences) whose
	// location the rule's glob matches. 0 usually means a misspelt glob.
	RuleUses []int
	// None explains every asset with criticality none.
	None map[string]NoneReason
	// TestUses lists all uses marked as test code, those treated as test code
	// first, then by location.
	TestUses []TestUse
}

// NoneReason says where the criticality none of an asset's uses comes from;
// more than one field is set when its uses differ.
type NoneReason struct {
	Rule    bool // an operator rule
	Path    bool // the path mark
	Default bool // defaults.criticality
}

// Treatment says what was done with a use marked as test code.
type Treatment int

// Treatments, in the order of Analysis.TestUses.
const (
	TreatedAsTest       Treatment = iota // criticality none because of the path alone
	TreatedByRule                        // operator rules matched; the mark had no effect
	TreatedAsProduction                  // testCode is "production"; the mark had no effect
)

// TestUse is one use marked as test code because of its path.
type TestUse struct {
	AssetRef, AssetName, Location string
	Line                          int
	Treatment                     Treatment
}

// resolved is the context of a location before the test mark is applied.
type resolved struct {
	ac       AssetContext
	matched  bool // by any rule
	ruleCrit bool // a rule set the criticality
}

// Analyze applies f to b (see Annotate) and reports how it applied. A nil or
// invalid f is Default().
func Analyze(f *File, b *cbom.BOM, evaluationYear int) *Analysis {
	return analyze(f, b, evaluationYear, mosca.Vulnerable)
}

// AnalyzeAllAssets is Analyze with Mosca's inequality also for assets that are
// no algorithms, such as certificates and key files
// (mosca.VulnerableNonAlgorithm).
func AnalyzeAllAssets(f *File, b *cbom.BOM, evaluationYear int) *Analysis {
	return analyze(f, b, evaluationYear, func(c *cbom.Component) bool {
		return mosca.Vulnerable(c) || mosca.VulnerableNonAlgorithm(c)
	})
}

func analyze(f *File, b *cbom.BOM, evaluationYear int, isVulnerable func(*cbom.Component) bool) *Analysis {
	n, err := normalized(f)
	if err != nil {
		n = Default()
	}
	a := &Analysis{File: n, Assets: map[string]AssetContext{}, RuleUses: make([]int, len(n.Rules)), None: map[string]NoneReason{}}
	assets := slices.DeleteFunc(cbom.CryptoAssets(b), func(c cbom.Component) bool { return c.BOMRef == "" })

	// Every distinct location is matched against the rules once.
	uses := map[string]int{}
	for _, c := range assets {
		if c.Evidence != nil {
			for _, o := range c.Evidence.Occurrences {
				uses[o.Location]++
			}
		}
	}
	globs := make([]*glob, len(n.Rules))
	for i, r := range n.Rules {
		globs[i] = compileGlob(r.Glob)
	}
	byLoc := map[string]resolved{"": a.resolve(globs, "", 0)}
	for l, k := range uses {
		byLoc[l] = a.resolve(globs, l, k)
	}

	for _, c := range assets {
		marks := TestMarks(&c)
		occs := []cbom.Occurrence{{}}
		if c.Evidence != nil && len(c.Evidence.Occurrences) > 0 {
			occs = c.Evidence.Occurrences
		}
		ac, seen := a.Assets[c.BOMRef]
		vulnerable := ac.Mosca != nil || isVulnerable(&c)
		why := a.None[c.BOMRef]
		for i, o := range occs {
			r := byLoc[o.Location]
			oc := r.ac
			if marks[i] {
				u := TestUse{AssetRef: c.BOMRef, AssetName: c.Name, Location: o.Location}
				if o.Line != nil {
					u.Line = *o.Line
				}
				switch {
				case r.matched:
					u.Treatment = TreatedByRule
				case n.TestCode == TestCodeNone:
					u.Treatment = TreatedAsTest
					oc.Criticality = CriticalityNone
				default:
					u.Treatment = TreatedAsProduction
				}
				a.TestUses = append(a.TestUses, u)
				why.Path = why.Path || u.Treatment == TreatedAsTest
			}
			if r.ac.Criticality == CriticalityNone {
				why.Rule = why.Rule || r.ruleCrit
				why.Default = why.Default || !r.ruleCrit
			}
			if !seen {
				ac, seen = oc, true
			} else {
				ac = merge(ac, oc)
			}
		}
		if vulnerable {
			m := mosca.Compute(ac.DataShelfLifeYears, ac.MigrationYears, *n.QuantumThreatYear, evaluationYear)
			ac.Mosca = &m
		}
		a.Assets[c.BOMRef] = ac
		a.None[c.BOMRef] = why
	}
	for ref, ac := range a.Assets {
		if ac.Criticality != CriticalityNone {
			delete(a.None, ref)
		}
	}
	slices.SortFunc(a.TestUses, func(x, y TestUse) int {
		return cmp.Or(cmp.Compare(x.Treatment, y.Treatment), cmp.Compare(x.Location, y.Location), cmp.Compare(x.Line, y.Line),
			cmp.Compare(x.AssetName, y.AssetName), cmp.Compare(x.AssetRef, y.AssetRef))
	})
	return a
}

// resolve applies defaults and rules to location loc, which has n uses. No
// rule matches a use without location.
func (a *Analysis) resolve(globs []*glob, loc string, n int) resolved {
	d := a.File.Defaults
	r := resolved{ac: AssetContext{Criticality: d.Criticality, DataShelfLifeYears: *d.DataShelfLifeYears, MigrationYears: *d.MigrationYears}}
	if loc == "" {
		return r
	}
	path := splitPath(loc)
	for i, rule := range a.File.Rules {
		if !globs[i].match(path) {
			continue
		}
		a.RuleUses[i] += n
		r.matched = true
		if rule.Criticality != "" {
			r.ac.Criticality = rule.Criticality
			r.ruleCrit = true
		}
		if rule.DataShelfLifeYears != nil {
			r.ac.DataShelfLifeYears = *rule.DataShelfLifeYears
		}
		if rule.MigrationYears != nil {
			r.ac.MigrationYears = *rule.MigrationYears
		}
	}
	return r
}

// UnmatchedRules returns the indexes of rules that match no use.
func (a *Analysis) UnmatchedRules() []int {
	var out []int
	for i, n := range a.RuleUses {
		if n == 0 {
			out = append(out, i)
		}
	}
	return out
}

// Site identifies the uses of one asset on one source line.
type Site struct {
	AssetRef, Location string
	Line               int
}

// MarkedSites returns the sites of b whose uses are all marked as test code.
// Policy findings name only file and line; this gives their marks back.
func MarkedSites(b *cbom.BOM) map[Site]bool {
	out := map[Site]bool{}
	for _, c := range cbom.CryptoAssets(b) {
		if c.Evidence == nil {
			continue
		}
		marks := TestMarks(&c)
		for i, o := range c.Evidence.Occurrences {
			s := Site{AssetRef: c.BOMRef, Location: o.Location}
			if o.Line != nil {
				s.Line = *o.Line
			}
			if prev, ok := out[s]; ok {
				out[s] = prev && marks[i]
			} else {
				out[s] = marks[i]
			}
		}
	}
	return out
}
