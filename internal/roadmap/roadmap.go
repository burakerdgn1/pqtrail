// Package roadmap turns policy results into a migration roadmap
// (docs/plan/F2.md, "Yol haritası"): one item per asset, grouped by the
// asset's earliest deadline over all evaluated policies, plus the
// organisational milestones of BaFin AM 11/2026.
//
// Everything here is a pure function of its arguments; equal input yields
// byte-identical output.
package roadmap

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/jcs"
	"pqtrail/internal/mosca"
	"pqtrail/internal/policy"
)

// Version identifies the roadmap.json format.
const Version = "pqtrail-roadmap/v0.1"

// Group ids besides the four-digit years.
const (
	GroupNow        = "now"         // act now: deadline passed, or none and severity medium or higher
	GroupNoDeadline = "no-deadline" // nothing dated and nothing urgent
)

// standardYears always have a group, even when empty. Deadlines in other
// years get a group of their own, in chronological order.
var standardYears = []string{"2027", "2028", "2029", "2030", "2031", "2035"}

var severityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

// Roadmap is the content of roadmap.json.
type Roadmap struct {
	Version        string   `json:"version"`
	EvaluationDate string   `json:"evaluationDate"`
	CBOMDigest     string   `json:"cbomDigest"`
	ContextDigest  string   `json:"contextDigest,omitempty"`
	Policies       []Policy `json:"policies"`
	Summary        Summary  `json:"summary"`
	Groups         []Group  `json:"groups"`
	// Milestones are organisational and not bound to an asset. Present only
	// when bafin-am-11-2026 was evaluated.
	Milestones []Milestone `json:"milestones,omitempty"`
}

// Policy identifies one evaluated policy.
type Policy struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// Summary counts what the groups contain.
type Summary struct {
	Assets      int `json:"assets"`      // cryptographic assets in the CBOM
	Items       int `json:"items"`       // roadmap items
	Findings    int `json:"findings"`    // findings over all policies; each is in exactly one item
	MoscaAtRisk int `json:"moscaAtRisk"` // items with x + y > z
	// MoscaUnknown counts the assets of the CBOM for which the inequality
	// cannot be evaluated because the algorithm is unresolved (mosca.Unknown).
	MoscaUnknown int `json:"moscaUnknown"`
}

// Group holds the items of one deadline year, GroupNow or GroupNoDeadline.
type Group struct {
	ID    string `json:"id"`
	Items []Item `json:"items"`
}

// Item is one asset with all its findings.
type Item struct {
	AssetRef  string `json:"assetRef"`
	AssetName string `json:"assetName"`
	// Deadline is the deadline of the most urgent finding; "" means act now
	// in GroupNow and no deadline in GroupNoDeadline.
	Deadline string `json:"deadline"`
	// Severity is the highest severity of the findings, "" without findings.
	Severity string `json:"severity"`
	// Criticality comes from the asset's context annotation or, without one,
	// from its findings; "" when neither has it.
	Criticality string        `json:"criticality"`
	Mosca       *mosca.Result `json:"mosca,omitempty"`
	// MoscaUnknown is set for an unresolved asset that is or may be asymmetric.
	MoscaUnknown bool       `json:"moscaUnknown,omitempty"`
	Locations    []Location `json:"locations"`
	// Findings is empty for a quantum-vulnerable asset no policy reported.
	Findings []Finding `json:"findings"`
}

// Location is a use of an asset. TestCode says that the scanner marked it as
// test code because of its path, not that the context treats it as such.
type Location struct {
	Location string `json:"location"`
	Line     int    `json:"line"`
	TestCode bool   `json:"testCode,omitempty"`
}

// Finding is a policy finding together with the policy that produced it.
type Finding struct {
	Policy   string        `json:"policy"`
	RuleID   string        `json:"ruleId"`
	Severity string        `json:"severity"`
	Deadline string        `json:"deadline"`
	Message  string        `json:"message"`
	Source   policy.Source `json:"source"`
}

// urgency orders findings: act now < dated < no deadline.
func urgency(f *Finding, date string) int {
	switch {
	case f.Deadline == "" && severityRank[f.Severity] <= severityRank["medium"]:
		return 0
	// Policies never escalate info findings (test code) when their deadline
	// passes, so neither does the roadmap. The deadline day itself counts as
	// not passed, as in the policies.
	case f.Deadline != "" && f.Deadline < date && f.Severity != "info":
		return 0
	case f.Deadline != "":
		return 1
	default:
		return 2
	}
}

// Build returns the roadmap for CBOM b, the results of all evaluated
// policies, the context of each asset (bomcontext.Annotate) and the
// evaluation date (YYYY-MM-DD). The results must all belong to b, to date
// and to one context. Arguments are not modified; the order of results does
// not matter.
func Build(b *cbom.BOM, results []*policy.Result, assets map[string]bomcontext.AssetContext, date string) (*Roadmap, error) {
	if b == nil {
		return nil, errors.New("roadmap: nil CBOM")
	}
	if !validDate(date) {
		return nil, fmt.Errorf("roadmap: evaluation date %q is not YYYY-MM-DD", date)
	}
	digest, err := cbom.Digest(b)
	if err != nil {
		return nil, fmt.Errorf("roadmap: %w", err)
	}
	r := &Roadmap{Version: Version, EvaluationDate: date, CBOMDigest: digest, Policies: []Policy{}}

	marked := bomcontext.MarkedSites(b)
	location := func(ref, loc string, line int) Location {
		return Location{Location: loc, Line: line, TestCode: marked[bomcontext.Site{AssetRef: ref, Location: loc, Line: line}]}
	}
	items := map[string]*Item{}
	for _, c := range cbom.CryptoAssets(b) {
		r.Summary.Assets++
		it := items[c.BOMRef]
		if it == nil {
			it = &Item{AssetRef: c.BOMRef, AssetName: c.Name}
			items[c.BOMRef] = it
		}
		if mosca.Unknown(&c) {
			it.MoscaUnknown = true
			r.Summary.MoscaUnknown++
		}
		if c.Evidence != nil {
			for _, o := range c.Evidence.Occurrences {
				line := 0
				if o.Line != nil {
					line = *o.Line
				}
				it.Locations = append(it.Locations, location(c.BOMRef, o.Location, line))
			}
		}
	}

	for i, res := range results {
		if res == nil {
			return nil, errors.New("roadmap: nil policy result")
		}
		p := Policy{Name: res.Policy, Version: res.PolicyVersion, Digest: res.PolicyDigest}
		switch {
		case res.EvaluationDate != date:
			return nil, fmt.Errorf("roadmap: %s was evaluated for %q, not %s", p.Name, res.EvaluationDate, date)
		case res.CBOMDigest != digest:
			return nil, fmt.Errorf("roadmap: %s was evaluated for another CBOM (%s, not %s)", p.Name, res.CBOMDigest, digest)
		case i > 0 && res.ContextDigest != r.ContextDigest:
			return nil, fmt.Errorf("roadmap: %s was evaluated with another context", p.Name)
		case slices.ContainsFunc(r.Policies, func(q Policy) bool { return q.Name == p.Name && q.Version == p.Version }):
			return nil, fmt.Errorf("roadmap: duplicate result for %s@%s", p.Name, p.Version)
		}
		r.ContextDigest = res.ContextDigest
		r.Policies = append(r.Policies, p)
		if p.Name == PolicyBaFin && r.Milestones == nil {
			r.Milestones = bafinMilestones(date)
		}
		for _, f := range res.Findings {
			if _, ok := severityRank[f.Severity]; !ok {
				return nil, fmt.Errorf("roadmap: finding %s: unknown severity %q", f.RuleID, f.Severity)
			}
			if f.Deadline != "" && !validDate(f.Deadline) {
				return nil, fmt.Errorf("roadmap: finding %s: invalid deadline %q", f.RuleID, f.Deadline)
			}
			it := items[f.AssetRef]
			if it == nil {
				// Not an asset of the CBOM; keep the finding visible anyway.
				it = &Item{AssetRef: f.AssetRef, AssetName: f.AssetRef}
				items[f.AssetRef] = it
			}
			for _, l := range f.Locations {
				it.Locations = append(it.Locations, location(f.AssetRef, l.Location, l.Line))
			}
			if bomcontext.CriticalityRank(f.Criticality) > bomcontext.CriticalityRank(it.Criticality) {
				it.Criticality = f.Criticality
			}
			it.Findings = append(it.Findings, Finding{
				Policy: p.Name + "@" + p.Version, RuleID: f.RuleID, Severity: f.Severity,
				Deadline: f.Deadline, Message: f.Message, Source: f.Source,
			})
			r.Summary.Findings++
		}
	}
	slices.SortFunc(r.Policies, func(a, b Policy) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})

	groups := map[string][]Item{GroupNow: {}, GroupNoDeadline: {}}
	for _, y := range standardYears {
		groups[y] = []Item{}
	}
	for ref, it := range items {
		if ac, ok := assets[ref]; ok {
			it.Criticality = ac.Criticality
			if ac.Mosca != nil {
				m := *ac.Mosca
				it.Mosca = &m
			}
		}
		if len(it.Findings) == 0 && it.Mosca == nil {
			continue // neither reported by a policy nor quantum-vulnerable
		}
		id := it.finish(date)
		groups[id] = append(groups[id], *it)
		r.Summary.Items++
		if it.Mosca != nil && it.Mosca.AtRisk {
			r.Summary.MoscaAtRisk++
		}
	}
	for id, its := range groups {
		slices.SortFunc(its, compareItems)
		r.Groups = append(r.Groups, Group{ID: id, Items: its})
	}
	slices.SortFunc(r.Groups, func(a, b Group) int {
		return cmp.Or(cmp.Compare(groupRank(a.ID), groupRank(b.ID)), cmp.Compare(a.ID, b.ID))
	})
	return r, nil
}

// finish sorts the item's lists, derives Deadline and Severity from its
// findings and returns the id of its group.
func (it *Item) finish(date string) string {
	slices.SortFunc(it.Locations, func(a, b Location) int {
		return cmp.Or(cmp.Compare(a.Location, b.Location), cmp.Compare(a.Line, b.Line))
	})
	it.Locations = slices.Compact(it.Locations)
	if it.Locations == nil {
		it.Locations = []Location{}
	}
	if len(it.Findings) == 0 {
		it.Findings = []Finding{}
		return GroupNoDeadline
	}
	slices.SortFunc(it.Findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(urgency(&a, date), urgency(&b, date)),
			cmp.Compare(a.Deadline, b.Deadline),
			cmp.Compare(severityRank[a.Severity], severityRank[b.Severity]),
			cmp.Compare(a.Policy, b.Policy),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Message, b.Message),
			cmp.Compare(a.Source.Document, b.Source.Document),
			cmp.Compare(a.Source.Version, b.Source.Version),
			cmp.Compare(a.Source.Section, b.Source.Section),
			cmp.Compare(a.Source.Page, b.Source.Page),
		)
	})
	it.Severity = slices.MinFunc(it.Findings, func(a, b Finding) int {
		return cmp.Compare(severityRank[a.Severity], severityRank[b.Severity])
	}).Severity
	first := &it.Findings[0]
	it.Deadline = first.Deadline
	switch urgency(first, date) {
	case 0:
		return GroupNow
	case 1:
		return first.Deadline[:4]
	default:
		return GroupNoDeadline
	}
}

// compareItems orders the items of a group by what to do first: deadline,
// severity, criticality, Mosca risk; then name and ref for a total order.
func compareItems(a, b Item) int {
	sev := func(it Item) int {
		if it.Severity == "" {
			return len(severityRank)
		}
		return severityRank[it.Severity]
	}
	risk := func(it Item) int {
		if it.Mosca != nil && it.Mosca.AtRisk {
			return 0
		}
		return 1
	}
	return cmp.Or(
		cmp.Compare(a.Deadline, b.Deadline),
		cmp.Compare(sev(a), sev(b)),
		cmp.Compare(bomcontext.CriticalityRank(b.Criticality), bomcontext.CriticalityRank(a.Criticality)),
		cmp.Compare(risk(a), risk(b)),
		cmp.Compare(a.AssetName, b.AssetName),
		cmp.Compare(a.AssetRef, b.AssetRef),
	)
}

func groupRank(id string) int {
	switch id {
	case GroupNow:
		return 0
	case GroupNoDeadline:
		return 2
	default:
		return 1
	}
}

func validDate(s string) bool {
	t, err := time.Parse(time.DateOnly, s)
	return err == nil && t.Format(time.DateOnly) == s
}

// JSON returns roadmap.json: the RFC 8785 (JCS) encoding of r.
func JSON(r *Roadmap) ([]byte, error) {
	if r == nil {
		return nil, errors.New("roadmap: nil roadmap")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("roadmap: marshal: %w", err)
	}
	out, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("roadmap: canonicalize: %w", err)
	}
	return out, nil
}

// Digest returns "sha256:"+hex(sha256(JSON(r))).
func Digest(r *Roadmap) (string, error) {
	raw, err := JSON(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
