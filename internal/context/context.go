// Package bomcontext reads the operator-supplied context file
// (docs/plan/F2.md, "pqtrail-context/v0.1") and annotates CBOM crypto
// assets with criticality, data shelf life, migration time and Mosca risk.
//
// The directory is internal/context; the package is named bomcontext so it
// does not clash with the standard library's context package.
package bomcontext

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"pqtrail/internal/cbom"
	"pqtrail/internal/jcs"
	"pqtrail/internal/mosca"
)

// Version is the only accepted context file version.
const Version = "pqtrail-context/v0.1"

// Limits of the context file.
const (
	MaxBytes        = 1 << 20
	maxRules        = 10000
	maxYears        = 100
	minThreatYear   = 2024
	maxThreatYear   = 2100
	maxStringLen    = 256
	defaultThreat   = 2030
	defaultShelf    = 5
	defaultMigrate  = 3
	defaultCritical = "normal"
)

// Criticality values in increasing order.
const (
	CriticalityNone     = "none"
	CriticalityNormal   = "normal"
	CriticalityHigh     = "high"
	CriticalityCritical = "critical"
)

// PropContext marks test or example code when its value is "test". It is read
// from a component property or, per occurrence, from a "pqtrail:context=test"
// token in the occurrence's additionalContext.
const PropContext = "pqtrail:context"

const testMarker = PropContext + "=test"

func occurrenceMarked(o *cbom.Occurrence) bool {
	return slices.Contains(strings.FieldsFunc(o.AdditionalContext, func(r rune) bool {
		return r == ' ' || r == ';' || r == ','
	}), testMarker)
}

// TestMarks reports for each occurrence of c whether the scanner marked it as
// test code because of its path; one element when c has no occurrences.
// Whether the mark has an effect is decided by File.TestCode and the rules.
// The bom-ref of an asset does not depend on its context, so normalization
// merges test and production uses of one algorithm into one component whose
// properties are the union. Occurrence markers are therefore authoritative
// when present; the component property only counts when there are none and it
// has no other value.
func TestMarks(c *cbom.Component) []bool {
	var occs []cbom.Occurrence
	if c.Evidence != nil {
		occs = c.Evidence.Occurrences
	}
	marks := make([]bool, max(len(occs), 1))
	found := false
	for i := range occs {
		marks[i] = occurrenceMarked(&occs[i])
		found = found || marks[i]
	}
	if found {
		return marks
	}
	all, seen := true, false
	for _, p := range c.Properties {
		if p.Name == PropContext {
			seen = true
			all = all && p.Value == "test"
		}
	}
	for i := range marks {
		marks[i] = seen && all
	}
	return marks
}

var critRank = map[string]int{
	CriticalityNone: 0, CriticalityNormal: 1, CriticalityHigh: 2, CriticalityCritical: 3,
}

// CriticalityRank returns the order of a criticality value (none=0 ...
// critical=3), or -1 for an unknown value.
func CriticalityRank(c string) int {
	if r, ok := critRank[c]; ok {
		return r
	}
	return -1
}

// Values of File.TestCode. The scanner marks uses as test code by folder and
// file names, which the scanned repository chooses. Once an operator supplies
// a context, the repository must not override it, so the mark then has an
// effect only if the operator opts in.
const (
	// TestCodeNone gives marked uses that match no rule criticality "none".
	TestCodeNone = "none"
	// TestCodeProduction treats marked uses like all others.
	TestCodeProduction = "production"
)

var protectionNeeds = map[string]bool{"normal": true, "high": true, "very-high": true}

// File is a parsed context file.
type File struct {
	Version           string `json:"version"`
	QuantumThreatYear *int   `json:"quantumThreatYear,omitempty"`
	// TestCode says what the scanner's path-derived test mark does:
	// TestCodeNone or TestCodeProduction. "" in a file means production.
	TestCode     string        `json:"testCode,omitempty"`
	Organization *Organization `json:"organization,omitempty"`
	Defaults     *Defaults     `json:"defaults,omitempty"`
	Rules        []Rule        `json:"rules,omitempty"`
}

// Organization describes the operator's organisation.
type Organization struct {
	Sector         string `json:"sector,omitempty"`
	ProtectionNeed string `json:"protectionNeed,omitempty"`
}

// Defaults apply to every occurrence before rules.
type Defaults struct {
	Criticality        string `json:"criticality,omitempty"`
	DataShelfLifeYears *int   `json:"dataShelfLifeYears,omitempty"`
	MigrationYears     *int   `json:"migrationYears,omitempty"`
}

// Rule overrides the fields it sets for occurrences whose location matches
// Glob. Rules apply in order; later rules win.
type Rule struct {
	Glob               string `json:"glob"`
	Criticality        string `json:"criticality,omitempty"`
	DataShelfLifeYears *int   `json:"dataShelfLifeYears,omitempty"`
	MigrationYears     *int   `json:"migrationYears,omitempty"`
}

// AssetContext is the context of one crypto asset in the policy input.
type AssetContext struct {
	Criticality        string        `json:"criticality"`
	DataShelfLifeYears int           `json:"dataShelfLifeYears"`
	MigrationYears     int           `json:"migrationYears"`
	Mosca              *mosca.Result `json:"mosca,omitempty"`
}

func intp(v int) *int { return &v }

// Default returns the context used when no file is given: criticality
// normal, shelf life 5, migration 3, quantum threat year 2030, and marked
// test code with criticality none.
func Default() *File {
	return &File{
		Version:           Version,
		QuantumThreatYear: intp(defaultThreat),
		TestCode:          TestCodeNone,
		Defaults: &Defaults{
			Criticality:        defaultCritical,
			DataShelfLifeYears: intp(defaultShelf),
			MigrationYears:     intp(defaultMigrate),
		},
	}
}

// Parse strictly parses and validates a context file: at most MaxBytes, one
// JSON object, no unknown, duplicate, null or empty-string members, exact member
// names.
// Missing optional members are filled with the defaults of Default, except
// testCode, which is "production" when a file does not set it. The canonical
// form has the same size limit, because it is what gets recorded.
func Parse(raw []byte) (*File, error) {
	if len(raw) > MaxBytes {
		return nil, fmt.Errorf("context: file larger than %d bytes", MaxBytes)
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("context: not valid UTF-8")
	}
	if err := checkStructure(raw); err != nil {
		return nil, fmt.Errorf("context: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("context: %w", err)
	}
	if err := validate(&f); err != nil {
		return nil, fmt.Errorf("context: %w", err)
	}
	fill(&f)
	c, err := Canonical(&f)
	if err != nil {
		return nil, err
	}
	if len(c) > MaxBytes {
		return nil, fmt.Errorf("context: with defaults filled in, the canonical form has %d bytes, more than %d", len(c), MaxBytes)
	}
	return &f, nil
}

func checkYears(what string, v *int) error {
	if v != nil && (*v < 0 || *v > maxYears) {
		return fmt.Errorf("%s %d out of range 0..%d", what, *v, maxYears)
	}
	return nil
}

func checkCrit(what, c string, optional bool) error {
	if c == "" && optional {
		return nil
	}
	if _, ok := critRank[c]; !ok {
		return fmt.Errorf("%s: invalid criticality %q (want none|normal|high|critical)", what, c)
	}
	return nil
}

func validate(f *File) error {
	if f.Version != Version {
		return fmt.Errorf("unsupported version %q (want %q)", f.Version, Version)
	}
	if y := f.QuantumThreatYear; y != nil && (*y < minThreatYear || *y > maxThreatYear) {
		return fmt.Errorf("quantumThreatYear %d out of range %d..%d", *y, minThreatYear, maxThreatYear)
	}
	if t := f.TestCode; t != "" && t != TestCodeNone && t != TestCodeProduction {
		return fmt.Errorf("testCode %q invalid (want none|production)", t)
	}
	if o := f.Organization; o != nil {
		if len(o.Sector) > maxStringLen {
			return errors.New("organization.sector too long")
		}
		if o.ProtectionNeed != "" && !protectionNeeds[o.ProtectionNeed] {
			return fmt.Errorf("organization.protectionNeed %q invalid (want normal|high|very-high)", o.ProtectionNeed)
		}
	}
	if d := f.Defaults; d != nil {
		if err := checkCrit("defaults", d.Criticality, true); err != nil {
			return err
		}
		if err := checkYears("defaults.dataShelfLifeYears", d.DataShelfLifeYears); err != nil {
			return err
		}
		if err := checkYears("defaults.migrationYears", d.MigrationYears); err != nil {
			return err
		}
	}
	if len(f.Rules) > maxRules {
		return fmt.Errorf("more than %d rules", maxRules)
	}
	for i, r := range f.Rules {
		w := fmt.Sprintf("rules[%d]", i)
		if err := ValidateGlob(r.Glob); err != nil {
			return fmt.Errorf("%s.glob %q: %w", w, r.Glob, err)
		}
		if err := checkCrit(w, r.Criticality, true); err != nil {
			return err
		}
		if err := checkYears(w+".dataShelfLifeYears", r.DataShelfLifeYears); err != nil {
			return err
		}
		if err := checkYears(w+".migrationYears", r.MigrationYears); err != nil {
			return err
		}
	}
	return nil
}

// fill sets missing optional members to the defaults of Default, and
// testCode to "production".
func fill(f *File) {
	def := Default()
	if f.TestCode == "" {
		f.TestCode = TestCodeProduction
	}
	if f.QuantumThreatYear == nil {
		f.QuantumThreatYear = def.QuantumThreatYear
	}
	if f.Defaults == nil {
		f.Defaults = &Defaults{}
	}
	if f.Defaults.Criticality == "" {
		f.Defaults.Criticality = def.Defaults.Criticality
	}
	if f.Defaults.DataShelfLifeYears == nil {
		f.Defaults.DataShelfLifeYears = def.Defaults.DataShelfLifeYears
	}
	if f.Defaults.MigrationYears == nil {
		f.Defaults.MigrationYears = def.Defaults.MigrationYears
	}
}

// normalized returns a validated copy of f with defaults filled; nil means
// Default().
func normalized(f *File) (*File, error) {
	if f == nil {
		return Default(), nil
	}
	c := *f
	if f.Defaults != nil {
		d := *f.Defaults
		c.Defaults = &d
	}
	if err := validate(&c); err != nil {
		return nil, fmt.Errorf("context: %w", err)
	}
	fill(&c)
	return &c, nil
}

// Canonical returns the JCS bytes of f with defaults filled in. A nil f is
// Default().
func Canonical(f *File) ([]byte, error) {
	n, err := normalized(f)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(n)
	if err != nil {
		return nil, fmt.Errorf("context: marshal: %w", err)
	}
	out, err := jcs.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("context: canonicalize: %w", err)
	}
	return out, nil
}

// Digest returns "sha256:"+hex(sha256(Canonical(f))). A nil f is Default(),
// so evaluating without a context file still records which context applied.
func Digest(f *File) (string, error) {
	c, err := Canonical(f)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ThreatYear returns the quantum threat year of f (2030 when unset or nil).
func ThreatYear(f *File) int {
	if f == nil || f.QuantumThreatYear == nil {
		return defaultThreat
	}
	return *f.QuantumThreatYear
}

// merge combines occurrence contexts: most critical criticality, largest
// shelf life and migration time.
//
// Uses with criticality none (test code) do not count next to a real use:
// they must neither hide it nor lend it their shelf life.
func merge(a, b AssetContext) AssetContext {
	aNone, bNone := a.Criticality == CriticalityNone, b.Criticality == CriticalityNone
	switch {
	case aNone && !bNone:
		return b
	case bNone && !aNone:
		return a
	}
	if critRank[b.Criticality] > critRank[a.Criticality] {
		a.Criticality = b.Criticality
	}
	a.DataShelfLifeYears = max(a.DataShelfLifeYears, b.DataShelfLifeYears)
	a.MigrationYears = max(a.MigrationYears, b.MigrationYears)
	return a
}

// Annotate returns the context of every crypto asset of b, keyed by bom-ref.
// Each occurrence gets the defaults overridden by matching rules (later
// rules win). An occurrence marked as test code (see TestMarks) that no rule
// matches gets criticality none if f.TestCode is TestCodeNone. An asset
// without occurrences is resolved as one occurrence without location. The
// asset context is the maximum over its occurrences (see merge);
// quantum-vulnerable assets (mosca.Vulnerable) also get Mosca's inequality
// for evaluationYear, certificates and key files only with AnalyzeAllAssets. A
// nil f is Default(); an invalid f is treated as Default() too (Parse never returns one).
func Annotate(f *File, b *cbom.BOM, evaluationYear int) map[string]AssetContext {
	return Analyze(f, b, evaluationYear).Assets
}

// PolicyInput returns the "context" object of the policy input
// (docs/plan/F2.md): {quantumThreatYear, organization, assets}. Numbers are
// json.Number, as if the object had been decoded from JSON with UseNumber.
// A nil f is Default().
func PolicyInput(f *File, assets map[string]AssetContext) map[string]any {
	n, err := normalized(f)
	if err != nil {
		n = Default()
	}
	org := Organization{}
	if n.Organization != nil {
		org = *n.Organization
	}
	if assets == nil {
		assets = map[string]AssetContext{}
	}
	obj := struct {
		QuantumThreatYear int                     `json:"quantumThreatYear"`
		Organization      Organization            `json:"organization"`
		Assets            map[string]AssetContext `json:"assets"`
	}{*n.QuantumThreatYear, org, assets}
	raw, err := json.Marshal(obj)
	if err != nil {
		// Only ints, strings and bools: cannot fail.
		panic(fmt.Sprintf("bomcontext: marshal policy input: %v", err))
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		panic(fmt.Sprintf("bomcontext: decode policy input: %v", err))
	}
	return m
}

// SortedRefs returns the keys of assets in ascending order.
func SortedRefs(assets map[string]AssetContext) []string {
	keys := make([]string, 0, len(assets))
	for k := range assets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
