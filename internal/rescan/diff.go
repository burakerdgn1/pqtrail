package rescan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	json "encoding/json/v2"

	"pqtrail/internal/cbom"
	"pqtrail/internal/fingerprint"
)

const (
	// PredicateType is the in-toto predicate of a rescan diff statement.
	PredicateType = "https://pqtrail.dev/rescan-diff/v0.1"

	maxCBOMBytes       = cbom.MaxSize
	maxEvaluationBytes = 64 << 20
	maxFindings        = 100000
)

// Scan is one scan's identity and artifacts. Package is optional; when set,
// ID must be empty or equal to ScanIDFromPackage(Package).
type Scan struct {
	ID         string
	CBOM       []byte
	Evaluation []byte
	Package    []byte
}

// Finding is one keyed finding in a diff class.
type Finding struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"ruleId"`
	AssetRef    string `json:"assetRef"`
	Severity    string `json:"severity"`
}

// Result is the classified comparison of two scans.
type Result struct {
	PreviousScanID           string    `json:"previousScanId"`
	NewScanID                string    `json:"newScanId"`
	PreviousCBOMDigest       string    `json:"previousCbomDigest"`
	NewCBOMDigest            string    `json:"newCbomDigest"`
	PreviousEvaluationDigest string    `json:"previousEvaluationDigest"`
	NewEvaluationDigest      string    `json:"newEvaluationDigest"`
	Incomplete               bool      `json:"incomplete"`
	New                      []Finding `json:"new"`
	Resolved                 []Finding `json:"resolved"`
	Unchanged                []Finding `json:"unchanged"`
	Unverified               []Finding `json:"unverified"`
}

type keyedFinding struct {
	Finding
}

type evalFinding struct {
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"`
	AssetRef string `json:"assetRef"`
}

type evalDoc struct {
	Results []struct {
		Findings []evalFinding `json:"findings"`
	} `json:"results"`
	Findings []evalFinding `json:"findings"`
}

// ScanIDFromPackage returns the hex SHA-256 of the package bytes, the same
// identity the store uses for an ingested evidence package.
func ScanIDFromPackage(pkg []byte) string {
	sum := sha256.Sum256(pkg)
	return hex.EncodeToString(sum[:])
}

// SamePolicies returns ErrOtherPolicies if the two scans were not evaluated with
// the same policy content. A diff would then show as new or resolved what only
// the policies changed. Diff itself does not check it, so that a statement
// signed earlier still verifies.
func SamePolicies(prev, next Scan) error {
	a, err := policiesOf(prev.Evaluation)
	if err != nil {
		return err
	}
	b, err := policiesOf(next.Evaluation)
	if err != nil {
		return err
	}
	if !slices.Equal(a, b) {
		return fmt.Errorf("%w: previous scan %s; new scan %s", ErrOtherPolicies, strings.Join(a, ", "), strings.Join(b, ", "))
	}
	return nil
}

// policiesOf lists name, version and content digest of the evaluated policies.
func policiesOf(evaluation []byte) ([]string, error) {
	type evaluated struct {
		Policy        string `json:"policy"`
		PolicyVersion string `json:"policyVersion"`
		PolicyDigest  string `json:"policyDigest"`
	}
	var doc struct {
		evaluated
		Results []evaluated `json:"results"`
	}
	if err := json.Unmarshal(evaluation, &doc); err != nil {
		return nil, fmt.Errorf("%w: evaluation: %w", ErrMalformed, err)
	}
	if len(doc.Results) == 0 {
		doc.Results = append(doc.Results, doc.evaluated)
	}
	var out []string
	for _, r := range doc.Results {
		out = append(out, fmt.Sprintf("%q@%q (%q)", r.Policy, r.PolicyVersion, r.PolicyDigest))
	}
	slices.Sort(out)
	return out, nil
}

// Diff classifies findings of next against prev. Findings are keyed by
// fingerprint, not by line number. A finding missing from an incomplete
// new scan is unverified, never resolved.
func Diff(prev, next Scan) (*Result, error) {
	if len(prev.Package) > 0 && len(next.Package) > 0 && bytes.Equal(prev.Package, next.Package) {
		return nil, ErrSamePackage
	}
	prevID, err := scanIdentity(prev)
	if err != nil {
		return nil, err
	}
	nextID, err := scanIdentity(next)
	if err != nil {
		return nil, err
	}
	if prevID == nextID {
		return nil, ErrIdenticalScanID
	}

	prevFindings, prevDigest, prevEvalDigest, _, err := loadScan(prev)
	if err != nil {
		return nil, err
	}
	nextFindings, nextDigest, nextEvalDigest, incomplete, err := loadScan(next)
	if err != nil {
		return nil, err
	}

	out := &Result{
		PreviousScanID:           prevID,
		NewScanID:                nextID,
		PreviousCBOMDigest:       prevDigest,
		NewCBOMDigest:            nextDigest,
		PreviousEvaluationDigest: prevEvalDigest,
		NewEvaluationDigest:      nextEvalDigest,
		Incomplete:               incomplete,
		New:                      []Finding{},
		Resolved:                 []Finding{},
		Unchanged:                []Finding{},
		Unverified:               []Finding{},
	}

	for fp, f := range nextFindings {
		if _, ok := prevFindings[fp]; ok {
			out.Unchanged = append(out.Unchanged, f.Finding)
			continue
		}
		out.New = append(out.New, f.Finding)
	}
	for fp, f := range prevFindings {
		if _, ok := nextFindings[fp]; ok {
			continue
		}
		if incomplete {
			out.Unverified = append(out.Unverified, f.Finding)
			continue
		}
		out.Resolved = append(out.Resolved, f.Finding)
	}
	sortFindings(out.New)
	sortFindings(out.Resolved)
	sortFindings(out.Unchanged)
	sortFindings(out.Unverified)
	return out, nil
}

func scanIdentity(s Scan) (string, error) {
	if len(s.Package) > 0 {
		id := ScanIDFromPackage(s.Package)
		if s.ID != "" && s.ID != id {
			return "", fmt.Errorf("%w: scan id does not match package", ErrScanIdentity)
		}
		return id, nil
	}
	if s.ID == "" {
		return "", fmt.Errorf("%w: empty scan id", ErrScanIdentity)
	}
	return s.ID, nil
}

func loadScan(s Scan) (map[string]keyedFinding, string, string, bool, error) {
	if len(s.CBOM) == 0 || len(s.CBOM) > maxCBOMBytes {
		return nil, "", "", false, fmt.Errorf("%w: cbom size", ErrMalformed)
	}
	if len(s.Evaluation) == 0 || len(s.Evaluation) > maxEvaluationBytes {
		return nil, "", "", false, fmt.Errorf("%w: evaluation size", ErrMalformed)
	}
	bom, err := cbom.Parse(s.CBOM)
	if err != nil {
		return nil, "", "", false, fmt.Errorf("%w: cbom: %w", ErrMalformed, err)
	}
	findings, err := parseFindings(s.Evaluation)
	if err != nil {
		return nil, "", "", false, err
	}
	keyed, err := keyFindings(bom, findings)
	if err != nil {
		return nil, "", "", false, err
	}
	return keyed, digestOf(s.CBOM), digestOf(s.Evaluation), scanIncomplete(bom), nil
}

func parseFindings(raw []byte) ([]evalFinding, error) {
	var doc evalDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: evaluation: %w", ErrMalformed, err)
	}
	var out []evalFinding
	for _, r := range doc.Results {
		out = append(out, r.Findings...)
	}
	out = append(out, doc.Findings...)
	if len(out) > maxFindings {
		return nil, fmt.Errorf("%w: too many findings", ErrMalformed)
	}
	for i, f := range out {
		if f.RuleID == "" || f.AssetRef == "" {
			return nil, fmt.Errorf("%w: finding %d is incomplete", ErrMalformed, i)
		}
	}
	return out, nil
}

func keyFindings(bom *cbom.BOM, findings []evalFinding) (map[string]keyedFinding, error) {
	byRef := map[string]cbom.Component{}
	if bom != nil {
		for _, c := range bom.Components {
			if c.BOMRef == "" {
				continue
			}
			if _, ok := byRef[c.BOMRef]; ok {
				return nil, fmt.Errorf("%w: duplicate bom-ref %q", ErrMalformed, c.BOMRef)
			}
			byRef[c.BOMRef] = c
		}
	}
	out := make(map[string]keyedFinding, len(findings))
	for _, f := range findings {
		c, ok := byRef[f.AssetRef]
		if !ok {
			return nil, fmt.Errorf("%w: asset %s is not in the CBOM", ErrMalformed, f.AssetRef)
		}
		fp, err := fingerprintOf(c, f.RuleID)
		if err != nil {
			return nil, err
		}
		if _, exists := out[fp]; exists {
			return nil, fmt.Errorf("%w: duplicate fingerprint %s", ErrMalformed, fp)
		}
		out[fp] = keyedFinding{Finding: Finding{
			Fingerprint: fp,
			RuleID:      f.RuleID,
			AssetRef:    f.AssetRef,
			Severity:    f.Severity,
		}}
	}
	return out, nil
}

func fingerprintOf(c cbom.Component, ruleID string) (string, error) {
	stamped, have, err := stampedFingerprint(c, ruleID)
	if err != nil {
		return "", err
	}
	computed, canCompute, err := computeFingerprint(c, ruleID)
	if err != nil {
		return "", err
	}
	if have && canCompute && stamped != computed {
		return "", fmt.Errorf("%w: %s on %s", ErrTamperedFingerprint, ruleID, c.BOMRef)
	}
	if have {
		return stamped, nil
	}
	if canCompute {
		return computed, nil
	}
	return "", fmt.Errorf("%w: %s on %s", ErrMissingFingerprint, ruleID, c.BOMRef)
}

func stampedFingerprint(c cbom.Component, ruleID string) (string, bool, error) {
	found := ""
	have := false
	for _, p := range c.Properties {
		if p.Name != fingerprint.PropFindingFingerprint {
			continue
		}
		rule, fp, ok := strings.Cut(p.Value, " ")
		if !ok || rule != ruleID {
			continue
		}
		if !digestOK(fp) {
			return "", false, fmt.Errorf("%w: malformed fingerprint for %s", ErrTamperedFingerprint, ruleID)
		}
		if have && found != fp {
			return "", false, fmt.Errorf("%w: two fingerprints for %s", ErrTamperedFingerprint, ruleID)
		}
		found, have = fp, true
	}
	return found, have, nil
}

func computeFingerprint(c cbom.Component, ruleID string) (string, bool, error) {
	locs, err := fingerprint.FromComponent(c)
	if err != nil {
		if isUnhashable(err) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	content, ok := ruleContentOf(c, ruleID)
	if !ok {
		return "", false, nil
	}
	fp, err := fingerprint.Fingerprint(c.BOMRef, ruleID, content, locs)
	if err != nil {
		return "", false, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return fp, true, nil
}

func isUnhashable(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "unhashable") || strings.Contains(err.Error(), "malformed"))
}

func ruleContentOf(c cbom.Component, ruleID string) (string, bool) {
	prefixed := fingerprint.PropRuleContent + "." + ruleID
	specific, general := "", ""
	for _, p := range c.Properties {
		switch p.Name {
		case prefixed:
			specific = p.Value
		case fingerprint.PropRuleContent:
			general = p.Value
		}
	}
	content := specific
	if content == "" {
		content = general
	}
	if !digestOK(content) {
		return "", false
	}
	return content, true
}

func scanIncomplete(bom *cbom.BOM) bool {
	if bom == nil {
		return false
	}
	for _, c := range bom.Components {
		if c.Type != cbom.TypeCryptoAsset {
			continue
		}
		if c.Prop(cbom.PropResolution) != "resolved" {
			return true
		}
	}
	return false
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func digestOK(d string) bool {
	if !strings.HasPrefix(d, "sha256:") || len(d) != len("sha256:")+64 {
		return false
	}
	for _, c := range d[len("sha256:"):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func sortFindings(in []Finding) {
	slices.SortFunc(in, func(a, b Finding) int {
		if a.Fingerprint != b.Fingerprint {
			return strings.Compare(a.Fingerprint, b.Fingerprint)
		}
		if a.RuleID != b.RuleID {
			return strings.Compare(a.RuleID, b.RuleID)
		}
		return strings.Compare(a.AssetRef, b.AssetRef)
	})
}
