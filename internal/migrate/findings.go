package migrate

import (
	"encoding/json"
	"fmt"

	"pqtrail/internal/cbom"
	"pqtrail/internal/evalset"
)

// FindingsFromScan maps evaluation findings onto playbook match fields.
func FindingsFromScan(cbomRaw, evalRaw []byte) ([]Finding, error) {
	bom, err := cbom.Parse(cbomRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: cbom: %w", ErrInvalid, err)
	}
	set, err := evalset.Parse(evalRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: evaluation: %w", ErrInvalid, err)
	}
	byRef := map[string]cbom.Component{}
	for _, c := range cbom.CryptoAssets(bom) {
		byRef[c.BOMRef] = c
	}
	var out []Finding
	seen := map[string]bool{}
	for _, result := range set.Results {
		for _, f := range result.Findings {
			key := f.RuleID + "\x00" + f.AssetRef
			if seen[key] {
				continue
			}
			seen[key] = true
			finding := Finding{RuleID: f.RuleID}
			if c, ok := byRef[f.AssetRef]; ok {
				finding.AssetName = c.Name
				if c.CryptoProperties != nil && c.CryptoProperties.AlgorithmProperties != nil {
					finding.Primitive = c.CryptoProperties.AlgorithmProperties.Primitive
					finding.Family = c.CryptoProperties.AlgorithmProperties.AlgorithmFamily
				}
				if c.CryptoProperties != nil && c.CryptoProperties.AssetType == "protocol" && finding.AssetName == "" {
					finding.AssetName = c.Name
				}
			}
			for _, loc := range f.Locations {
				if loc.Location != "" {
					finding.Locations = append(finding.Locations, loc.Location)
				}
			}
			out = append(out, finding)
		}
	}
	return out, nil
}

// ParseFindings reads a JSON array of findings for tests and the CLI.
func ParseFindings(raw []byte) ([]Finding, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty findings", ErrInvalid)
	}
	if len(raw) > maxFindingsBytes {
		return nil, fmt.Errorf("%w: findings too large", ErrInvalid)
	}
	var in []struct {
		RuleID    string   `json:"ruleId"`
		AssetName string   `json:"assetName"`
		Primitive string   `json:"primitive"`
		Family    string   `json:"family"`
		Locations []string `json:"locations"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("%w: findings: %w", ErrInvalid, err)
	}
	if len(in) > maxFindings {
		return nil, fmt.Errorf("%w: too many findings", ErrInvalid)
	}
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		if f.RuleID == "" {
			return nil, fmt.Errorf("%w: finding without ruleId", ErrInvalid)
		}
		out = append(out, Finding{
			RuleID:    f.RuleID,
			AssetName: f.AssetName,
			Primitive: f.Primitive,
			Family:    f.Family,
			Locations: f.Locations,
		})
	}
	return out, nil
}
