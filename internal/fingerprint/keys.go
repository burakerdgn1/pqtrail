package fingerprint

import (
	"fmt"

	"pqtrail/internal/cbom"
)

// EvalFinding is one row of a signed evaluation. Severity and Deadline are
// the evaluation's values. Policy is the pack directory that produced the row.
type EvalFinding struct {
	Policy   string
	RuleID   string
	Severity string
	Deadline string
	AssetRef string
}

// Key is the fingerprint of one evaluation finding. Fingerprint is empty
// when the asset has no stable location hash; Unhashed says why.
type Key struct {
	Fingerprint string
	Severity    string
	Deadline    string
	Unhashed    string
}

// Keys fingerprints each finding from the CBOM asset and the rule content of
// its policy pack. Severity and deadline are copied from the finding, never
// from an approval request. load returns the pack's files keyed as
// "<policy>/<filename>", the same map ContentHash reads.
func Keys(bom *cbom.BOM, findings []EvalFinding, load func(policy string) (map[string][]byte, error)) ([]Key, error) {
	assets := map[string]cbom.Component{}
	for _, c := range cbom.CryptoAssets(bom) {
		assets[c.BOMRef] = c
	}
	cache := map[string]map[string][]byte{}
	out := make([]Key, 0, len(findings))
	for _, f := range findings {
		key := Key{Severity: f.Severity, Deadline: f.Deadline}
		c, ok := assets[f.AssetRef]
		if !ok {
			key.Unhashed = "asset " + f.AssetRef + " is not in the CBOM"
			out = append(out, key)
			continue
		}
		locs, err := FromComponent(c)
		if err != nil {
			key.Unhashed = f.AssetRef + " " + f.RuleID + ": " + err.Error()
			out = append(out, key)
			continue
		}
		files, err := cachedPolicy(cache, load, f.Policy)
		if err != nil {
			return nil, err
		}
		content, err := ContentHash(files, f.RuleID)
		if err != nil {
			return nil, fmt.Errorf("content hash %s: %w", f.RuleID, err)
		}
		fp, err := Fingerprint(f.AssetRef, f.RuleID, content, locs)
		if err != nil {
			return nil, fmt.Errorf("fingerprint %s: %w", f.RuleID, err)
		}
		key.Fingerprint = fp
		out = append(out, key)
	}
	return out, nil
}

func cachedPolicy(cache map[string]map[string][]byte, load func(string) (map[string][]byte, error), name string) (map[string][]byte, error) {
	if got, ok := cache[name]; ok {
		return got, nil
	}
	files, err := load(name)
	if err != nil {
		return nil, err
	}
	cache[name] = files
	return files, nil
}
