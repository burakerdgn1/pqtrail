package fingerprint

import (
	"errors"
	"fmt"
	"strings"

	"pqtrail/internal/cbom"
)

// Properties a scan writes onto the component a finding names.
// pqtrail:findingFingerprint values are "<ruleID> <sha256:…>".
// pqtrail:ruleContent.<ruleID> is the ContentHash of that rule.
const (
	PropFindingFingerprint = "pqtrail:findingFingerprint"
	PropRuleContent        = "pqtrail:ruleContent"
)

// Stamp writes a finding fingerprint onto each finding's component.
// files maps a policy name to that pack's bytes keyed "<policy>/<filename>",
// the same map ContentHash reads for Keys.
//
// A component FromComponent cannot hash is left unstamped when the location
// material is absent or the asset is an import. Keyfile algorithm rows, a
// curve seen on several scanners, and an imported CBOM are in that set.
// Malformed location material still fails the stamp, so a bad digest is not
// omitted.
func Stamp(bom *cbom.BOM, findings []EvalFinding, files map[string]map[string][]byte) error {
	if bom == nil {
		return errors.New("fingerprint: nil CBOM")
	}
	if len(findings) == 0 {
		return nil
	}
	index := map[string]int{}
	for i := range bom.Components {
		ref := bom.Components[i].BOMRef
		if ref == "" {
			continue
		}
		if _, ok := index[ref]; ok {
			return fmt.Errorf("fingerprint: duplicate bom-ref %q", ref)
		}
		index[ref] = i
	}
	cache := map[string]string{}
	for _, f := range findings {
		if f.RuleID == "" || f.AssetRef == "" || f.Policy == "" {
			return fmt.Errorf("fingerprint: incomplete finding %q on %q", f.RuleID, f.AssetRef)
		}
		i, ok := index[f.AssetRef]
		if !ok {
			return fmt.Errorf("fingerprint: asset %s is not in the CBOM", f.AssetRef)
		}
		c := &bom.Components[i]
		locs, err := FromComponent(*c)
		if err != nil {
			if errors.Is(err, ErrUnhashable) && !malformedLocation(err) {
				continue
			}
			return fmt.Errorf("fingerprint: %s on %s: %w", f.RuleID, f.AssetRef, err)
		}
		content, err := contentOf(cache, files, f.Policy, f.RuleID)
		if err != nil {
			return err
		}
		fp, err := Fingerprint(f.AssetRef, f.RuleID, content, locs)
		if err != nil {
			return fmt.Errorf("fingerprint: %s on %s: %w", f.RuleID, f.AssetRef, err)
		}
		if err := putContent(c, f.RuleID, content); err != nil {
			return err
		}
		if err := putFingerprint(c, f.RuleID, fp); err != nil {
			return err
		}
	}
	return nil
}

// malformedLocation is true when the component carried location material and
// that material does not parse. A missing digest or an import is not malformed.
func malformedLocation(err error) bool {
	return strings.Contains(err.Error(), "malformed")
}

func contentOf(cache map[string]string, files map[string]map[string][]byte, policyName, ruleID string) (string, error) {
	key := policyName + "\x00" + ruleID
	if v, ok := cache[key]; ok {
		return v, nil
	}
	pack := files[policyName]
	if len(pack) == 0 {
		return "", fmt.Errorf("fingerprint: no files for policy %s", policyName)
	}
	h, err := ContentHash(pack, ruleID)
	if err != nil {
		return "", fmt.Errorf("fingerprint: content hash %s: %w", ruleID, err)
	}
	cache[key] = h
	return h, nil
}

func putContent(c *cbom.Component, ruleID, digest string) error {
	name := PropRuleContent + "." + ruleID
	for _, p := range c.Properties {
		if p.Name != name {
			continue
		}
		if p.Value != digest {
			return fmt.Errorf("fingerprint: %s on %s has two content hashes", ruleID, c.BOMRef)
		}
		return nil
	}
	c.Properties = append(c.Properties, cbom.Property{Name: name, Value: digest})
	return nil
}

func putFingerprint(c *cbom.Component, ruleID, fp string) error {
	value := ruleID + " " + fp
	for _, p := range c.Properties {
		if p.Name != PropFindingFingerprint {
			continue
		}
		rule, got, ok := strings.Cut(p.Value, " ")
		if !ok || rule != ruleID {
			continue
		}
		if got != fp {
			return fmt.Errorf("fingerprint: %s on %s has two fingerprints", ruleID, c.BOMRef)
		}
		return nil
	}
	c.Properties = append(c.Properties, cbom.Property{Name: PropFindingFingerprint, Value: value})
	return nil
}
