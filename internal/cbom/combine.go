package cbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"pqtrail/internal/jcs"
)

// LocationNotReported is the location of the occurrence that stands for a
// report without any location. It is added when an asset that one source
// reports without locations is merged with located occurrences of another
// source: otherwise the first report would disappear behind the second, for
// example behind occurrences that are all test code.
const LocationNotReported = "(location not reported)"

// combine merges components with the same bom-ref. Properties and occurrences
// are unioned. Other members that are not part of the identity and differ are
// not decided silently: the smallest canonical value stays in the member, and
// every value is recorded in a PropConflictPrefix property. The result depends
// only on the set of inputs, and combining in steps gives the same result.
func combine(group []Component) (Component, error) {
	out := group[0]
	if len(group) == 1 {
		return out, nil
	}
	crypto := out.Type == TypeCryptoAsset
	var id []byte
	var props []Property
	var occs []Occurrence
	located, bare, evidence := false, false, false
	values := memberValues{}
	for i := range group {
		c := &group[i]
		if c.Type != out.Type || c.Name != out.Name {
			return out, fmt.Errorf("cbom: bom-ref %q is used by different components (%s %q, %s %q)",
				c.BOMRef, out.Type, out.Name, c.Type, c.Name)
		}
		if crypto {
			cid, err := identity(c)
			if err != nil {
				return out, err
			}
			if i > 0 && !bytes.Equal(id, cid) {
				return out, fmt.Errorf("cbom: bom-ref %q is shared by different assets named %q (hash collision)", c.BOMRef, c.Name)
			}
			id = cid
		} else if c.CryptoProperties != nil {
			if err := values.add("cryptoProperties", c.CryptoProperties); err != nil {
				return out, err
			}
		}
		if c.Version != "" {
			if err := values.add("version", c.Version); err != nil {
				return out, err
			}
		}
		for k, v := range c.Extra {
			if err := values.add(k, v); err != nil {
				return out, err
			}
		}
		n := 0
		if c.Evidence != nil {
			evidence = true
			n = len(c.Evidence.Occurrences)
			occs = append(occs, c.Evidence.Occurrences...)
			for k, v := range c.Evidence.Extra {
				if err := values.add(evidencePrefix+k, v); err != nil {
					return out, err
				}
			}
		}
		located, bare = located || n > 0, bare || n == 0
		for _, p := range c.Properties {
			if k, ok := strings.CutPrefix(p.Name, PropConflictPrefix); ok && validConflict(k, p.Value) {
				if err := values.add(k, json.RawMessage(p.Value)); err != nil {
					return out, err
				}
			}
		}
		props = append(props, c.Properties...)
	}
	if crypto && located && bare {
		occs = append(occs, Occurrence{Location: LocationNotReported})
	}

	out.Version, out.Extra = "", nil
	if !crypto {
		out.CryptoProperties = nil
	}
	out.Evidence = nil
	if evidence {
		out.Evidence = &Evidence{Occurrences: occs}
	}
	for k, vals := range values {
		slices.Sort(vals)
		vals = slices.Compact(vals)
		if len(vals) > 1 {
			for _, v := range vals {
				props = append(props, Property{Name: PropConflictPrefix + k, Value: v})
			}
		}
		if err := setMember(&out, k, json.RawMessage(vals[0])); err != nil {
			return out, err
		}
	}
	out.Properties = props
	return out, nil
}

const evidencePrefix = "evidence."

// memberValues collects the canonical values of each member.
type memberValues map[string][]string

func (m memberValues) add(member string, v any) error {
	canon, err := canonical(v)
	if err != nil {
		return err
	}
	m[member] = append(m[member], string(canon))
	return nil
}

// validConflict reports whether value can be a value of member. Conflict
// properties that combine did not write are only properties.
func validConflict(member, value string) bool {
	raw := []byte(value)
	if _, err := jcs.Canonicalize(raw); err != nil {
		return false
	}
	switch member {
	case "version":
		var s string
		return value != "null" && json.Unmarshal(raw, &s) == nil
	case "cryptoProperties":
		var cp CryptoProperties
		return value != "null" && json.Unmarshal(raw, &cp) == nil
	case "components", evidencePrefix + "occurrences":
		return false
	}
	return true
}

func setMember(c *Component, member string, v json.RawMessage) error {
	if k, ok := strings.CutPrefix(member, evidencePrefix); ok {
		if c.Evidence == nil {
			c.Evidence = &Evidence{}
		}
		if c.Evidence.Extra == nil {
			c.Evidence.Extra = Extra{}
		}
		c.Evidence.Extra[k] = v
		return nil
	}
	switch member {
	case "version":
		return json.Unmarshal(v, &c.Version)
	case "cryptoProperties":
		if c.Type == TypeCryptoAsset {
			return nil // part of the identity, never in conflict
		}
		return json.Unmarshal(v, &c.CryptoProperties)
	}
	for _, f := range c.fields() {
		if f.key == member {
			return nil // a forged conflict property must not touch typed members
		}
	}
	if c.Extra == nil {
		c.Extra = Extra{}
	}
	c.Extra[member] = v
	return nil
}
