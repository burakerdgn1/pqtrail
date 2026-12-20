package measure

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"pqtrail/internal/cbom"
)

// Kinds of items. KindSuite is a cipher suite listed inside a protocol asset.
const (
	KindAlgorithm   = "algorithm"
	KindCertificate = "certificate"
	KindMaterial    = "material"
	KindProtocol    = "protocol"
	KindSuite       = "cipher-suite"
	KindLibrary     = "library"
)

// PropDeleted marks a private key that a later image layer deletes. It may be
// a component property or part of an occurrence's additionalContext.
const PropDeleted = "pqtrail:layer.deleted"

// Item is the unit of measurement: F1's S2 tuple (location, line, name,
// primitive, resolution) plus the kind of asset. For the kinds that S2 does
// not know, the members are filled as the CONVENTIONS.md files define:
//
//	material:     Name = relatedCryptoMaterialProperties.type
//	protocol:     Name = "<type> <version>"
//	cipher-suite: Name = suite name, Primitive = protocol version
//	library:      Name, Primitive = version; no location
type Item struct {
	Location   string `json:"location"`
	Line       int    `json:"line"` // 0: the location has no lines
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Primitive  string `json:"primitive"`
	Resolution string `json:"resolution"`
	Deleted    bool   `json:"deleted,omitempty"`
}

func (i Item) String() string {
	s := fmt.Sprintf("%s|%d|%s|%s|%s|%s", i.Location, i.Line, i.Kind, i.Name, i.Primitive, i.Resolution)
	if i.Deleted {
		s += "|deleted"
	}
	return s
}

func eq(pattern, v string) bool { return pattern == "*" || pattern == v }

// matches reports whether found f satisfies expected item e; "*" is a
// wildcard in e's name and primitive.
func (i Item) matches(f Item) bool {
	return i.Location == f.Location && i.Line == f.Line && i.Kind == f.Kind && eq(i.Name, f.Name) &&
		eq(i.Primitive, f.Primitive) && i.Resolution == f.Resolution && i.Deleted == f.Deleted
}

// unscored reports whether f matches pattern i, whose line is ignored and
// whose resolution may also be "*".
func (i Item) unscored(f Item) bool {
	return i.Location == f.Location && i.Kind == f.Kind && eq(i.Name, f.Name) &&
		eq(i.Primitive, f.Primitive) && eq(i.Resolution, f.Resolution) && i.Deleted == f.Deleted
}

// locator maps a reported location and line to the corpus form.
type locator func(location string, line int) (string, int)

// items extracts the measured items of b. Repeated occurrences of one asset at
// one position count once; duplicates returns how many were dropped.
func items(b *cbom.BOM, loc locator) (out []Item, duplicates int, err error) {
	for i := range b.Components {
		c := &b.Components[i]
		var base []Item
		switch c.Type {
		case "library":
			out = append(out, Item{Kind: KindLibrary, Name: c.Name, Primitive: c.Version})
			continue
		case cbom.TypeCryptoAsset:
			if base, err = assetItems(c); err != nil {
				return nil, 0, err
			}
		default:
			continue
		}
		var occ []cbom.Occurrence
		if c.Evidence != nil {
			occ = c.Evidence.Occurrences
		}
		if len(occ) == 0 {
			// Reported without a place: cannot match anything, so it is an FP
			// instead of disappearing from the measurement.
			out = append(out, base...)
			continue
		}
		marked := slices.ContainsFunc(occ, occDeleted)
		seen := map[Item]bool{}
		for _, o := range occ {
			line := 0
			if o.Line != nil {
				line = *o.Line
			}
			at, line := loc(o.Location, line)
			for _, it := range base {
				it.Location, it.Line = at, line
				if it.Kind == KindMaterial && it.Name == "private-key" {
					it.Deleted = occDeleted(o) || !marked && c.Prop(PropDeleted) == "true"
				}
				if seen[it] {
					duplicates++
					continue
				}
				seen[it] = true
				out = append(out, it)
			}
		}
	}
	slices.SortFunc(out, func(a, b Item) int { return strings.Compare(a.String(), b.String()) })
	return out, duplicates, nil
}

func occDeleted(o cbom.Occurrence) bool {
	return strings.Contains(o.AdditionalContext, PropDeleted+"=true")
}

// assetItems returns the items of one cryptographic asset without location.
func assetItems(c *cbom.Component) ([]Item, error) {
	it := Item{Name: c.Name, Resolution: c.Prop(cbom.PropResolution)}
	cp := c.CryptoProperties
	if cp == nil {
		it.Kind = "unknown"
		return []Item{it}, nil
	}
	switch cp.AssetType {
	case "algorithm":
		it.Kind = KindAlgorithm
		if cp.AlgorithmProperties != nil {
			it.Primitive = cp.AlgorithmProperties.Primitive
		}
	case "certificate":
		it.Kind = KindCertificate
	case "related-crypto-material":
		it.Kind, it.Name = KindMaterial, ""
		if cp.RelatedCryptoMaterialProperties != nil {
			it.Name = cp.RelatedCryptoMaterialProperties.Type
		}
	case "protocol":
		var p struct {
			Type         string `json:"type"`
			Version      string `json:"version"`
			CipherSuites []struct {
				Name string `json:"name"`
			} `json:"cipherSuites"`
		}
		if raw, ok := cp.Extra["protocolProperties"]; ok {
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, fmt.Errorf("protocolProperties of %q: %w", c.Name, err)
			}
		}
		it.Kind, it.Name = KindProtocol, strings.TrimSpace(p.Type+" "+p.Version)
		out := []Item{it}
		for _, s := range p.CipherSuites {
			out = append(out, Item{Kind: KindSuite, Name: s.Name, Primitive: p.Version, Resolution: it.Resolution})
		}
		return out, nil
	default:
		it.Kind = "unknown"
	}
	return []Item{it}, nil
}
