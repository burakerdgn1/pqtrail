package cbom

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"pqtrail/internal/jcs"
)

// StableRef returns the content-derived bom-ref of a cryptographic asset:
// "crypto:" + the first 16 hex digits of sha256(JCS({"name", "cryptoProperties",
// "resolution"})), where resolution is the pqtrail:resolution property.
// If the property occurs more than once, "unresolved" wins, otherwise the
// smallest value, so that the result does not depend on property order.
// Key material must be redacted and references to other assets inside
// cryptoProperties must be stable before calling (Normalize does both).
func StableRef(c *Component) (string, error) {
	canon, err := identity(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "crypto:" + hex.EncodeToString(sum[:])[:16], nil
}

// identity is the canonical encoding of what makes a cryptographic asset the
// same asset. pqtrail:source is not part of it.
func identity(c *Component) ([]byte, error) {
	in := struct {
		Name             string            `json:"name"`
		CryptoProperties *CryptoProperties `json:"cryptoProperties"`
		Resolution       string            `json:"resolution"`
	}{c.Name, c.CryptoProperties, resolution(c)}
	return canonical(in)
}

func resolution(c *Component) string {
	v, found := "", false
	for _, p := range c.Properties {
		if p.Name != PropResolution {
			continue
		}
		if p.Value == "unresolved" {
			return p.Value
		}
		if !found || p.Value < v {
			v, found = p.Value, true
		}
	}
	return v
}

// Normalize rewrites b in place into its deterministic form:
//
//   - key material (cryptoProperties.relatedCryptoMaterialProperties.value) is
//     removed from every component, including nested and metadata components,
//     and pqtrail:valueRedacted=true is recorded on that component;
//   - cryptographic assets get StableRef as bom-ref, file components get
//     "file:<name>"; dependencies (ref, dependsOn, provides) and references
//     inside cryptoProperties (algorithmRef, cipher suites, ...) are rewritten;
//   - components with the same bom-ref are merged (occurrences and properties
//     are unioned, see combine for differing values), as are dependency entries
//     with the same ref;
//   - components are sorted by (type, bom-ref), occurrences by (location, line,
//     offset), properties by (name, value), dependencies by ref, and
//     dependsOn/provides lexically.
//
// Normalize is idempotent. References elsewhere (compositions, nested
// components, vulnerabilities) are kept verbatim. It is an error if one
// bom-ref names different components, or if cryptographic assets refer to each
// other in a cycle: such assets have no content-derived identity.
func Normalize(b *BOM) error {
	_, err := normalize(b, keepRef, nil)
	return err
}

func keepRef(c *Component) (string, error) { return c.BOMRef, nil }

// normalize implements Normalize. other returns the new bom-ref of components
// that are neither cryptographic assets nor named files; fixed holds the new
// refs of objects outside b.Components. The returned map holds the new value
// of every known bom-ref.
func normalize(b *BOM, other func(*Component) (string, error), fixed map[string]string) (map[string]string, error) {
	if b == nil {
		return nil, errors.New("cbom: nil BOM")
	}
	if b.Metadata != nil && b.Metadata.Component != nil {
		if err := redact(b.Metadata.Component); err != nil {
			return nil, err
		}
	}
	for i := range b.Components {
		if err := redact(&b.Components[i]); err != nil {
			return nil, err
		}
	}
	refMap, err := assignRefs(b.Components, other, fixed)
	if err != nil {
		return nil, err
	}
	comps, err := mergeComponents(b.Components)
	if err != nil {
		return nil, err
	}
	b.Components = comps

	deps, err := mergeDependencies(b.Dependencies, refMap)
	if err != nil {
		return nil, err
	}
	b.Dependencies = deps
	return refMap, nil
}

// refAssigner gives every component its new bom-ref. Assets that refer to
// other assets are hashed after those, because the reference is part of the
// content.
type refAssigner struct {
	comps  []Component
	other  func(*Component) (string, error)
	byRef  map[string]int // old bom-ref -> first component
	refMap map[string]string
	state  []uint8
	newRef []string
}

const (
	refTodo uint8 = iota
	refActive
	refDone
)

func assignRefs(comps []Component, other func(*Component) (string, error), fixed map[string]string) (map[string]string, error) {
	a := &refAssigner{
		comps: comps, other: other, byRef: map[string]int{}, refMap: map[string]string{},
		state: make([]uint8, len(comps)), newRef: make([]string, len(comps)),
	}
	for old, ref := range fixed {
		a.refMap[old] = ref
	}
	for i := range comps {
		if _, ok := a.byRef[comps[i].BOMRef]; !ok {
			a.byRef[comps[i].BOMRef] = i
		}
	}
	for i := range comps {
		if err := a.assign(i); err != nil {
			return nil, err
		}
	}
	for i := range comps {
		old, ref := comps[i].BOMRef, a.newRef[i]
		comps[i].BOMRef = ref
		if old == "" {
			continue
		}
		if prev, ok := a.refMap[old]; ok && prev != ref {
			return nil, fmt.Errorf("cbom: bom-ref %q is used by different components (%s, %s)", old, prev, ref)
		}
		a.refMap[old] = ref
	}
	return a.refMap, nil
}

func (a *refAssigner) assign(i int) error {
	switch a.state[i] {
	case refDone:
		return nil
	case refActive:
		return fmt.Errorf("cbom: cryptographic asset %q refers to itself through other assets", a.comps[i].BOMRef)
	}
	a.state[i] = refActive
	c := &a.comps[i]
	var err error
	switch {
	case c.Type == TypeCryptoAsset:
		err = RewriteCryptoRefs(c.CryptoProperties, func(_, ref string) (string, bool, error) {
			j, ok := a.byRef[ref]
			if ref == "" || !ok {
				return ref, true, nil
			}
			if err := a.assign(j); err != nil {
				return "", false, err
			}
			return a.newRef[j], true, nil
		})
		if err == nil {
			a.newRef[i], err = StableRef(c)
		}
	case c.Type == TypeFile && c.Name != "":
		a.newRef[i] = "file:" + c.Name
	default:
		a.newRef[i], err = a.other(c)
	}
	a.state[i] = refDone
	return err
}

// redact removes key material from c and from nested components kept in
// c.Extra["components"].
func redact(c *Component) error {
	if cp := c.CryptoProperties; cp != nil {
		if r := cp.RelatedCryptoMaterialProperties; r != nil && r.Value != nil {
			r.Value = nil
			c.SetProp(PropValueRedacted, "true")
		}
	}
	raw, ok := c.Extra["components"]
	if !ok {
		return nil
	}
	var nested []Component
	if err := json.Unmarshal(raw, &nested); err != nil {
		// Not a component list we understand; leave it to schema validation,
		// but never pass through something we could not inspect.
		return fmt.Errorf("cbom: nested components of %q: %w", c.BOMRef, err)
	}
	for i := range nested {
		if err := redact(&nested[i]); err != nil {
			return err
		}
	}
	enc, err := json.Marshal(nested)
	if err != nil {
		return err
	}
	c.Extra["components"] = enc
	return nil
}

func canonical(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jcs.Canonicalize(raw)
}

// keyed pairs a value with its canonical encoding for deterministic sorting.
type keyed[T any] struct {
	v   T
	key string
}

func withKeys[T any](in []T) ([]keyed[T], error) {
	out := make([]keyed[T], 0, len(in))
	for _, v := range in {
		k, err := canonical(v)
		if err != nil {
			return nil, err
		}
		out = append(out, keyed[T]{v, string(k)})
	}
	return out, nil
}

// dedupSorted sorts by cmpFn (falling back to the canonical encoding) and
// removes entries with identical canonical encoding.
func dedupSorted[T any](in []T, cmpFn func(a, b T) int) ([]T, error) {
	if len(in) == 0 {
		return nil, nil
	}
	ks, err := withKeys(in)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(ks, func(a, b keyed[T]) int {
		return cmp.Or(cmpFn(a.v, b.v), cmp.Compare(a.key, b.key))
	})
	out := make([]T, 0, len(ks))
	for i, k := range ks {
		if i > 0 && k.key == ks[i-1].key {
			continue
		}
		out = append(out, k.v)
	}
	return out, nil
}

func optInt(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

func cmpOccurrence(a, b Occurrence) int {
	return cmp.Or(cmp.Compare(a.Location, b.Location), cmp.Compare(optInt(a.Line), optInt(b.Line)),
		cmp.Compare(optInt(a.Offset), optInt(b.Offset)))
}

func cmpProperty(a, b Property) int {
	return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Value, b.Value))
}

func cmpComponent(a, b Component) int {
	return cmp.Or(cmp.Compare(a.Type, b.Type), cmp.Compare(a.BOMRef, b.BOMRef))
}

// mergeExtra adds members of src missing from dst.
func mergeExtra(dst *Extra, src Extra) {
	for k, v := range src {
		if _, ok := (*dst)[k]; ok {
			continue
		}
		if *dst == nil {
			*dst = Extra{}
		}
		(*dst)[k] = v
	}
}

func mergeComponents(in []Component) ([]Component, error) {
	var groups [][]Component
	index := map[string]int{}
	for _, c := range in {
		if i, ok := index[c.BOMRef]; ok && c.BOMRef != "" {
			groups[i] = append(groups[i], c)
			continue
		}
		if c.BOMRef != "" {
			index[c.BOMRef] = len(groups)
		}
		groups = append(groups, []Component{c})
	}
	out := make([]Component, 0, len(groups))
	for _, g := range groups {
		c, err := combine(g)
		if err != nil {
			return nil, err
		}
		if c.Properties, err = dedupSorted(c.Properties, cmpProperty); err != nil {
			return nil, err
		}
		if c.Evidence != nil {
			if c.Evidence.Occurrences, err = dedupSorted(c.Evidence.Occurrences, cmpOccurrence); err != nil {
				return nil, err
			}
		}
		out = append(out, c)
	}
	return dedupSorted(out, cmpComponent)
}

func mergeDependencies(in []Dependency, refMap map[string]string) ([]Dependency, error) {
	rewrite := func(refs []string) []string {
		out := make([]string, 0, len(refs))
		for _, r := range refs {
			if n, ok := refMap[r]; ok {
				r = n
			}
			out = append(out, r)
		}
		return out
	}
	rewritten := make([]Dependency, 0, len(in))
	for _, d := range in {
		if n, ok := refMap[d.Ref]; ok {
			d.Ref = n
		}
		d.DependsOn = rewrite(d.DependsOn)
		d.Provides = rewrite(d.Provides)
		rewritten = append(rewritten, d)
	}
	ks, err := withKeys(rewritten)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(ks, func(a, b keyed[Dependency]) int { return cmp.Compare(a.key, b.key) })

	var out []Dependency
	index := map[string]int{}
	for _, k := range ks {
		d := k.v
		if i, ok := index[d.Ref]; ok {
			base := &out[i]
			base.DependsOn = append(base.DependsOn, d.DependsOn...)
			base.Provides = append(base.Provides, d.Provides...)
			mergeExtra(&base.Extra, d.Extra)
			continue
		}
		index[d.Ref] = len(out)
		out = append(out, d)
	}
	for i := range out {
		out[i].DependsOn = sortedUnique(out[i].DependsOn)
		out[i].Provides = sortedUnique(out[i].Provides)
	}
	slices.SortFunc(out, func(a, b Dependency) int { return cmp.Compare(a.Ref, b.Ref) })
	return out, nil
}

func sortedUnique(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	s = slices.Clone(s)
	slices.Sort(s)
	return slices.Compact(s)
}
