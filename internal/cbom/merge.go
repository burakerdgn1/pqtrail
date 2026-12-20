package cbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	// RootRef is the bom-ref of metadata.component after Merge.
	RootRef = "app:root"
	// MergedRootRef is the bom-ref of the metadata.component that Merge
	// creates when its inputs describe different roots. The roots themselves
	// become components on which it depends.
	MergedRootRef = "app:merged"

	danglingPrefix = "unknown:"
	testMarker     = PropContext + "=test"
)

// Merge returns the union of boms in normalized form. Inputs are not modified.
// The result depends only on the set of inputs: not on their order, not on
// repetition and not on whether they are merged at once or in steps.
//
//   - Components are identified by content (StableRef for cryptographic assets,
//     the name for files, the whole content for others), never by the bom-ref
//     the input used. Nested components become top-level components on which
//     their parent depends, and so does a root that is a cryptographic asset.
//   - Occurrences and properties are unioned; differing values of other members
//     are all recorded (PropConflictPrefix). A resolved and an unresolved asset
//     are different assets.
//   - A component-level pqtrail:context=test is moved to the component's
//     occurrences, so that it cannot cover occurrences of another input. A
//     report without locations stays visible as LocationNotReported.
//   - If all inputs have the same metadata it is kept. Otherwise each input's
//     metadata properties and other members move into its tool components
//     (metadata.tools.components[].properties) together with the name of its
//     root (PropScanTarget); use Scans to read them in both forms.
//   - Different roots are kept as components below one root MergedRootRef.
//   - References in dependencies to objects the input does not contain get the
//     prefix "unknown:", so that they cannot hit an object of another input.
//   - serialNumber and $schema are dropped, since the result is a new document;
//     version is kept if all inputs agree, else it is 1.
//
// Merge fails for inputs that are not CycloneDX 1.7 and for top-level members
// it cannot merge (services, vulnerabilities, ...) instead of losing them.
func Merge(boms ...*BOM) (*BOM, error) {
	if len(boms) == 0 {
		return nil, errors.New("cbom: Merge needs at least one BOM")
	}
	in := make([]*BOM, len(boms))
	for i, b := range boms {
		if b == nil {
			return nil, fmt.Errorf("cbom: Merge: BOM %d is nil", i)
		}
		c, err := prepare(b)
		if err != nil {
			return nil, fmt.Errorf("cbom: Merge: BOM %d: %w", i, err)
		}
		in[i] = c
	}
	merged, err := differentRoots(in)
	if err != nil {
		return nil, err
	}
	root := RootRef
	if merged {
		root = MergedRootRef
	}
	metas := make([]*Metadata, len(in))
	out := &BOM{BOMFormat: in[0].BOMFormat, SpecVersion: in[0].SpecVersion, Version: in[0].Version}
	for i, c := range in {
		if metas[i], err = canonicalRefs(c, merged); err != nil {
			return nil, fmt.Errorf("cbom: Merge: BOM %d: %w", i, err)
		}
		if optInt(c.Version) != optInt(out.Version) {
			one := 1
			out.Version = &one
		}
		out.Components = append(out.Components, c.Components...)
		out.Dependencies = append(out.Dependencies, c.Dependencies...)
	}
	if out.Metadata, err = mergeMetadata(metas); err != nil {
		return nil, err
	}
	if merged {
		if out.Metadata == nil {
			out.Metadata = &Metadata{}
		}
		out.Metadata.Component = mergedRoot()
	}
	if _, err := normalize(out, contentRef, map[string]string{root: root}); err != nil {
		return nil, err
	}
	return out, nil
}

func mergedRoot() *Component {
	return &Component{Type: "application", BOMRef: MergedRootRef, Name: "merged"}
}

// contentRef is the bom-ref of components without an identity of their own:
// a hash of everything but occurrences, other evidence and properties.
func contentRef(c *Component) (string, error) {
	d := *c
	d.BOMRef, d.Evidence, d.Properties = "", nil, nil
	canon, err := canonical(d)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return "component:" + hex.EncodeToString(sum[:16]), nil
}

// prepare returns a copy of b that is flat and has its test marks on
// occurrences.
func prepare(b *BOM) (*BOM, error) {
	if b.BOMFormat != "CycloneDX" || b.SpecVersion != SpecVersion {
		return nil, fmt.Errorf("want CycloneDX %s, have %q %q", SpecVersion, b.BOMFormat, b.SpecVersion)
	}
	c, err := clone(b)
	if err != nil {
		return nil, err
	}
	delete(c.Extra, "$schema")
	for _, k := range sortedKeys(c.Extra) {
		return nil, fmt.Errorf("top-level member %q cannot be merged", k)
	}
	for _, d := range c.Dependencies {
		for _, k := range sortedKeys(d.Extra) {
			return nil, fmt.Errorf("member %q of dependency %q cannot be merged", k, d.Ref)
		}
	}
	c.SerialNumber = ""
	if m := c.Metadata; m != nil && m.Component == nil && len(m.Extra) == 0 {
		c.Metadata = nil
	}
	if c.Metadata != nil {
		// Metadata is only read if the inputs differ; a document that cannot be
		// read must fail in every combination.
		if _, err := liftMetadata(c.Metadata); err != nil {
			return nil, err
		}
	}
	if r := rootOf(c); r != nil {
		if err := redact(r); err != nil {
			return nil, err
		}
	}
	if _, err := flatten(c); err != nil {
		return nil, err
	}
	for i := range c.Components {
		pushTestMark(&c.Components[i])
	}
	return c, nil
}

func sortedKeys(x Extra) []string {
	out := make([]string, 0, len(x))
	for k := range x {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// flatten moves nested components to the top level and records the nesting as
// dependencies. A root that is itself a cryptographic asset is moved there
// too, below an application of the same name. It returns the bom-refs it made
// up for components that had none.
func flatten(b *BOM) (map[string]bool, error) {
	used, made := map[string]bool{}, map[string]bool{}
	next := 0
	placeholder := func() string {
		for {
			next++
			if r := "nested:" + strconv.Itoa(next); !used[r] {
				made[r] = true
				return r
			}
		}
	}
	var root *Component
	if b.Metadata != nil {
		root = b.Metadata.Component
	}
	if root != nil {
		used[root.BOMRef] = true
	}
	// Collect all references first, so that a placeholder is never one of them.
	queue := slices.Clone(b.Components)
	if root != nil {
		queue = append(queue, *root)
	}
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		used[c.BOMRef] = true
		kids, err := nested(&c)
		if err != nil {
			return nil, err
		}
		queue = append(queue, kids...)
	}
	lift := func(c *Component) error {
		kids, err := nested(c)
		if err != nil {
			return err
		}
		delete(c.Extra, "components")
		if len(kids) == 0 {
			return nil
		}
		if c.BOMRef == "" {
			c.BOMRef = placeholder()
		}
		dep := Dependency{Ref: c.BOMRef}
		for i := range kids {
			if kids[i].BOMRef == "" {
				kids[i].BOMRef = placeholder()
			}
			dep.DependsOn = append(dep.DependsOn, kids[i].BOMRef)
		}
		b.Dependencies = append(b.Dependencies, dep)
		b.Components = append(b.Components, kids...)
		return nil
	}
	if root != nil && root.Type == TypeCryptoAsset {
		asset := *root
		if asset.BOMRef == "" {
			asset.BOMRef = placeholder()
		}
		root = &Component{Type: "application", BOMRef: placeholder(), Name: asset.Name}
		b.Metadata.Component = root
		b.Components = append(b.Components, asset)
		b.Dependencies = append(b.Dependencies, Dependency{Ref: root.BOMRef, DependsOn: []string{asset.BOMRef}})
	}
	if root != nil {
		if err := lift(root); err != nil {
			return nil, err
		}
	}
	for i := 0; i < len(b.Components); i++ { // grows while nested components are found
		c := b.Components[i]
		if err := lift(&c); err != nil {
			return nil, err
		}
		b.Components[i] = c
	}
	return made, nil
}

func nested(c *Component) ([]Component, error) {
	raw, ok := c.Extra["components"]
	if !ok {
		return nil, nil
	}
	var kids []Component
	if err := json.Unmarshal(raw, &kids); err != nil {
		return nil, fmt.Errorf("nested components of %q: %w", c.BOMRef, err)
	}
	return kids, nil
}

// pushTestMark replaces a component-level pqtrail:context=test by marks on the
// component's occurrences. A mark that covers no occurrence is removed: it
// could only be read as a statement about the occurrences of other inputs.
// Other component-level values are kept; they never lower the risk.
func pushTestMark(c *Component) {
	found := false
	for _, p := range c.Properties {
		if p.Name == PropContext {
			if p.Value != "test" {
				return
			}
			found = true
		}
	}
	if !found {
		return
	}
	c.Properties = slices.DeleteFunc(c.Properties, func(p Property) bool { return p.Name == PropContext })
	if c.Evidence == nil {
		return
	}
	occs := c.Evidence.Occurrences
	if slices.ContainsFunc(occs, marked) { // explicit marks are authoritative
		return
	}
	for i := range occs {
		occs[i].AdditionalContext = strings.TrimSpace(occs[i].AdditionalContext + " " + testMarker)
	}
}

// marked reports whether o has the test marker of internal/context.
func marked(o Occurrence) bool {
	return slices.Contains(strings.FieldsFunc(o.AdditionalContext, func(r rune) bool {
		return r == ' ' || r == ';' || r == ','
	}), testMarker)
}

func rootOf(b *BOM) *Component {
	if b.Metadata == nil {
		return nil
	}
	return b.Metadata.Component
}

// differentRoots reports whether the inputs have more than one root, or one
// that was already merged.
func differentRoots(in []*BOM) (bool, error) {
	first := ""
	for _, b := range in {
		r := rootOf(b)
		if r == nil {
			continue
		}
		if r.BOMRef == MergedRootRef {
			return true, nil
		}
		c := *r
		c.BOMRef = RootRef
		canon, err := canonical(c)
		if err != nil {
			return false, err
		}
		if first == "" {
			first = string(canon)
		} else if first != string(canon) {
			return true, nil
		}
	}
	return false, nil
}

// canonicalRefs normalizes b and gives every object of it the bom-ref it has
// in the merged document. If merged, b's root becomes a component. It returns
// b's metadata with the original root.
func canonicalRefs(b *BOM, merged bool) (*Metadata, error) {
	fixed := map[string]string{}
	var meta *Metadata
	demoted := ""
	if b.Metadata != nil {
		m := *b.Metadata
		meta = &m
	}
	if r := rootOf(b); r != nil {
		c := *r
		meta.Component = &c
		switch {
		case r.BOMRef == MergedRootRef:
			fixed[MergedRootRef] = MergedRootRef
		case merged:
			if r.BOMRef == "" {
				r.BOMRef = "\x00root" // not a valid input: JCS escapes it, nothing refers to it
			}
			demoted = r.BOMRef
			b.Components = append(b.Components, *r)
		default:
			if r.BOMRef != "" {
				fixed[r.BOMRef] = RootRef
			}
			c.BOMRef = RootRef
		}
	}
	// Decide by the input's own bom-refs which references dangle: the new ones
	// depend on whether the root was demoted.
	known := map[string]bool{}
	for r := range fixed {
		known[r] = true
	}
	for i := range b.Components {
		known[b.Components[i].BOMRef] = true
	}
	mark := func(r string) string {
		if known[r] || strings.HasPrefix(r, danglingPrefix) {
			return r
		}
		return danglingPrefix + r
	}
	for i := range b.Dependencies {
		d := &b.Dependencies[i]
		d.Ref = mark(d.Ref)
		for j := range d.DependsOn {
			d.DependsOn[j] = mark(d.DependsOn[j])
		}
		for j := range d.Provides {
			d.Provides[j] = mark(d.Provides[j])
		}
	}
	refs, err := normalize(b, contentRef, fixed)
	if err != nil {
		return nil, err
	}
	if demoted != "" {
		b.Dependencies = append(b.Dependencies, Dependency{Ref: MergedRootRef, DependsOn: []string{refs[demoted]}})
	}
	return meta, nil
}
