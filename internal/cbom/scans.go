package cbom

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
)

// Properties that Merge writes on tool components (metadata.tools.components).
const (
	// PropScanTarget is the name of the root component the tool reported on.
	// Its presence says that the tool's other pqtrail properties are the
	// metadata of that scan.
	PropScanTarget = "pqtrail:scan.target"
	// PropScanMetadataPrefix + name holds the canonical JSON of another
	// metadata member of that scan, for example timestamp.
	PropScanMetadataPrefix = "pqtrail:scan.metadata."
	// PropScanTool holds the canonical JSON of a tool that was not given as a
	// component (tools.services or the list form of CycloneDX 1.4).
	PropScanTool = "pqtrail:scan.tool"

	unnamedTool = "(unnamed tool)"
)

// Scan describes one tool that contributed to a CBOM.
type Scan struct {
	Tool, Version string
	Target        string     // name of the root component
	Imported      bool       // the tool is named by an imported CBOM, pqtrail did not run it
	Properties    []Property // the scan's metadata.properties, sorted
}

// Scans lists the tools of b with the metadata properties (coverage counters,
// skipped paths, ...) of their scans. It reads both the plain form written by
// a scanner and the form written by Merge.
func Scans(b *BOM) ([]Scan, error) {
	if b == nil || b.Metadata == nil {
		return nil, nil
	}
	c, err := clone(b)
	if err != nil {
		return nil, err
	}
	tools, err := liftMetadata(c.Metadata)
	if err != nil {
		return nil, err
	}
	if tools, err = sortTools(tools); err != nil {
		return nil, err
	}
	var out []Scan
	for _, t := range tools {
		s := Scan{Tool: t.Name, Version: t.Version, Target: t.Prop(PropScanTarget), Imported: imported(&t)}
		for _, p := range t.Properties {
			if p.Name != PropScanTarget {
				s.Properties = append(s.Properties, p)
			}
		}
		if s.Properties, err = dedupSorted(s.Properties, cmpProperty); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func imported(c *Component) bool {
	return slices.ContainsFunc(c.Properties, func(p Property) bool { return p.Name == PropSource && p.Value == "import" })
}

// sortTools sorts tools, those that pqtrail ran itself first, and removes
// duplicates.
func sortTools(tools []Component) ([]Component, error) {
	rank := func(c *Component) int {
		if imported(c) {
			return 1
		}
		return 0
	}
	return dedupSorted(tools, func(a, b Component) int {
		return cmp.Or(cmp.Compare(rank(&a), rank(&b)), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
}

// mergeMetadata merges the metadata of several BOMs except for the case of
// different roots, where the caller sets the component.
func mergeMetadata(in []*Metadata) (*Metadata, error) {
	same := true
	first := ""
	var root *Component
	for i, m := range in {
		canon, err := canonical(m)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			first = string(canon)
		}
		same = same && first == string(canon)
		if m != nil && m.Component != nil {
			root = m.Component
		}
	}
	if same {
		return in[0], nil
	}
	var tools []Component
	for _, m := range in {
		if m == nil {
			continue
		}
		t, err := liftMetadata(m)
		if err != nil {
			return nil, err
		}
		tools = append(tools, t...)
	}
	tools, err := sortTools(tools)
	if err != nil {
		return nil, err
	}
	if len(tools) == 0 {
		if root == nil {
			return nil, nil
		}
		return &Metadata{Component: root}, nil
	}
	raw, err := json.Marshal(map[string]any{"components": tools})
	if err != nil {
		return nil, err
	}
	return &Metadata{Component: root, Extra: Extra{"tools": raw}}, nil
}

// liftMetadata returns the tools of m, each with all of m's other content in
// its properties. Tools that were lifted before are returned as they are.
func liftMetadata(m *Metadata) ([]Component, error) {
	tools, err := parseTools(m.Extra["tools"])
	if err != nil {
		return nil, err
	}
	var props []Property
	if raw, ok := m.Extra["properties"]; ok {
		if err := json.Unmarshal(raw, &props); err != nil {
			return nil, fmt.Errorf("cbom: metadata.properties: %w", err)
		}
	}
	for _, k := range sortedKeys(m.Extra) {
		if k == "tools" || k == "properties" {
			continue
		}
		v, err := canonical(m.Extra[k])
		if err != nil {
			return nil, err
		}
		props = append(props, Property{Name: PropScanMetadataPrefix + k, Value: string(v)})
	}
	plain := func(c Component) bool {
		return !slices.ContainsFunc(c.Properties, func(p Property) bool { return p.Name == PropScanTarget })
	}
	if len(props) > 0 && !slices.ContainsFunc(tools, plain) {
		tools = append(tools, Component{Type: "application", Name: unnamedTool})
	}
	target := ""
	if m.Component != nil {
		target = m.Component.Name
	}
	for i := range tools {
		t := &tools[i]
		t.BOMRef = ""
		if plain(*t) {
			t.Properties = slices.Concat(t.Properties, props, []Property{{Name: PropScanTarget, Value: target}})
		}
		if t.Properties, err = dedupSorted(t.Properties, cmpProperty); err != nil {
			return nil, err
		}
	}
	return tools, nil
}

// parseTools reads all forms of metadata.tools as components.
func parseTools(raw json.RawMessage) ([]Component, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var obj struct {
		Components []Component       `json:"components"`
		Services   []json.RawMessage `json:"services"`
	}
	var out []Component
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &obj.Services); err != nil {
			return nil, fmt.Errorf("cbom: metadata.tools: %w", err)
		}
	} else if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("cbom: metadata.tools: %w", err)
	}
	out = append(out, obj.Components...)
	for _, s := range obj.Services {
		var id struct{ Name, Version string }
		if err := json.Unmarshal(s, &id); err != nil {
			return nil, fmt.Errorf("cbom: metadata.tools: %w", err)
		}
		canon, err := canonical(s)
		if err != nil {
			return nil, err
		}
		out = append(out, Component{
			Type: "application", Name: cmp.Or(id.Name, unnamedTool), Version: id.Version,
			Properties: []Property{{Name: PropScanTool, Value: string(canon)}},
		})
	}
	return out, nil
}
