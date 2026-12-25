package importer

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"pqtrail/internal/cbom"
)

// item is one component of the imported document.
type item struct {
	ptr    string
	c      cbom.Component
	parent int // index, -1 for top-level components and the root
}

type converter struct {
	rep   *Report
	items []item
	root  int            // index of metadata.component, or -1
	byRef map[string]int // foreign bom-ref -> item, ambiguous if used twice
	deps  []cbom.Dependency
}

const ambiguous = -1

func ref(i int) string { return "item:" + strconv.Itoa(i) }

func convert(in *cbom.BOM, rep *Report) (*cbom.BOM, error) {
	v := 1
	out := &cbom.BOM{BOMFormat: in.BOMFormat, SpecVersion: cbom.SpecVersion, Version: &v}
	if in.SerialNumber != "" {
		rep.drop("/serialNumber", "the result is a new document")
	}
	if in.Version != nil && *in.Version != v {
		rep.change("/version", fmt.Sprintf("%d became 1, the result is a new document", *in.Version))
	}
	for _, k := range keys(in.Extra) {
		rep.drop("/"+escape(k), "not part of a cryptographic inventory"+count(in.Extra[k]))
	}
	c := &converter{rep: rep, root: -1, byRef: map[string]int{}}
	if err := c.collect(in); err != nil {
		return nil, err
	}
	rep.Components = len(c.items)
	for i := range c.items {
		c.component(i)
	}
	if err := c.cryptoRefs(); err != nil {
		return nil, err
	}
	c.dependencies(in.Dependencies)
	for i, it := range c.items {
		it.c.BOMRef = ref(i)
		if i == c.root {
			out.Metadata = &cbom.Metadata{Component: &it.c}
			continue
		}
		out.Components = append(out.Components, it.c)
	}
	out.Dependencies = c.deps
	if err := c.metadata(in.Metadata, out); err != nil {
		return nil, err
	}
	// Merge of a single BOM: content-derived bom-refs everywhere.
	res, err := cbom.Merge(out)
	if err != nil {
		return nil, fmt.Errorf("importer: %w", err)
	}
	rep.Merged = len(c.items) - len(res.Components)
	if c.root >= 0 && c.items[c.root].c.Type != cbom.TypeCryptoAsset {
		rep.Merged--
	}
	raw, err := cbom.Marshal(res)
	if err != nil {
		return nil, fmt.Errorf("importer: %w", err)
	}
	if err := cbom.Validate(raw); err != nil {
		return nil, fmt.Errorf("importer: result is not valid: %w", err)
	}
	return res, nil
}

func keys(x cbom.Extra) []string {
	out := make([]string, 0, len(x))
	for k := range x {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// count says how many entries a dropped list had.
func count(raw json.RawMessage) string {
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d entries)", len(list))
}

// collect lists all components: the root, the top-level ones and, behind
// them, nested ones.
func (c *converter) collect(in *cbom.BOM) error {
	if in.Metadata != nil && in.Metadata.Component != nil {
		c.root = 0
		c.items = append(c.items, item{"/metadata/component", *in.Metadata.Component, -1})
	}
	for i := range in.Components {
		c.items = append(c.items, item{"/components/" + strconv.Itoa(i), in.Components[i], -1})
	}
	for i := 0; i < len(c.items); i++ {
		if len(c.items) > MaxComponents {
			return fmt.Errorf("%w: more than %d components", ErrLimit, MaxComponents)
		}
		it := &c.items[i]
		if r := it.c.BOMRef; r != "" {
			if j, ok := c.byRef[r]; ok {
				if j != ambiguous {
					c.rep.change(c.items[j].ptr+"/bom-ref", "used by more than one component; references to it are dropped")
				}
				c.byRef[r] = ambiguous
			} else {
				c.byRef[r] = i
			}
		}
		raw, ok := it.c.Extra["components"]
		if !ok {
			continue
		}
		delete(it.c.Extra, "components")
		var kids []cbom.Component
		if err := json.Unmarshal(raw, &kids); err != nil {
			return fmt.Errorf("importer: %s/components: %w", it.ptr, err)
		}
		if len(kids) == 0 {
			continue
		}
		ptr := it.ptr + "/components"
		c.rep.change(ptr, fmt.Sprintf("%d nested components moved to the top level, as dependencies of their parent", len(kids)))
		d := cbom.Dependency{Ref: ref(i)}
		for j := range kids {
			d.DependsOn = append(d.DependsOn, ref(len(c.items)))
			c.items = append(c.items, item{ptr + "/" + strconv.Itoa(j), kids[j], i})
		}
		c.deps = append(c.deps, d)
	}
	return nil
}

// Component members that are kept as they are: plain values without bom-refs,
// properties or nested components.
var keptMembers = map[string]bool{
	"group": true, "description": true, "scope": true, "purl": true, "cpe": true, "mime-type": true,
	"publisher": true, "author": true, "copyright": true, "hashes": true, "swhid": true, "omniborId": true,
	"isExternal": true, "versionRange": true, "tags": true,
}

func (c *converter) component(i int) {
	it := &c.items[i]
	x := &it.c
	crypto := x.Type == cbom.TypeCryptoAsset
	if x.Name == "" {
		x.Name = unnamed
		c.rep.change(it.ptr+"/name", "empty name became "+unnamed)
	}
	for _, k := range keys(x.Extra) {
		if !keptMembers[k] {
			detail := "member is not imported"
			if k == "pedigree" {
				detail += fmt.Sprintf("; it names %d other components", strings.Count(string(x.Extra[k]), `"type":`))
			}
			c.rep.drop(it.ptr+"/"+escape(k), detail+count(x.Extra[k]))
			delete(x.Extra, k)
		}
	}
	x.Properties = c.properties(it.ptr+"/properties", x.Properties)
	c.evidence(it.ptr+"/evidence", x)
	if x.Type != cbom.TypeFile && i != c.root || crypto {
		x.Properties = append(x.Properties, cbom.Property{Name: cbom.PropSource, Value: SourceImport})
	}
	if !crypto {
		if x.CryptoProperties != nil {
			c.rep.drop(it.ptr+"/cryptoProperties", "component is not a cryptographic asset")
			x.CryptoProperties = nil
		}
		return
	}
	c.rep.CryptoAssets++
	cp := x.CryptoProperties
	if cp == nil {
		c.rep.Unrecognized = append(c.rep.Unrecognized, Unrecognized{it.ptr, x.Name, "no cryptoProperties"})
		x.Properties = append(x.Properties, cbom.Property{Name: propUnrecognized, Value: "no cryptoProperties"})
		return
	}
	if r := cp.RelatedCryptoMaterialProperties; r != nil && r.Value != nil {
		c.rep.drop(it.ptr+"/cryptoProperties/relatedCryptoMaterialProperties/value", "key material is never stored")
	}
	switch cp.AssetType {
	case "algorithm":
		c.algorithm(it)
	case "protocol":
		c.tlsProtocol(it)
	}
}

// tlsProtocol marks a TLS protocol asset as the scanners do, so that the same
// settings from both sources are one asset. "UNRESOLVED" is how the JS/TS
// scanner names a setting it could not determine.
func (c *converter) tlsProtocol(it *item) {
	x := &it.c
	var p struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(x.CryptoProperties.Extra["protocolProperties"], &p) != nil || p.Type != "tls" {
		return
	}
	if x.Name == "UNRESOLVED" {
		reason := "protocol setting not determined"
		c.rep.Unrecognized = append(c.rep.Unrecognized, Unrecognized{it.ptr, x.Name, reason})
		x.Properties = append(x.Properties, cbom.Property{Name: propUnrecognized, Value: reason})
		return
	}
	x.Properties = append(x.Properties, cbom.Property{Name: cbom.PropResolution, Value: "resolved"})
}

// algorithm maps an algorithm to its canonical form, if that is certain.
func (c *converter) algorithm(it *item) {
	x := &it.c
	uses := cdxgenPrimitives(x.Properties)
	a, moved, err := canonicalAlgorithm(x.Name, x.CryptoProperties, uses)
	if err != nil {
		c.rep.Unrecognized = append(c.rep.Unrecognized, Unrecognized{it.ptr, x.Name, err.Error()})
		x.Properties = append(x.Properties, cbom.Property{Name: propUnrecognized, Value: err.Error()})
		return
	}
	if x.Name != a.name {
		c.rep.Renamed = append(c.rep.Renamed, Renamed{it.ptr, x.Name, a.name})
		x.Properties = append(x.Properties, cbom.Property{Name: propName, Value: x.Name})
		x.Name = a.name
	}
	if len(uses) > 1 && slices.Contains(uses, "hmac") && a.props.Primitive == "hash" {
		c.rep.change(it.ptr+"/properties", "the component is a digest and an HMAC at once ("+propCdxgenPrimitive+"); it is evaluated as the digest "+a.name)
	}
	ptr := it.ptr + "/cryptoProperties"
	for _, k := range sortedKeys(moved) {
		p := ptr + "/algorithmProperties/" + k
		if k == "oid" {
			p = ptr + "/oid"
		}
		c.rep.change(p, "not part of the canonical form, kept as property "+propPrefix+k)
		x.Properties = append(x.Properties, cbom.Property{Name: propPrefix + k, Value: moved[k]})
	}
	if old := x.CryptoProperties.AlgorithmProperties; old == nil || !sameProps(old, &a.props) {
		c.rep.change(ptr+"/algorithmProperties", "replaced by the canonical properties of "+a.name)
	}
	x.CryptoProperties = &cbom.CryptoProperties{AssetType: "algorithm", AlgorithmProperties: &a.props}
	x.Properties = append(x.Properties, cbom.Property{Name: cbom.PropResolution, Value: "resolved"})
	if a.keySize != "" {
		x.Properties = append(x.Properties, cbom.Property{Name: cbom.PropKeySize, Value: a.keySize})
	}
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sameProps(a, b *cbom.AlgorithmProperties) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(x) == string(y)
}

// reserved reports whether a property name is, or could be mistaken for, one
// of pqtrail's own.
func reserved(name string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(name)), "pqtrail")
}

// properties renames foreign properties in pqtrail's namespace, so that a
// forged pqtrail:resolution or pqtrail:source has no effect.
func (c *converter) properties(ptr string, in []cbom.Property) []cbom.Property {
	out := make([]cbom.Property, 0, len(in)+4)
	for i, p := range in {
		switch {
		case reserved(p.Name):
			c.rep.change(ptr+"/"+strconv.Itoa(i)+"/name", fmt.Sprintf("%q is reserved for pqtrail, renamed with prefix %q", p.Name, foreignPrefix))
			p.Name = foreignPrefix + p.Name
		case p.Name == "":
			c.rep.change(ptr+"/"+strconv.Itoa(i)+"/name", "empty name became "+unnamed)
			p.Name = unnamed
		}
		out = append(out, p)
	}
	return out
}

const sourceToken = cbom.PropSource + "=" + SourceImport

func (c *converter) evidence(ptr string, x *cbom.Component) {
	if x.Evidence == nil {
		return
	}
	for _, k := range keys(x.Evidence.Extra) {
		c.rep.drop(ptr+"/"+escape(k), "only occurrences are imported"+count(x.Evidence.Extra[k]))
	}
	occs := x.Evidence.Occurrences
	if len(occs) == 0 {
		x.Evidence = nil
		return
	}
	for i := range occs {
		o := &occs[i]
		p := ptr + "/occurrences/" + strconv.Itoa(i)
		if o.BOMRef != "" {
			c.rep.drop(p+"/bom-ref", "foreign bom-refs are not kept")
			o.BOMRef = ""
		}
		if o.Location == "" {
			c.rep.change(p+"/location", "empty location became "+cbom.LocationNotReported)
			o.Location = cbom.LocationNotReported
		}
		// The context carries pqtrail's per-occurrence marks (test code).
		if s := defuse(o.AdditionalContext); s != o.AdditionalContext {
			c.rep.change(p+"/additionalContext", fmt.Sprintf("%q is reserved for pqtrail, renamed with prefix %q", "pqtrail:", foreignPrefix))
			o.AdditionalContext = s
		}
		// Locations of an import are not relative to the scanned repository.
		o.AdditionalContext = strings.TrimSpace(o.AdditionalContext + " " + sourceToken)
	}
	x.Evidence = &cbom.Evidence{Occurrences: occs}
}

// defuse puts foreignPrefix before every "pqtrail:" in s, in any case.
func defuse(s string) string {
	const ns = "pqtrail:"
	var b strings.Builder
	last := 0
	for i := 0; i+len(ns) <= len(s); i++ {
		if strings.EqualFold(s[i:i+len(ns)], ns) && !strings.HasSuffix(s[:i], foreignPrefix) {
			b.WriteString(s[last:i])
			b.WriteString(foreignPrefix)
			last = i
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

// cryptoRefs points references inside cryptoProperties at the new bom-refs.
// References to nothing, to the root or to an ambiguous bom-ref are dropped:
// kept, they could name an asset of another source after a merge. References
// that form a cycle cannot be part of a content-derived identity and become
// dependencies.
func (c *converter) cryptoRefs() error {
	edges := make([][]int, len(c.items))
	visit := func(i int, fn func(ptr, r string) (string, bool, error)) error {
		x := &c.items[i].c
		if x.Type != cbom.TypeCryptoAsset {
			return nil
		}
		if err := cbom.RewriteCryptoRefs(x.CryptoProperties, fn); err != nil {
			return fmt.Errorf("importer: %s: %w", c.items[i].ptr, err)
		}
		return nil
	}
	for i := range c.items {
		err := visit(i, func(ptr, r string) (string, bool, error) {
			j, ok := c.byRef[r]
			if !ok || j == ambiguous || j == c.root && c.items[j].c.Type != cbom.TypeCryptoAsset {
				c.rep.drop(c.items[i].ptr+"/cryptoProperties"+ptr, fmt.Sprintf("reference %.200q does not name exactly one component", r))
				return "", false, nil
			}
			edges[i] = append(edges[i], j)
			return ref(j), true, nil
		})
		if err != nil {
			return err
		}
	}
	group := components(edges)
	for i := range c.items {
		cyclic := map[int]bool{}
		for _, j := range edges[i] {
			if group[i] == group[j] {
				cyclic[j] = true
			}
		}
		if len(cyclic) == 0 {
			continue
		}
		d := cbom.Dependency{Ref: ref(i)}
		err := visit(i, func(ptr, r string) (string, bool, error) {
			j, err := strconv.Atoi(strings.TrimPrefix(r, "item:"))
			if err != nil || !cyclic[j] {
				return r, true, nil
			}
			c.rep.change(c.items[i].ptr+"/cryptoProperties"+ptr, "reference is part of a cycle and was moved to dependencies")
			d.DependsOn = append(d.DependsOn, r)
			return "", false, nil
		})
		if err != nil {
			return err
		}
		c.deps = append(c.deps, d)
	}
	return nil
}

// components returns the strongly connected component of every node (Tarjan,
// iterative). Nodes of one cycle share a number.
func components(edges [][]int) []int {
	n := len(edges)
	index, low, group := make([]int, n), make([]int, n), make([]int, n)
	onStack := make([]bool, n)
	var stack []int
	next, groups := 0, 0
	type frame struct{ node, edge int }
	for s := range n {
		if index[s] != 0 {
			continue
		}
		work := []frame{{s, 0}}
		for len(work) > 0 {
			f := &work[len(work)-1]
			v := f.node
			if f.edge == 0 {
				next++
				index[v], low[v] = next, next
				stack = append(stack, v)
				onStack[v] = true
			}
			if f.edge < len(edges[v]) {
				w := edges[v][f.edge]
				f.edge++
				if index[w] == 0 {
					work = append(work, frame{w, 0})
				} else if onStack[w] {
					low[v] = min(low[v], index[w])
				}
				continue
			}
			if low[v] == index[v] {
				groups++
				for {
					w := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					onStack[w] = false
					group[w] = groups
					if w == v {
						break
					}
				}
			}
			work = work[:len(work)-1]
			if len(work) > 0 {
				p := work[len(work)-1].node
				low[p] = min(low[p], low[v])
			}
		}
	}
	return group
}

func (c *converter) dependencies(in []cbom.Dependency) {
	resolve := func(ptr, r string) (string, bool) {
		j, ok := c.byRef[r]
		if !ok || j == ambiguous {
			c.rep.drop(ptr, fmt.Sprintf("reference %.200q does not name exactly one component", r))
			return "", false
		}
		return ref(j), true
	}
	list := func(ptr string, refs []string) []string {
		var out []string
		for i, r := range refs {
			if n, ok := resolve(ptr+"/"+strconv.Itoa(i), r); ok {
				out = append(out, n)
			}
		}
		return out
	}
	for i, d := range in {
		ptr := "/dependencies/" + strconv.Itoa(i)
		r, ok := resolve(ptr+"/ref", d.Ref)
		if !ok {
			if n := len(d.DependsOn) + len(d.Provides); n > 0 {
				c.rep.drop(ptr, fmt.Sprintf("%d dependencies of that reference", n))
			}
			continue
		}
		c.deps = append(c.deps, cbom.Dependency{Ref: r, DependsOn: list(ptr+"/dependsOn", d.DependsOn), Provides: list(ptr+"/provides", d.Provides)})
	}
}

// metadata keeps tools, timestamp and properties and adds the import's own
// properties.
func (c *converter) metadata(in *cbom.Metadata, out *cbom.BOM) error {
	if in == nil {
		in = &cbom.Metadata{}
	}
	var props []cbom.Property
	extra := cbom.Extra{}
	var tools []cbom.Component
	for _, k := range keys(in.Extra) {
		raw, ptr := in.Extra[k], "/metadata/"+escape(k)
		switch k {
		case "timestamp":
			extra[k] = raw
		case "properties":
			var p []cbom.Property
			if err := json.Unmarshal(raw, &p); err != nil {
				return fmt.Errorf("importer: %s: %w", ptr, err)
			}
			props = c.properties(ptr, p)
		case "tools":
			var err error
			if tools, err = c.tools(ptr, raw); err != nil {
				return fmt.Errorf("importer: %s: %w", ptr, err)
			}
		default:
			c.rep.drop(ptr, "member is not imported"+count(raw))
		}
	}
	if len(tools) == 0 {
		tools = []cbom.Component{{Type: "application", Name: "(tool not named)"}}
		c.rep.change("/metadata/tools", "the document names no tool")
	}
	for i := range tools {
		t := &tools[i]
		c.rep.Tools = append(c.rep.Tools, Tool{t.Name, t.Version, publisher(t)})
		t.Properties = append(t.Properties, cbom.Property{Name: cbom.PropSource, Value: SourceImport})
	}
	add := func(name, value string) { props = append(props, cbom.Property{Name: name, Value: value}) }
	add(propFile, c.rep.Source)
	add(propSHA256, c.rep.SHA256)
	add(propSpecVersion, c.rep.SpecVersion)
	for name, n := range map[string]int{
		"components": c.rep.Components, "cryptoAssets": c.rep.CryptoAssets, "renamed": len(c.rep.Renamed),
		"unrecognized": len(c.rep.Unrecognized), "dropped": len(c.rep.Dropped), "changed": len(c.rep.Changed),
	} {
		add(propPrefix+name, strconv.Itoa(n))
	}
	for _, u := range c.rep.Unrecognized[:min(maxSample, len(c.rep.Unrecognized))] {
		add(propPrefix+"unrecognized.path", u.Pointer)
	}
	for _, d := range c.rep.Dropped[:min(maxSample, len(c.rep.Dropped))] {
		add(propPrefix+"dropped.path", d.Pointer)
	}
	slices.SortFunc(props, func(a, b cbom.Property) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Value, b.Value))
	})
	slices.SortStableFunc(tools, func(a, b cbom.Component) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	var err error
	if extra["tools"], err = json.Marshal(map[string]any{"components": tools}); err != nil {
		return fmt.Errorf("importer: %w", err)
	}
	if extra["properties"], err = json.Marshal(props); err != nil {
		return fmt.Errorf("importer: %w", err)
	}
	if out.Metadata == nil {
		out.Metadata = &cbom.Metadata{}
	}
	out.Metadata.Extra = extra
	return nil
}

func publisher(c *cbom.Component) string {
	var s string
	if json.Unmarshal(c.Extra["publisher"], &s) != nil {
		return ""
	}
	return s
}

// tools reads all forms of metadata.tools as components.
func (c *converter) tools(ptr string, raw json.RawMessage) ([]cbom.Component, error) {
	var obj struct {
		Components []cbom.Component  `json:"components"`
		Services   []json.RawMessage `json:"services"`
	}
	if strings.HasPrefix(string(raw), "[") {
		if err := json.Unmarshal(raw, &obj.Services); err != nil {
			return nil, err
		}
	} else {
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, err
		}
	}
	var out []cbom.Component
	var at []string
	for i := range obj.Components {
		t := obj.Components[i]
		p := ptr + "/components/" + strconv.Itoa(i)
		n := cbom.Component{Type: t.Type, Name: t.Name, Version: t.Version, Properties: c.properties(p+"/properties", t.Properties), Extra: cbom.Extra{}}
		if n.Type == cbom.TypeCryptoAsset {
			c.rep.change(p+"/type", "a tool is no cryptographic asset, became application")
			n.Type = "application"
		}
		for _, k := range keys(t.Extra) {
			if keptMembers[k] {
				n.Extra[k] = t.Extra[k]
			} else {
				c.rep.drop(p+"/"+escape(k), "member of a tool is not imported"+count(t.Extra[k]))
			}
		}
		if t.CryptoProperties != nil {
			c.rep.drop(p+"/cryptoProperties", "member of a tool is not imported")
		}
		if t.Evidence != nil {
			c.rep.drop(p+"/evidence", "member of a tool is not imported")
		}
		out = append(out, n)
		at = append(at, p)
	}
	base := ptr
	if len(raw) > 0 && raw[0] != '[' {
		base += "/services"
	}
	for i, s := range obj.Services {
		p := base + "/" + strconv.Itoa(i)
		var m cbom.Extra
		if err := json.Unmarshal(s, &m); err != nil {
			return nil, err
		}
		var t struct {
			Name, Version, Vendor string
			Provider              struct{ Name string }
		}
		if err := json.Unmarshal(s, &t); err != nil {
			return nil, err
		}
		n := cbom.Component{Type: "application", Name: t.Name, Version: t.Version}
		if v := cmp.Or(t.Provider.Name, t.Vendor); v != "" {
			raw, err := json.Marshal(v)
			if err != nil {
				return nil, err
			}
			n.Extra = cbom.Extra{"publisher": raw}
		}
		c.rep.change(p, "tool rewritten as a component; provider or vendor became publisher")
		for _, k := range keys(m) {
			switch k {
			case "name", "version", "vendor", "provider", "bom-ref":
			default:
				c.rep.drop(p+"/"+escape(k), "member of a tool is not imported"+count(m[k]))
			}
		}
		out = append(out, n)
		at = append(at, p)
	}
	for i := range out {
		if out[i].Name == "" {
			out[i].Name = unnamed
			c.rep.change(ptr, "tool without a name became "+unnamed)
		}
	}
	return c.mergeIdenticalTools(out, at)
}

// mergeIdenticalTools keeps the earlier tool when two are the same after
// unimported members are removed. metadata.tools.components has uniqueItems,
// so leaving both would make the result invalid.
func (c *converter) mergeIdenticalTools(tools []cbom.Component, ptrs []string) ([]cbom.Component, error) {
	if len(tools) < 2 {
		return tools, nil
	}
	seen := make(map[string]struct{}, len(tools))
	out := make([]cbom.Component, 0, len(tools))
	for i, tool := range tools {
		raw, err := json.Marshal(tool)
		if err != nil {
			return nil, err
		}
		key := string(raw)
		if _, ok := seen[key]; ok {
			c.rep.change(ptrs[i], "merged into the earlier identical tool")
			continue
		}
		seen[key] = struct{}{}
		out = append(out, tool)
	}
	return out, nil
}
