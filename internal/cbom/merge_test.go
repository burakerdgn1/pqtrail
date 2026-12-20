package cbom

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// gen builds random BOMs from small alphabets, so that inputs overlap, share
// bom-refs for different objects and disagree about the same asset.
type gen struct{ r *rand.Rand }

func (g gen) pick(s ...string) string { return s[g.r.IntN(len(s))] }
func (g gen) chance(percent int) bool { return g.r.IntN(100) < percent }

func (g gen) props(names ...string) []Property {
	var out []Property
	for _, n := range names {
		for len(out) < 8 && g.chance(40) {
			out = append(out, Property{Name: n, Value: g.pick("a", "b", "1024", "2048")})
		}
	}
	return out
}

func (g gen) occurrences() *Evidence {
	if g.chance(25) {
		return nil
	}
	e := &Evidence{}
	for range g.r.IntN(4) {
		l := g.r.IntN(3)
		e.Occurrences = append(e.Occurrences, Occurrence{
			Location: g.pick("a.ts", "b.ts", "test/a.ts"), Line: &l,
			AdditionalContext: g.pick("", "x", "x pqtrail:context=test", "pqtrail:context=test"),
		})
	}
	if g.chance(20) {
		e.Extra = Extra{"copyright": json.RawMessage(g.pick(`[{"text":"A"}]`, `[{"text":"B"}]`))}
	}
	return e
}

func (g gen) component(refs []string, i int) Component {
	c := Component{BOMRef: refs[i], Evidence: g.occurrences(), Version: g.pick("", "", "1", "2")}
	if g.chance(30) {
		c.Extra = Extra{"description": json.RawMessage(g.pick(`"x"`, `"y"`, `"z"`))}
	}
	switch g.r.IntN(6) {
	case 0:
		c.Type, c.Name = TypeFile, g.pick("a.ts", "b.ts")
	case 1:
		c.Type, c.Name = "library", g.pick("libA", "libB")
	case 2: // an asset that refers to the component before it, or to nothing
		c.Type, c.Name = TypeCryptoAsset, "X.509"
		ref := "gone"
		if i > 0 {
			ref = refs[i-1]
		}
		c.CryptoProperties = &CryptoProperties{AssetType: "certificate", Extra: Extra{
			"certificateProperties": json.RawMessage(fmt.Sprintf(`{"signatureAlgorithmRef":%q}`, ref)),
		}}
	default:
		c.Type, c.Name = TypeCryptoAsset, g.pick("RSA", "MD5")
		c.CryptoProperties = &CryptoProperties{AssetType: "algorithm", AlgorithmProperties: &AlgorithmProperties{Primitive: g.pick("pke", "hash")}}
	}
	if c.Type == TypeCryptoAsset {
		c.Properties = g.props(PropSource, PropKeySize)
		if g.chance(80) {
			c.Properties = append(c.Properties, Property{Name: PropResolution, Value: g.pick("resolved", "resolved", "unresolved")})
		}
		if g.chance(20) {
			c.Properties = append(c.Properties, Property{Name: PropContext, Value: g.pick("test", "test", "production")})
		}
	}
	if g.chance(10) {
		c.Extra = Extra{"components": json.RawMessage(`[{"type":"library","name":"inner"},{"type":"cryptographic-asset","name":"MD5","cryptoProperties":{"assetType":"algorithm"}}]`)}
	}
	return c
}

func (g gen) bom() *BOM {
	v := 1 + g.r.IntN(2)
	b := &BOM{BOMFormat: "CycloneDX", SpecVersion: SpecVersion, Version: &v}
	n := g.r.IntN(7)
	refs := make([]string, n)
	for i := range refs {
		refs[i] = fmt.Sprintf("r%d", i) // the same refs in every BOM
	}
	for i := range n {
		b.Components = append(b.Components, g.component(refs, i))
	}
	all := append([]string{"root", "gone", "app:root", "app:merged"}, refs...)
	for range g.r.IntN(5) {
		b.Dependencies = append(b.Dependencies, Dependency{Ref: g.pick(all...), DependsOn: []string{g.pick(all...)}, Provides: []string{g.pick(all...)}})
	}
	if g.chance(85) {
		m := &Metadata{Extra: Extra{}}
		if g.chance(85) {
			m.Component = &Component{Type: "application", BOMRef: "root", Name: g.pick("demo", "demo", "other")}
			if g.chance(10) {
				m.Component.Type = TypeCryptoAsset
			}
		}
		switch g.r.IntN(4) {
		case 0, 1:
			m.Extra["tools"] = json.RawMessage(fmt.Sprintf(`{"components":[{"type":"application","name":%q,"version":"1"}]}`, g.pick("t1", "t2")))
		case 2:
			m.Extra["tools"] = json.RawMessage(`{"services":[{"name":"svc","provider":{"name":"P"}}]}`)
		}
		if g.chance(60) {
			raw, _ := json.Marshal([]Property{{Name: "pqtrail:skipped", Value: g.pick("0", "1", "2")}})
			m.Extra["properties"] = raw
		}
		if g.chance(20) {
			m.Extra["timestamp"] = json.RawMessage(g.pick(`"2026-12-15T00:00:00Z"`, `"2026-12-16T00:00:00Z"`))
		}
		b.Metadata = m
	}
	return b
}

func mustMerge(t testing.TB, in ...*BOM) *BOM {
	t.Helper()
	m, err := Merge(in...)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	return m
}

func text(t testing.TB, b *BOM) string {
	t.Helper()
	raw, err := Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestMergeProperties(t *testing.T) {
	const shards, rounds = 8, 30
	for shard := range uint64(shards) {
		t.Run(fmt.Sprint(shard), func(t *testing.T) {
			t.Parallel()
			for seed := shard * rounds; seed < (shard+1)*rounds; seed++ {
				g := gen{rand.New(rand.NewPCG(seed, 7))}
				a, b, c := g.bom(), g.bom(), g.bom()
				checkMergeLaws(t, a, b, c)
				if t.Failed() {
					t.Fatalf("seed %d\na %s\nb %s\nc %s", seed, text(t, a), text(t, b), text(t, c))
				}
			}
		})
	}
}

// checkMergeLaws checks commutativity, associativity, idempotence and that
// nothing that raises the risk is lost.
func checkMergeLaws(t *testing.T, a, b, c *BOM) {
	t.Helper()
	before := text(t, a) + text(t, b) + text(t, c)
	all := mustMerge(t, a, b, c)
	want := text(t, all)
	for name, got := range map[string]*BOM{
		"permuted":       mustMerge(t, c, a, b),
		"reversed":       mustMerge(t, c, b, a),
		"left grouped":   mustMerge(t, mustMerge(t, a, b), c),
		"right grouped":  mustMerge(t, a, mustMerge(t, b, c)),
		"outer grouped":  mustMerge(t, mustMerge(t, c, a), b),
		"repeated":       mustMerge(t, a, b, b, c, a),
		"merged again":   mustMerge(t, all),
		"merged with a":  mustMerge(t, all, a),
		"merged with ab": mustMerge(t, mustMerge(t, b, a), all),
	} {
		if g := text(t, got); g != want {
			t.Errorf("%s differs:\n got %s\nwant %s", name, g, want)
		}
	}
	norm := mustParse(t, []byte(want))
	if err := Normalize(norm); err != nil {
		t.Fatalf("Normalize of merged BOM: %v", err)
	}
	if g := text(t, norm); g != want {
		t.Errorf("Normalize changes a merged BOM:\n got %s\nwant %s", g, want)
	}
	if text(t, a)+text(t, b)+text(t, c) != before {
		t.Error("Merge modified its inputs")
	}
	checkNothingLost(t, all, a, b, c)
	checkRefs(t, all)
}

func checkNothingLost(t *testing.T, all *BOM, in ...*BOM) {
	t.Helper()
	byRef := map[string]*Component{}
	for i := range all.Components {
		byRef[all.Components[i].BOMRef] = &all.Components[i]
	}
	for _, b := range in {
		single := mustMerge(t, b) // flat, content refs
		for i := range single.Components {
			c := &single.Components[i]
			m := byRef[c.BOMRef]
			if m == nil {
				t.Errorf("component %s %q lost", c.BOMRef, c.Name)
				continue
			}
			if resolution(c) != resolution(m) {
				t.Errorf("%s: resolution %q became %q", c.BOMRef, resolution(c), resolution(m))
			}
			for _, p := range c.Properties {
				if !slices.ContainsFunc(m.Properties, func(q Property) bool { return q.Name == p.Name && q.Value == p.Value }) {
					t.Errorf("%s: property %v lost", c.BOMRef, p)
				}
			}
			var occs []Occurrence
			if c.Evidence != nil {
				occs = c.Evidence.Occurrences
			}
			for _, o := range occs {
				if m.Evidence == nil || !slices.ContainsFunc(m.Evidence.Occurrences, func(q Occurrence) bool {
					return q.Location == o.Location && optInt(q.Line) == optInt(o.Line) && q.AdditionalContext == o.AdditionalContext
				}) {
					t.Errorf("%s: occurrence %+v lost or changed", c.BOMRef, o)
				}
			}
			// A use without a location must not vanish behind test code.
			if c.Type == TypeCryptoAsset && len(occs) == 0 && m.Evidence != nil && len(m.Evidence.Occurrences) > 0 &&
				!slices.ContainsFunc(m.Evidence.Occurrences, func(o Occurrence) bool { return !marked(o) }) {
				t.Errorf("%s: report without location hidden by test marks", c.BOMRef)
			}
			for k, v := range map[string]string{"version": c.Version, "description": string(c.Extra["description"])} {
				if v == "" {
					continue
				}
				if k == "version" {
					v = `"` + v + `"`
				}
				kept := string(m.Extra[k]) == v || k == "version" && `"`+m.Version+`"` == v
				if !kept && !slices.ContainsFunc(m.Properties, func(p Property) bool { return p.Name == PropConflictPrefix+k && p.Value == v }) {
					t.Errorf("%s: %s %s lost silently", c.BOMRef, k, v)
				}
			}
		}
		// Every scan survives with its own numbers.
		one, err := Scans(b)
		if err != nil {
			t.Fatal(err)
		}
		have, err := Scans(all)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range one {
			want, _ := json.Marshal(s)
			if !slices.ContainsFunc(have, func(h Scan) bool { g, _ := json.Marshal(h); return string(g) == string(want) }) {
				t.Errorf("scan %s is not attributable in %+v", want, have)
			}
		}
	}
}

// checkRefs checks that bom-refs are unique and dependencies resolve.
func checkRefs(t *testing.T, b *BOM) {
	t.Helper()
	known := map[string]bool{}
	if r := rootOf(b); r != nil {
		known[r.BOMRef] = true
	}
	for _, c := range b.Components {
		if known[c.BOMRef] || c.BOMRef == "" {
			t.Errorf("bom-ref %q is not unique", c.BOMRef)
		}
		known[c.BOMRef] = true
	}
	for _, d := range b.Dependencies {
		for _, r := range slices.Concat([]string{d.Ref}, d.DependsOn, d.Provides) {
			if !known[r] && !strings.HasPrefix(r, danglingPrefix) {
				t.Errorf("dependency on %q does not resolve", r)
			}
		}
	}
}

func bomOf(t testing.TB, rest string) *BOM {
	t.Helper()
	return mustParse(t, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","version":1`+rest+`}`))
}

const rsaAlg = `"type":"cryptographic-asset","name":"RSA-1024","cryptoProperties":{"assetType":"algorithm"}`

func TestMergeUnionsSources(t *testing.T) {
	a := bomOf(t, `,"components":[{"bom-ref":"1",`+rsaAlg+`,"properties":[{"name":"pqtrail:source","value":"jsts"}],"evidence":{"occurrences":[{"location":"a.ts","line":1}]}}]`)
	b := bomOf(t, `,"components":[{"bom-ref":"x",`+rsaAlg+`,"properties":[{"name":"pqtrail:source","value":"import"}],"evidence":{"occurrences":[{"location":"B.java","line":2}]}}]`)
	m := mustMerge(t, a, b)
	if len(m.Components) != 1 {
		t.Fatalf("want one asset, got %s", text(t, m))
	}
	c := m.Components[0]
	if len(c.Evidence.Occurrences) != 2 || len(c.Properties) != 2 || c.Properties[0].Value != "import" || c.Properties[1].Value != "jsts" {
		t.Fatalf("union wrong: %s", text(t, m))
	}
	if c.BOMRef != mustMerge(t, a).Components[0].BOMRef {
		t.Fatal("source is part of the identity")
	}
}

// One source's test-code statement must not reach another source's uses.
func TestMergeTestMarkStaysPerOccurrence(t *testing.T) {
	test := bomOf(t, `,"components":[{`+rsaAlg+`,"properties":[{"name":"pqtrail:context","value":"test"}],"evidence":{"occurrences":[{"location":"t.ts","line":1}]}}]`)
	prod := bomOf(t, `,"components":[{`+rsaAlg+`,"evidence":{"occurrences":[{"location":"p.ts","line":1}]}}]`)
	bare := bomOf(t, `,"components":[{`+rsaAlg+`}]`)
	bareTest := bomOf(t, `,"components":[{`+rsaAlg+`,"properties":[{"name":"pqtrail:context","value":"test"}]}]`)

	c := mustMerge(t, test, prod).Components[0]
	if len(c.Properties) != 0 || len(c.Evidence.Occurrences) != 2 {
		t.Fatalf("got %+v", c)
	}
	for _, o := range c.Evidence.Occurrences {
		if marked(o) != (o.Location == "t.ts") {
			t.Errorf("occurrence %+v: wrong mark", o)
		}
	}
	for _, b := range []*BOM{bare, bareTest} {
		occs := mustMerge(t, test, b).Components[0].Evidence.Occurrences
		if len(occs) != 2 || occs[0].Location != LocationNotReported || marked(occs[0]) {
			t.Errorf("report without location is hidden: %+v", occs)
		}
	}
	if c := mustMerge(t, bareTest, prod).Components[0]; c.Prop(PropContext) != "" {
		t.Error("component-level test mark of one source covers another source")
	}
}

func TestMergeKeepsResolvedAndUnresolvedApart(t *testing.T) {
	r := bomOf(t, `,"components":[{`+rsaAlg+`,"properties":[{"name":"pqtrail:resolution","value":"resolved"}]}]`)
	u := bomOf(t, `,"components":[{`+rsaAlg+`,"properties":[{"name":"pqtrail:resolution","value":"unresolved"}]}]`)
	if m := mustMerge(t, r, u); len(m.Components) != 2 {
		t.Fatalf("got %s", text(t, m))
	}
}

func TestMergeRecordsConflicts(t *testing.T) {
	file := func(hash string) *BOM {
		return bomOf(t, `,"components":[{"type":"file","name":"a.ts","hashes":[{"alg":"SHA-256","content":"`+strings.Repeat(hash, 64)+`"}]}]`)
	}
	m := mustMerge(t, file("b"), file("a"))
	if len(m.Components) != 1 {
		t.Fatalf("got %s", text(t, m))
	}
	n := 0
	for _, p := range m.Components[0].Properties {
		if p.Name == PropConflictPrefix+"hashes" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("conflict not recorded: %s", text(t, m))
	}
	if err := Validate([]byte(text(t, m))); err != nil {
		t.Fatal(err)
	}
}

// Conflict properties that Merge did not write must not break a merge or
// inject members.
func TestMergeForgedConflictProperties(t *testing.T) {
	a := bomOf(t, `,"components":[{`+rsaAlg+`,"properties":[{"name":"pqtrail:merge.conflict.version","value":"1"},
	 {"name":"pqtrail:merge.conflict.components","value":"[{}]"},{"name":"pqtrail:merge.conflict.evidence.occurrences","value":"7"},
	 {"name":"pqtrail:merge.conflict.name","value":"\"x\""},{"name":"pqtrail:merge.conflict.x","value":"{\"a\":1,\"a\":2}"}]}]`)
	b := bomOf(t, `,"components":[{`+rsaAlg+`,"version":"2"}]`)
	checkMergeLaws(t, a, b, a)
	c := mustMerge(t, a, b).Components[0]
	if c.Version != "2" || c.Name != "RSA-1024" || len(c.Extra) != 0 || c.Evidence != nil {
		t.Errorf("forged values used: %+v", c)
	}
}

func TestMergeScansStayAttributable(t *testing.T) {
	scan := func(tool, root, skipped string) *BOM {
		return bomOf(t, `,"metadata":{"timestamp":"2026-12-15T00:00:00Z","tools":{"components":[{"type":"application","name":"`+tool+`","version":"1"}]},
			"component":{"type":"application","bom-ref":"app:root","name":"`+root+`"},
			"properties":[{"name":"pqtrail:image.skipped","value":"`+skipped+`"}]},
			"components":[{"type":"file","bom-ref":"f","name":"`+root+`.ts"}],
			"dependencies":[{"ref":"app:root","dependsOn":["f"]}]`)
	}
	a, b := scan("image", "one", "3"), scan("image", "two", "5")
	m := mustMerge(t, a, b)
	if err := Validate([]byte(text(t, m))); err != nil {
		t.Fatal(err)
	}
	scans, err := Scans(m)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range scans {
		for _, p := range s.Properties {
			if p.Name == "pqtrail:image.skipped" {
				got[s.Target] += p.Value
			}
		}
	}
	if len(scans) != 2 || got["one"] != "3" || got["two"] != "5" {
		t.Fatalf("scans: %+v", scans)
	}
	// Both roots survive and each still owns its file.
	deps := map[string][]string{}
	for _, d := range m.Dependencies {
		deps[d.Ref] = d.DependsOn
	}
	if m.Metadata.Component.BOMRef != MergedRootRef || len(deps[MergedRootRef]) != 2 {
		t.Fatalf("roots: %s", text(t, m))
	}
	for _, c := range m.Components {
		if c.Type == "application" && !slices.Equal(deps[c.BOMRef], []string{"file:" + c.Name + ".ts"}) {
			t.Errorf("root %s depends on %v", c.Name, deps[c.BOMRef])
		}
	}
	// One input: metadata is untouched.
	if s := string(mustMerge(t, a, a).Metadata.Extra["properties"]); !strings.Contains(s, `"3"`) {
		t.Errorf("metadata of identical inputs changed: %s", s)
	}
}

func TestMergeRejects(t *testing.T) {
	ok := bomOf(t, "")
	for name, b := range map[string]*BOM{
		"nil":          nil,
		"old spec":     mustParse(t, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`)),
		"services":     bomOf(t, `,"services":[{"name":"s"}]`),
		"ref reused":   bomOf(t, `,"components":[{"type":"library","bom-ref":"x","name":"a"},{"type":"library","bom-ref":"x","name":"b"}]`),
		"root reused":  bomOf(t, `,"metadata":{"component":{"type":"application","bom-ref":"x","name":"r"}},"components":[{"type":"library","bom-ref":"x","name":"b"}]`),
		"bad nesting":  bomOf(t, `,"components":[{"type":"library","name":"a","components":{"x":1}}]`),
		"ref cycle":    bomOf(t, `,"components":[{"type":"cryptographic-asset","bom-ref":"k","name":"k","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"algorithmRef":"k"}}}]`),
		"bad props":    bomOf(t, `,"metadata":{"properties":[{"name":7}]}`),
		"bad tools":    bomOf(t, `,"metadata":{"tools":{"components":7}}`),
		"dep. members": bomOf(t, `,"dependencies":[{"ref":"a","x":1}]`),
	} {
		if _, err := Merge(ok, b); err == nil {
			t.Errorf("%s: want error", name)
		}
		if _, err := Merge(b, ok); err == nil {
			t.Errorf("%s: want error in other order", name)
		}
	}
}

func TestNormalizeRewritesCryptoRefs(t *testing.T) {
	doc := func(alg, cert string) *BOM {
		return bomOf(t, `,"components":[
		{"type":"cryptographic-asset","bom-ref":"`+cert+`","name":"c","cryptoProperties":{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"`+alg+`",
		 "relatedCryptographicAssets":[{"type":"x","ref":"`+alg+`"}],"subjectName":"`+alg+`"}}},
		{"type":"cryptographic-asset","bom-ref":"p`+cert+`","name":"p","cryptoProperties":{"assetType":"protocol","protocolProperties":{"cipherSuites":[{"name":"n","algorithms":["`+alg+`"]}],
		 "cryptoRefArray":["`+alg+`"],"ikev2TransformTypes":{"encr":[{"name":"e","algorithm":"`+alg+`"}],"ke":["`+alg+`"]}}}},
		{"type":"cryptographic-asset","bom-ref":"`+alg+`","name":"RSA","cryptoProperties":{"assetType":"algorithm"}}]`)
	}
	a := doc("alg1", "cert1")
	if err := Normalize(a); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(text(t, a), "alg1"); n != 1 { // only subjectName
		t.Fatalf("stale references: %s", text(t, a))
	}
	if err := Validate([]byte(text(t, a))); err != nil {
		t.Fatal(err)
	}
	// The same content under other refs is the same asset, apart from subjectName.
	b := doc("alg1", "zzz")
	if err := Normalize(b); err != nil {
		t.Fatal(err)
	}
	if text(t, a) != text(t, b) {
		t.Fatalf("identity depends on input refs:\n%s\n%s", text(t, a), text(t, b))
	}
}

func TestNormalizeDeepReferenceChain(t *testing.T) {
	const n = 20000
	b := &BOM{}
	for i := range n {
		b.Components = append(b.Components, Component{Type: TypeCryptoAsset, BOMRef: fmt.Sprint(i), Name: "k",
			CryptoProperties: &CryptoProperties{AssetType: "related-crypto-material", RelatedCryptoMaterialProperties: &RelatedCryptoMaterialProperties{
				Extra: Extra{"algorithmRef": json.RawMessage(fmt.Sprintf(`"%d"`, i+1))}}}})
	}
	if err := Normalize(b); err != nil {
		t.Fatal(err)
	}
	if len(b.Components) != n {
		t.Fatalf("%d components", len(b.Components))
	}
}

func TestRefChanges(t *testing.T) {
	earlier := bomOf(t, `,"components":[
		{"type":"cryptographic-asset","bom-ref":"old","name":"MD5","cryptoProperties":{"assetType":"algorithm"}},
		{"type":"library","bom-ref":"lib","name":"l"},
		{"type":"file","bom-ref":"file:a","name":"a"}]`)
	ch, err := RefChanges(earlier, nil)
	if err != nil || len(ch) != 1 || ch[0].Old != "old" || !strings.HasPrefix(ch[0].New, "crypto:") || ch[0].Missing {
		t.Fatalf("%+v %v", ch, err)
	}
	now := mustMerge(t, bomOf(t, `,"components":[{"type":"library","name":"l"},{"type":"cryptographic-asset","name":"MD5","cryptoProperties":{"assetType":"algorithm"}}]`))
	ch, err = RefChanges(earlier, now)
	if err != nil || len(ch) != 3 {
		t.Fatalf("%+v %v", ch, err)
	}
	for _, c := range ch {
		if c.Missing != (c.Name == "a") || !c.Missing && c.Old == c.New {
			t.Errorf("%+v", c)
		}
	}
	if ch, err = RefChanges(now, now); err != nil || len(ch) != 0 {
		t.Fatalf("no change expected: %+v %v", ch, err)
	}
	if _, err := RefChanges(nil, now); err == nil {
		t.Fatal("want error")
	}
}

// FuzzMerge checks the merge laws on arbitrary documents. Documents that
// cannot be merged alone are skipped; two mergeable ones must always merge.
func FuzzMerge(f *testing.F) {
	for seed := range uint64(12) {
		g := gen{rand.New(rand.NewPCG(seed, 99))}
		f.Add([]byte(text(f, g.bom())), []byte(text(f, g.bom())), seed)
	}
	f.Fuzz(func(t *testing.T, x, y []byte, seed uint64) {
		a, err := Parse(x)
		if err != nil {
			return
		}
		b, err := Parse(y)
		if err != nil {
			return
		}
		if _, err := Merge(a); err != nil {
			return
		}
		if _, err := Merge(b); err != nil {
			return
		}
		ab, err := Merge(a, b)
		if err != nil {
			t.Fatalf("each merges alone, but not together: %v", err)
		}
		ba := mustMerge(t, b, a)
		want := text(t, ab)
		if text(t, ba) != want {
			t.Fatalf("not commutative:\n%s\n%s", want, text(t, ba))
		}
		if got := text(t, mustMerge(t, ab, a, ab)); got != want {
			t.Fatalf("not idempotent:\n%s\n%s", got, want)
		}
		c := gen{rand.New(rand.NewPCG(seed, 5))}.bom()
		l, r := text(t, mustMerge(t, ab, c)), text(t, mustMerge(t, a, mustMerge(t, c, b)))
		if l != r {
			t.Fatalf("not associative:\n%s\n%s", l, r)
		}
		checkRefs(t, ab)
	})
}

// byteSource feeds a random generator from fuzz input, so that the fuzzer
// steers the structure of the generated BOMs.
type byteSource struct {
	data []byte
	n    uint64
}

func (s *byteSource) Uint64() uint64 {
	s.n++
	if len(s.data) == 0 {
		return s.n * 0x9e3779b97f4a7c15
	}
	b := s.data[0]
	s.data = s.data[1:]
	return uint64(b) * 0x0101010101010101
}

// FuzzMergeModel checks all merge laws on structured BOMs.
func FuzzMergeModel(f *testing.F) {
	for seed := range uint64(8) {
		r := rand.New(rand.NewPCG(seed, 3))
		data := make([]byte, 300)
		for i := range data {
			data[i] = byte(r.Uint32())
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		g := gen{rand.New(&byteSource{data: data[:min(len(data), 1000)]})}
		checkMergeLaws(t, g.bom(), g.bom(), g.bom())
	})
}
