package roadmap

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/rego"

	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/jcs"
	"pqtrail/internal/policy"
)

const day = "2026-12-16"

func asset(ref, name, primitive string, locs ...string) cbom.Component {
	c := cbom.Component{Type: cbom.TypeCryptoAsset, BOMRef: ref, Name: name,
		CryptoProperties: &cbom.CryptoProperties{AssetType: "algorithm",
			AlgorithmProperties: &cbom.AlgorithmProperties{Primitive: primitive}}}
	for i, l := range locs {
		if c.Evidence == nil {
			c.Evidence = &cbom.Evidence{}
		}
		line := i + 1
		c.Evidence.Occurrences = append(c.Evidence.Occurrences, cbom.Occurrence{Location: l, Line: &line})
	}
	return c
}

func fnd(rule, sev, deadline, ref string) policy.Finding {
	return policy.Finding{RuleID: rule, Severity: sev, Deadline: deadline, AssetRef: ref, Message: rule + " message",
		Source: policy.Source{Document: "Doc", Version: "1", Section: "2"}}
}

func result(t testing.TB, b *cbom.BOM, name, date string, fs ...policy.Finding) *policy.Result {
	t.Helper()
	d, err := cbom.Digest(b)
	if err != nil {
		t.Fatal(err)
	}
	return &policy.Result{Policy: name, PolicyVersion: "v1", PolicyDigest: "sha256:" + strings.Repeat("a", 64),
		EvaluationDate: date, CBOMDigest: d, ContextDigest: "sha256:" + strings.Repeat("c", 64), Findings: fs}
}

func sample(t testing.TB) (*cbom.BOM, []*policy.Result, map[string]bomcontext.AssetContext) {
	b := &cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.7", Components: []cbom.Component{
		{Type: cbom.TypeFile, BOMRef: "file:x", Name: "x"},
		asset("crypto:md5", "MD5", "hash", "src/a.ts"),
		asset("crypto:rsa", "RSA-2048", "pke", "src/vault/k.ts", "src/b.ts", "src/c.ts", "src/d.ts", "src/e.ts", "src/f.ts", "src/g.ts"),
		asset("crypto:ecdsa", "ECDSA-P-256", "signature", "src/s.ts"),
		asset("crypto:x25519", "X25519", "key-agree", "test/x.test.ts"),
		asset("crypto:aes", "AES-256-GCM", "ae", "src/a.ts"),
		asset("crypto:hmac", "HMAC-SHA-256", "mac", "src/a.ts"),
		asset("crypto:rsa15", "RSA1_5", "unknown", "src/j.ts"),
		asset("crypto:evil", "<img src=x>|`[a](javascript:x)\n# h\u202e", "hash", "src/[x](http://evil.example)|.ts"),
	}}
	ctx, err := bomcontext.Parse([]byte(`{"version":"pqtrail-context/v0.1","quantumThreatYear":2034,"rules":[
		{"glob":"src/vault/**","criticality":"critical","dataShelfLifeYears":15},{"glob":"test/**","criticality":"none"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	tr := result(t, b, "tr-02102-1", day,
		fnd("TR-MD5", "critical", "", "crypto:md5"),
		fnd("TR-KA", "medium", "2031-12-31", "crypto:rsa"),
		fnd("TR-SIG", "low", "2035-12-31", "crypto:ecdsa"),
		fnd("TR-KA", "medium", "2031-12-31", "crypto:x25519"),
		fnd("TR-AES", "info", "", "crypto:aes"),
		fnd("TR-ODD", "medium", "2032-06-30", "crypto:evil"),
		fnd("TR-GHOST", "high", "2029-12-31", "crypto:not-in-bom"))
	bafin := result(t, b, PolicyBaFin, day,
		fnd("AM-PRIORITY", "high", "2030-12-31", "crypto:rsa"),
		fnd("AM-MIGRATION", "medium", "2035-12-31", "crypto:ecdsa"))
	return b, []*policy.Result{tr, bafin}, bomcontext.Annotate(ctx, b, 2026)
}

func build(t testing.TB, b *cbom.BOM, rs []*policy.Result, as map[string]bomcontext.AssetContext, date string) *Roadmap {
	t.Helper()
	r, err := Build(b, rs, as, date)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs:\n%s", name, got)
	}
}

func TestGolden(t *testing.T) {
	r := sampleRoadmap(t)
	raw, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := jcs.Canonicalize(raw); err != nil || !bytes.Equal(c, raw) {
		t.Fatalf("not canonical: %v", err)
	}
	golden(t, "roadmap.golden.json", raw)
	golden(t, "roadmap.golden.md", Markdown(r))
}

func TestDeterministicAndOrderIndependent(t *testing.T) {
	b, rs, as := sample(t)
	want, _ := Digest(build(t, b, rs, as, day))
	slices.Reverse(rs)
	for _, r := range rs {
		slices.Reverse(r.Findings)
	}
	for range 20 {
		if got, _ := Digest(build(t, b, rs, as, day)); got != want {
			t.Fatal("output depends on input order")
		}
	}
}

// place returns the group and item of ref.
func place(t *testing.T, r *Roadmap, ref string) (string, Item) {
	t.Helper()
	id, it, n := "", Item{}, 0
	for _, g := range r.Groups {
		for _, i := range g.Items {
			if i.AssetRef == ref {
				id, it = g.ID, i
				n++
			}
		}
	}
	if n != 1 {
		t.Fatalf("%s is on the roadmap %d times, want once", ref, n)
	}
	return id, it
}

func TestGrouping(t *testing.T) {
	for _, c := range []struct {
		name, date, group, deadline, severity string
		fs                                    []policy.Finding
	}{
		{"earliest over all rules", day, "2030", "2030-12-31", "high", []policy.Finding{
			fnd("A", "medium", "2035-12-31", "a"), fnd("B", "high", "2030-12-31", "a"), fnd("C", "low", "2031-12-31", "a")}},
		{"severity independent of deadline", day, "2029", "2029-12-31", "critical", []policy.Finding{
			fnd("A", "critical", "2031-12-31", "a"), fnd("B", "low", "2029-12-31", "a")}},
		{"undated urgent beats dated", day, GroupNow, "", "medium", []policy.Finding{
			fnd("A", "medium", "", "a"), fnd("B", "low", "2027-12-31", "a")}},
		{"undated low does not hide dated", day, "2035", "2035-12-31", "low", []policy.Finding{
			fnd("A", "low", "", "a"), fnd("B", "low", "2035-12-31", "a")}},
		{"only undated info", day, GroupNoDeadline, "", "info", []policy.Finding{fnd("A", "info", "", "a")}},
		{"deadline day is not passed", "2030-12-31", "2030", "2030-12-31", "high", []policy.Finding{fnd("A", "high", "2030-12-31", "a")}},
		{"day after deadline", "2031-01-01", GroupNow, "2030-12-31", "critical", []policy.Finding{fnd("A", "critical", "2030-12-31", "a")}},
		{"passed info stays in its year", "2036-01-01", "2035", "2035-12-31", "info", []policy.Finding{fnd("A", "info", "2035-12-31", "a")}},
		{"year outside the list", day, "2032", "2032-03-01", "medium", []policy.Finding{fnd("A", "medium", "2032-03-01", "a")}},
		{"this year", day, "2026", "2026-12-31", "medium", []policy.Finding{fnd("A", "medium", "2026-12-31", "a")}},
		{"far future", day, "9999", "9999-12-31", "medium", []policy.Finding{fnd("A", "medium", "9999-12-31", "a")}},
	} {
		b := &cbom.BOM{Components: []cbom.Component{asset("a", "X", "hash")}}
		r := build(t, b, []*policy.Result{result(t, b, "p", c.date, c.fs...)}, nil, c.date)
		g, it := place(t, r, "a")
		if g != c.group || it.Deadline != c.deadline || it.Severity != c.severity || len(it.Findings) != len(c.fs) {
			t.Errorf("%s: group %s deadline %q severity %s (%d findings)", c.name, g, it.Deadline, it.Severity, len(it.Findings))
		}
		var ids []string
		for _, g := range r.Groups {
			ids = append(ids, g.ID)
		}
		if ids[0] != GroupNow || ids[len(ids)-1] != GroupNoDeadline || !slices.IsSorted(ids[1:len(ids)-1]) {
			t.Errorf("%s: group order %v", c.name, ids)
		}
		for _, y := range standardYears {
			if !slices.Contains(ids, y) {
				t.Errorf("%s: group %s missing", c.name, y)
			}
		}
	}
}

func TestNothingVanishes(t *testing.T) {
	b, rs, as := sample(t)
	r := build(t, b, rs, as, day)
	want := len(rs[0].Findings) + len(rs[1].Findings)
	n := 0
	for _, g := range r.Groups {
		for _, it := range g.Items {
			n += len(it.Findings)
		}
	}
	if n != want || r.Summary.Findings != want {
		t.Fatalf("%d findings listed, summary %d, want %d", n, r.Summary.Findings, want)
	}
	if g, it := place(t, r, "crypto:not-in-bom"); g != "2029" || it.AssetName != "crypto:not-in-bom" {
		t.Errorf("finding without asset: %s %+v", g, it)
	}
	// Quantum-vulnerable, but no policy reported it.
	if g, it := place(t, r, "crypto:rsa15"); g != GroupNoDeadline || it.Mosca == nil || len(it.Findings) != 0 {
		t.Errorf("unreported vulnerable asset: %s %+v", g, it)
	}
	if bytes.Contains(Markdown(r), []byte("HMAC")) {
		t.Error("asset without finding or Mosca risk listed")
	}
	if _, it := place(t, r, "crypto:rsa"); it.Criticality != "critical" || !it.Mosca.AtRisk {
		t.Errorf("rsa context: %+v", it)
	}
}

func TestCriticalityFallsBackToFinding(t *testing.T) {
	b := &cbom.BOM{Components: []cbom.Component{asset("a", "X", "hash")}}
	f := fnd("A", "low", "", "a")
	f.Criticality = "high"
	r := build(t, b, []*policy.Result{result(t, b, "p", day, f)}, nil, day)
	if _, it := place(t, r, "a"); it.Criticality != "high" {
		t.Fatalf("criticality %q", it.Criticality)
	}
}

func TestBuildRejects(t *testing.T) {
	b, rs, as := sample(t)
	mut := func(f func(r *policy.Result)) []*policy.Result {
		c := *rs[1]
		c.Findings = slices.Clone(c.Findings)
		f(&c)
		return []*policy.Result{rs[0], &c}
	}
	for name, c := range map[string]struct {
		b    *cbom.BOM
		rs   []*policy.Result
		date string
	}{
		"nil bom":          {nil, rs, day},
		"bad date":         {b, rs, "2026-02-30"},
		"other date":       {b, rs, "2026-12-17"},
		"nil result":       {b, []*policy.Result{nil}, day},
		"duplicate policy": {b, []*policy.Result{rs[0], rs[0]}, day},
		"other cbom":       {b, mut(func(r *policy.Result) { r.CBOMDigest = "sha256:0" }), day},
		"other context":    {b, mut(func(r *policy.Result) { r.ContextDigest = "" }), day},
		"bad deadline":     {b, mut(func(r *policy.Result) { r.Findings[0].Deadline = "2027-02-31" }), day},
		"bad severity":     {b, mut(func(r *policy.Result) { r.Findings[0].Severity = "urgent" }), day},
	} {
		if _, err := Build(c.b, c.rs, as, c.date); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := JSON(nil); err == nil {
		t.Error("JSON(nil) accepted")
	}
}

func TestEmpty(t *testing.T) {
	r := build(t, &cbom.BOM{}, nil, nil, day)
	raw, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("null")) || bytes.Contains(raw, []byte("milestones")) {
		t.Fatalf("empty roadmap: %s", raw)
	}
	if s := string(Markdown(r)); strings.Count(s, "None.") != len(standardYears)+2 || strings.Contains(s, "milestones") {
		t.Fatalf("empty roadmap:\n%s", s)
	}
}

func TestSection(t *testing.T) {
	r := sampleRoadmap(t)
	s := string(Section(r))
	if !strings.HasPrefix(s, "## Roadmap\n") {
		t.Fatalf("section: %.40q", s)
	}
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "# ") {
			t.Fatalf("top-level heading in section: %q", l)
		}
	}
}

func TestMilestonesOnlyWithBaFin(t *testing.T) {
	b, rs, as := sample(t)
	if r := build(t, b, rs[:1], as, day); r.Milestones != nil {
		t.Fatal("milestones without BaFin policy")
	}
	r := build(t, b, rs[1:], as, day)
	var got []string
	for _, m := range r.Milestones {
		if m.Passed {
			t.Errorf("%s passed on %s", m.ID, day)
		}
		got = append(got, m.Date)
	}
	want := "2027-06-30 2027-12-31 2028-12-31 2028-12-31 2029-12-31 2029-12-31"
	if strings.Join(got, " ") != want {
		t.Fatalf("milestone dates %v", got)
	}
	if ms := bafinMilestones("2027-06-30"); ms[0].Passed {
		t.Error("passed on the day itself")
	}
	if ms := bafinMilestones("2027-07-01"); !ms[0].Passed || ms[1].Passed {
		t.Error("not passed on the day after")
	}
}

// TestMilestonesMatchSource ties every milestone to the sentence of the
// source text it encodes, within the cited section.
func TestMilestonesMatchSource(t *testing.T) {
	raw, err := os.ReadFile("../../docs/sources/BaFin-AM-11-2026.txt")
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	want := map[string][3]string{ // heading, sentence, date
		"BAFIN-AM-M-ROADMAP":         {"\n3.1 Strategische Governance", "bis zum 30. Juni 2027 eine erste, vom Leitungsorgan genehmigte Roadmap", "2027-06-30"},
		"BAFIN-AM-M-GOVERNANCE":      {"\n3.1 Strategische Governance", "Bis Ende 2027 erwartet die Bafin zudem, dass", "2027-12-31"},
		"BAFIN-AM-M-INVENTORY":       {"\n3.3 Kryptografische Inventur", "bis Ende 2028 eine vollständige kryptografische Inventur", "2028-12-31"},
		"BAFIN-AM-M-THIRD-PARTY":     {"\n3.7 Abhängigkeiten zu Drittanbietern", "bis Ende 2028 von ihren IKT-Drittdienstleistern", "2028-12-31"},
		"BAFIN-AM-M-RISK-ASSESSMENT": {"\n3.2 IKT-Risikomanagement", "bis Ende 2029 eine vollständige Bewertung der relevanten Quantenrisiken", "2029-12-31"},
		"BAFIN-AM-M-MIGRATION-PLAN":  {"\n3.4 Migrationsplanung und Kontinuität", "bis Ende 2029 eine detaillierte, risikoorientiert priorisierte Migrationsplanung", "2029-12-31"},
	}
	ms := bafinMilestones(day)
	if len(ms) != len(want) {
		t.Fatalf("%d milestones, want %d", len(ms), len(want))
	}
	next := regexp.MustCompile(`\n3\.[0-9] `)
	for _, m := range ms {
		w := want[m.ID]
		i := strings.LastIndex(text, w[0])
		if w[0] == "" || i < 0 || !strings.HasPrefix(m.Source.Section, w[0][1:4]) {
			t.Errorf("%s: section %q not found", m.ID, m.Source.Section)
			continue
		}
		sec := text[i+1:]
		if e := next.FindStringIndex(sec); e != nil {
			sec = sec[:e[0]]
		}
		if !strings.Contains(sec, w[1]) || m.Date != w[2] {
			t.Errorf("%s: date %s not backed by the source", m.ID, m.Date)
		}
	}
}

// TestMilestonesMatchPolicy keeps the Go list equal to the bundle's.
func TestMilestonesMatchPolicy(t *testing.T) {
	rs, err := rego.New(rego.Query("data.pqtrail.bafin_am_11_2026.milestones"),
		rego.Load([]string{"../../policy/" + PolicyBaFin + "/rules.rego", "../../policy/" + PolicyBaFin + "/classify.rego"}, nil),
	).Eval(context.Background())
	if err != nil || len(rs) != 1 {
		t.Fatalf("milestones: %v %v", rs, err)
	}
	raw, err := json.Marshal(rs[0].Expressions[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	var all []Milestone
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	// The two migration deadlines are covered by asset findings.
	all = slices.DeleteFunc(all, func(m Milestone) bool {
		return m.ID == "BAFIN-AM-M-PRIORITY-MIGRATION" || m.ID == "BAFIN-AM-M-FULL-MIGRATION"
	})
	if got := bafinMilestones(day); !slices.Equal(got, all) {
		t.Fatalf("Go and policy milestones differ:\n go  %+v\n rego %+v", got, all)
	}
}

// TestWithRealPolicies evaluates all bundles and checks the roadmap
// accounts for every finding.
func TestWithRealPolicies(t *testing.T) {
	b, _, as := sample(t)
	canon, err := cbom.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := cbom.Digest(b)
	cd, _ := bomcontext.Digest(nil)
	var rs []*policy.Result
	n := 0
	for _, ref := range []string{"tr-02102-1@2026-01", "bafin-am-11-2026@2026-12-07", "nis-cg-roadmap@2025-06"} {
		pr, err := policy.ParseRef(ref)
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := policy.Load("../../policy", pr)
		if err != nil {
			t.Fatal(err)
		}
		res, err := policy.EvaluateWith(context.Background(), bundle, canon, d, day,
			policy.Params{Context: bomcontext.PolicyInput(nil, as), ContextDigest: cd})
		if err != nil {
			t.Fatal(err)
		}
		n += len(res.Findings)
		rs = append(rs, res)
	}
	r := build(t, b, rs, as, day)
	if n == 0 || r.Summary.Findings != n || len(r.Policies) != 3 || len(r.Milestones) != 6 {
		t.Fatalf("summary %+v, want %d findings", r.Summary, n)
	}
	if g, _ := place(t, r, "crypto:md5"); g != GroupNow {
		t.Errorf("MD5 in group %s", g)
	}
	if g, _ := place(t, r, "crypto:rsa"); g != "2030" && g != GroupNow {
		t.Errorf("critical RSA in group %s", g)
	}
}

func sampleRoadmap(t testing.TB) *Roadmap {
	t.Helper()
	b, rs, as := sample(t)
	return build(t, b, rs, as, day)
}
