package measure

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
)

func it(s string) Item {
	e, err := parseExpect(s)
	if err != nil {
		panic(err)
	}
	e.item.Location, e.item.Line = e.at, e.part
	return e.item
}

func its(s ...string) (out []Item) {
	for _, x := range s {
		out = append(out, it(x))
	}
	return out
}

const (
	rsaKey = "a.pem#1|algorithm|RSA-2048|pke|resolved"
	ecKey  = "b.pem#3|algorithm|ECDSA-P-256|signature|resolved"
	secret = "a.pem#1|material|private-key||resolved"
	locked = "c.p12|material|*||unresolved"
)

func TestCompareByHand(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		expected, found, unscored []Item
		tp, fp, fn, unres, open   int
	}{
		{"all found", its(rsaKey, secret), its(secret, rsaKey), nil, 2, 0, 0, 0, 0},
		{"one missed, one invented", its(rsaKey, secret), its(rsaKey, ecKey), nil, 1, 1, 1, 0, 0},
		{"wrong line is FP and FN", its("a#1|algorithm|X|hash|resolved"), its("a#2|algorithm|X|hash|resolved"), nil, 0, 1, 1, 0, 0},
		{"wrong primitive", its("a#1|algorithm|X|hash|resolved"), its("a#1|algorithm|X|mac|resolved"), nil, 0, 1, 1, 0, 0},
		{"wrong resolution", its("a#1|algorithm|X|hash|resolved"), its("a#1|algorithm|X|hash|unresolved"), nil, 0, 1, 1, 1, 0},
		{"private is not public", its(secret), its("a.pem#1|material|public-key||resolved"), nil, 0, 1, 1, 0, 0},
		{"deleted mark counts", its(secret + "|deleted"), its(secret), nil, 0, 1, 1, 0, 0},
		{"multiset, found too often", its(rsaKey), its(rsaKey, rsaKey), nil, 1, 1, 0, 0, 0},
		{"multiset, found too rarely", its(rsaKey, rsaKey, rsaKey), its(rsaKey), nil, 1, 0, 2, 0, 0},
		{"wildcard name", its(locked), its("c.p12|material|other||unresolved"), nil, 1, 0, 0, 1, 0},
		{"wildcard takes only one", its(locked), its("c.p12|material|other||unresolved", "c.p12|material|key||unresolved"), nil, 1, 1, 0, 2, 0},
		{
			"exact before wildcard", its(locked, "c.p12|material|key||unresolved"),
			its("c.p12|material|key||unresolved", "c.p12|material|other||unresolved"), nil, 2, 0, 0, 2, 0,
		},
		{"open point is neither", its(rsaKey), its(rsaKey, "a.pem#9|algorithm|Y|kdf|resolved"), its("a.pem|algorithm|*|kdf|*"), 1, 0, 0, 0, 1},
		{"open point does not hide a match", its(rsaKey), its(rsaKey), its("a.pem|algorithm|*|*|*"), 1, 0, 0, 0, 0},
		{"open point of another file", its(rsaKey), its(rsaKey, ecKey), its("a.pem|algorithm|*|*|*"), 1, 1, 0, 0, 0},
		{"nothing at all", nil, nil, nil, 0, 0, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, fps, fns := compare(tc.expected, tc.found, tc.unscored)
			if c.TP != tc.tp || c.FP != tc.fp || c.FN != tc.fn || c.FoundUnresolved != tc.unres || c.Unscored != tc.open {
				t.Errorf("got %+v", c)
			}
			if len(fps) != c.FP || len(fns) != c.FN || c.Found != c.TP+c.FP {
				t.Errorf("lists or Found disagree with the counts: %v %v %+v", fps, fns, c)
			}
		})
	}
}

func TestRates(t *testing.T) {
	var m Metrics
	m.add(Counts{}) // an example where nothing is expected and nothing found
	for _, r := range []Rate{m.Precision, m.Recall, m.UnresolvedRate} {
		if _, ok := r.Value(); ok || r.String() != "n/a" {
			t.Errorf("empty denominator gives %s, want n/a", r)
		}
	}
	raw, err := json.Marshal(m)
	if err != nil || !bytes.Contains(raw, []byte(`"precision":null,"recall":null,"unresolvedRate":null`)) {
		t.Errorf("JSON %s, %v", raw, err)
	}
	// 3 TP, 1 FP, 2 FN and one of four findings unresolved.
	m.add(Counts{TP: 2, FP: 1, Found: 3, FoundUnresolved: 1})
	m.add(Counts{TP: 1, FN: 2, Found: 1})
	for want, r := range map[float64]Rate{0.75: m.Precision, 0.6: m.Recall, 0.25: m.UnresolvedRate} {
		if v, ok := r.Value(); !ok || math.Abs(v-want) > 1e-12 {
			t.Errorf("rate %v, want %v", v, want)
		}
	}
	if m.Examples != 3 {
		t.Errorf("examples %d", m.Examples)
	}
	// Precision without findings has no value even if recall has one.
	var miss Metrics
	miss.add(Counts{FN: 4})
	if miss.Precision.String() != "n/a" || miss.Recall.String() != "0.0000" {
		t.Errorf("precision %s recall %s", miss.Precision, miss.Recall)
	}
}

func TestPassed(t *testing.T) {
	s := func(c Counts) *SplitReport { r := &SplitReport{}; r.Total.add(c); return r }
	for _, tc := range []struct {
		c    Counts
		want bool
	}{
		{Counts{TP: 19, FP: 1, FN: 2}, true},
		{Counts{TP: 18, FP: 1}, false}, // precision 0.947
		{Counts{TP: 8, FN: 1}, false},  // recall 0.889
		{Counts{}, false},
	} {
		if got := s(tc.c).Passed(0.90, 0.95); got != tc.want {
			t.Errorf("%+v: %v", tc.c, got)
		}
	}
}

func parseBOM(t *testing.T, components string) *cbom.BOM {
	t.Helper()
	b, err := cbom.Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","components":[` + components + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestItemsFromBOM(t *testing.T) {
	b := parseBOM(t, `
	 {"type":"file","name":"a.pem"},
	 {"type":"library","name":"libssl3","version":"3.0.1"},
	 {"type":"cryptographic-asset","name":"SHA-256","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash"}},
	  "properties":[{"name":"pqtrail:resolution","value":"resolved"}],
	  "evidence":{"occurrences":[{"location":"a.pem","line":2,"symbol":"x"},{"location":"a.pem","line":2,"symbol":"y"},{"location":"a.pem","line":7}]}},
	 {"type":"cryptographic-asset","name":"whatever","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"private-key"}},
	  "properties":[{"name":"pqtrail:resolution","value":"resolved"}],
	  "evidence":{"occurrences":[{"location":"x","additionalContext":"pqtrail:layer.deleted=true"},{"location":"y"}]}},
	 {"type":"cryptographic-asset","name":"other","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"private-key"}},
	  "properties":[{"name":"pqtrail:layer.deleted","value":"true"},{"name":"pqtrail:resolution","value":"resolved"}],
	  "evidence":{"occurrences":[{"location":"z"}]}},
	 {"type":"cryptographic-asset","name":"TLS","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3","cipherSuites":[{"name":"S1"}]}},
	  "properties":[{"name":"pqtrail:resolution","value":"resolved"}],"evidence":{"occurrences":[{"location":"h:1"}]}},
	 {"type":"cryptographic-asset","name":"nowhere","cryptoProperties":{"assetType":"algorithm"}}`)
	got, dup, err := items(b, func(l string, n int) (string, int) { return l, n })
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, i := range got {
		s = append(s, i.String())
	}
	want := []string{
		"a.pem|2|algorithm|SHA-256|hash|resolved",
		"a.pem|7|algorithm|SHA-256|hash|resolved",
		"h:1|0|cipher-suite|S1|1.3|resolved",
		"h:1|0|protocol|tls 1.3||resolved",
		"x|0|material|private-key||resolved|deleted",
		"y|0|material|private-key||resolved",
		"z|0|material|private-key||resolved|deleted",
		"|0|algorithm|nowhere||",
		"|0|library|libssl3|3.0.1|",
	}
	if !slices.Equal(s, want) || dup != 1 {
		t.Errorf("duplicates %d, got\n%s", dup, strings.Join(s, "\n"))
	}
}

// keyRecipe has one unencrypted key: material + algorithm are expected.
func keyRecipe(split string) *Recipe {
	return &Recipe{
		ID: "001-t", Source: SourceKeyfile, Split: split, Category: "key", Description: "d",
		Keys:   map[string]string{"a": "p-256"},
		Files:  []FileSpec{{Path: "k.pem", Parts: []PartSpec{{Text: "x\ny\n"}, {Key: "a", Format: "pkcs8"}}}},
		Expect: []string{"k.pem#2|material|private-key||resolved", "k.pem#2|algorithm|ECDSA-P-256|signature|resolved"},
	}
}

func TestMeasureReport(t *testing.T) {
	dev, held := keyRecipe(SplitDev), keyRecipe(SplitHeldOut)
	held.ID, held.Category = "002-hidden", "other"
	n := 0
	rep, err := Measure(t.Context(), []*Recipe{dev, held}, func(ctx context.Context, in Input) (*cbom.BOM, error) {
		if n++; n > 2 { // held-out: the scanner fails
			return nil, errors.New("boom")
		}
		return oracleScan(ctx, in)
	})
	if err != nil {
		t.Fatal(err)
	}
	if d := rep.Splits[SplitDev].Total; d.TP != 2 || d.FN+d.FP != 0 {
		t.Errorf("dev %+v", d)
	}
	h := rep.Splits[SplitHeldOut]
	if h.Total.FN != 2 || h.Total.Precision.String() != "n/a" || h.ByCategory["other"].FN != 2 || h.ByCategory["key"] != nil {
		t.Errorf("held-out %+v", h.Total)
	}
	var out bytes.Buffer
	if err := rep.WriteText(&out, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "hidden") || !strings.Contains(out.String(), "heldout TOTAL examples=1 TP=0 FP=0 FN=2 precision=n/a recall=0.0000") {
		t.Errorf("text report:\n%s", out.String())
	}
	out.Reset()
	if err := rep.WriteText(&out, true); err != nil || !strings.Contains(out.String(), "002-hidden") {
		t.Errorf("detailed report: %v\n%s", err, out.String())
	}
}

func TestViolations(t *testing.T) {
	r := keyRecipe(SplitDev)
	f, err := Build(t.Context(), r, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	good, err := oracleScan(t.Context(), f.Input)
	if err != nil {
		t.Fatal(err)
	}
	ex, err := f.Evaluate(good, nil)
	if err != nil || len(ex.Violations) != 0 || ex.TP != 2 {
		t.Fatalf("clean output: %+v %v", ex, err)
	}
	has := func(ex *Example, s string) bool {
		return slices.ContainsFunc(ex.Violations, func(v string) bool { return strings.Contains(v, s) })
	}
	d := f.secrets[1]
	pemText := string(f.content["k.pem"].data)
	for name, leak := range map[string]string{
		"password": password, "hex": hex.EncodeToString(d), "HEX": strings.ToUpper(hex.EncodeToString(d)),
		"base64": base64.StdEncoding.EncodeToString(d), "shifted": base64.StdEncoding.EncodeToString(append([]byte("ab"), d...)),
		"url": base64.RawURLEncoding.EncodeToString(d), "pem": pemText,
	} {
		ex, err := f.Evaluate(nil, errors.New("cannot read "+leak))
		if err != nil || !has(ex, "SECRET") {
			t.Errorf("%s in an error not noticed: %v", name, err)
		}
		if strings.Contains(strings.Join(ex.Violations, " "), leak) {
			t.Errorf("%s: the report repeats the secret", name)
		}
		b := parseBOM(t, `{"type":"file","name":`+string(raw(leak))+`}`)
		if ex, err := f.Evaluate(b, nil); err != nil || !has(ex, "SECRET") {
			t.Errorf("%s in a BOM not noticed: %v", name, err)
		}
	}
	good.Components[0].SetProp(cbom.PropSource, "jsts")
	good.SpecVersion = "1.6"
	if ex, err = f.Evaluate(good, nil); err != nil || !has(ex, "pqtrail:source") || !has(ex, "validate") {
		t.Errorf("contract: %+v %v", ex, err)
	}
	if ex, err = f.Evaluate(nil, nil); err != nil || !has(ex, "neither") || ex.FN != 2 {
		t.Errorf("nil BOM: %+v %v", ex, err)
	}
	// Nondeterministic scanner.
	n := 0
	rep, err := Measure(t.Context(), []*Recipe{r}, func(ctx context.Context, in Input) (*cbom.BOM, error) {
		b, err := oracleScan(ctx, in)
		n++
		b.SerialNumber = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b7" + string(rune('0'+n))
		return b, err
	})
	if err != nil || !has(&rep.Examples[0], "differ") {
		t.Errorf("nondeterminism not noticed: %v", err)
	}
	r.AllowError, r.Expect = true, []string{}
	if ex, err = f.Evaluate(nil, errors.New("refused")); err != nil || len(ex.Violations) != 0 {
		t.Errorf("allowed error: %+v %v", ex, err)
	}
}

func TestParseRecipeRejects(t *testing.T) {
	good := `{"id":"001-a","source":"keyfile","split":"dev","category":"c","description":"d","files":[{"path":"a"}],"expect":[]}`
	if _, err := ParseRecipe([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, r := range [][2]string{
		{`"001-a"`, `"1"`}, {`"dev"`, `"x"`}, {`"category":"c"`, `"category":""`}, {`,"expect":[]`, ``}, {`"keyfile"`, `"tls"`},
		{`"expect":[]`, `"expect":["a|b"]`}, {`"expect":[]`, `"expect":["a#0|algorithm|x||resolved"]`},
		{`"expect":[]`, `"expect":["a|nonsense|x||resolved"]`}, {`"expect":[]`, `"expect":[],"typo":1`},
		{`"expect":[]`, `"expect":[],"unscored":["a#1|algorithm|x||resolved"]`}, {`"expect":[]}`, `"expect":[]}{}`},
	} {
		if _, err := ParseRecipe([]byte(strings.Replace(good, r[0], r[1], 1))); err == nil {
			t.Errorf("%s -> %s accepted", r[0], r[1])
		}
	}
}

func TestCorpusRules(t *testing.T) {
	minimum := map[string]int{SourceKeyfile: 40, SourceTLS: 12, SourceImage: 15}
	for source, n := range minimum {
		rs, err := Load(corpusRoot, source)
		if err != nil {
			t.Fatal(err)
		}
		held := 0
		for i, r := range rs {
			// The split was fixed before any measurement: every third id.
			if want := (i+1)%3 == 0; want != (r.Split == SplitHeldOut) {
				t.Errorf("%s/%s: split %s breaks the rule", source, r.ID, r.Split)
			}
			if r.Split == SplitHeldOut {
				held++
			}
		}
		if len(rs) < n || held*3 < len(rs)-2 {
			t.Errorf("%s: %d examples, %d held out", source, len(rs), held)
		}
	}
}

var bodyRE = regexp.MustCompile(`PRIVATE KEY-----(\\n|\s)+[A-Za-z0-9+/=]{16}`)

// TestNoStoredKeys enforces R5 for the corpora.
func TestNoStoredKeys(t *testing.T) {
	for _, dir := range sourceDirs {
		err := filepath.WalkDir(filepath.Join(corpusRoot, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if ext := filepath.Ext(p); ext != ".json" && ext != ".md" {
				t.Errorf("%s: only recipes and documentation belong here", p)
			}
			data, err := os.ReadFile(p)
			if bodyRE.Match(data) {
				t.Errorf("%s contains a private key", p)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
