package evalset

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/jcs"
)

const policyRoot = "../../policy"

func input(t testing.TB) Input {
	t.Helper()
	raw, err := os.ReadFile("../../cmd/pqtrail/testdata/fake.cbom.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := cbom.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Normalize(b); err != nil {
		t.Fatal(err)
	}
	canon, err := cbom.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return Input{BOM: canon, BOMDigest: digest(canon), Date: "2026-12-15"}
}

func runSet(t testing.TB, in Input, refs ...string) *Outcome {
	t.Helper()
	rs, err := ParseRefs(refs)
	if err != nil {
		t.Fatal(err)
	}
	o, err := Run(context.Background(), policyRoot, rs, in)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

const tr, bafin = "tr-02102-1@2026-01", "bafin-am-11-2026@2026-12-07"

func TestRunIsIndependentOfPolicyOrder(t *testing.T) {
	in := input(t)
	a, b := runSet(t, in, tr, bafin), runSet(t, in, bafin, tr)
	if !bytes.Equal(a.JSON, b.JSON) || a.Digest != b.Digest {
		t.Fatal("policy order changes the evaluation set")
	}
	if len(a.Set.Results) != 2 || a.Set.Results[0].Policy != "bafin-am-11-2026" {
		t.Fatalf("results not sorted: %+v", a.Set.Refs())
	}
	for _, r := range a.Set.Results {
		if len(r.Findings) == 0 {
			t.Errorf("%s: no findings on the fixture", r.Policy)
		}
	}
}

func TestParseRefs(t *testing.T) {
	for name, refs := range map[string][]string{
		"none": nil, "same twice": {tr, tr}, "two versions": {tr, "tr-02102-1@2025-01"},
	} {
		if _, err := ParseRefs(refs); !errors.Is(err, ErrPolicies) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseRefs([]string{"../x@1"}); err == nil {
		t.Error("invalid ref accepted")
	}
}

func TestReproduce(t *testing.T) {
	in := input(t)
	f, err := bomcontext.Parse([]byte(`{"version":"pqtrail-context/v0.1","organization":{"protectionNeed":"very-high"},"rules":[{"glob":"src/**","criticality":"critical","dataShelfLifeYears":15}]}`))
	if err != nil {
		t.Fatal(err)
	}
	in.Context = f
	o := runSet(t, in, tr, bafin)
	if o.Set.Results[0].ProtectionNeed != "very-high" {
		t.Fatal("organization.protectionNeed not applied")
	}
	s, err := Parse(o.JSON)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.Reproduce(context.Background(), policyRoot, in.BOM, in.BOMDigest)
	if err != nil {
		t.Fatal(err)
	}
	if again.Digest != o.Digest {
		t.Fatal("digest differs")
	}

	// A consistent set whose findings were edited must not reproduce.
	s.Results[0].Findings = s.Results[0].Findings[1:]
	if _, err := s.Reproduce(context.Background(), policyRoot, in.BOM, in.BOMDigest); err == nil || !strings.Contains(err.Error(), "repeated evaluation") {
		t.Fatalf("edited findings: %v", err)
	}
	if _, err := s.Reproduce(context.Background(), policyRoot, in.BOM, "sha256:"+strings.Repeat("0", 64)); err == nil {
		t.Fatal("other CBOM digest accepted")
	}
}

func TestContextChangesDigest(t *testing.T) {
	in := input(t)
	a := runSet(t, in, tr)
	f := bomcontext.Default()
	year := 2035
	f.QuantumThreatYear = &year
	in.Context = f
	b := runSet(t, in, tr)
	if a.Set.ContextDigest == b.Set.ContextDigest || a.Digest == b.Digest {
		t.Fatal("context change not visible in the digests")
	}
}

func TestProtectionNeedConflict(t *testing.T) {
	in := input(t)
	in.ProtectionNeed = "very-high"
	in.Context = bomcontext.Default()
	in.Context.Organization = &bomcontext.Organization{ProtectionNeed: "normal"}
	rs, _ := ParseRefs([]string{tr})
	if _, err := Run(context.Background(), policyRoot, rs, in); !errors.Is(err, ErrConflict) {
		t.Fatalf("got %v, want ErrConflict", err)
	}
}

func TestParseRejects(t *testing.T) {
	good := string(runSet(t, input(t), tr, bafin).JSON)
	recanon := func(s string) string {
		c, err := jcs.Canonicalize([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return string(c)
	}
	for name, bad := range map[string]string{
		"whitespace":       good + "\n",
		"unknown member":   recanon(strings.Replace(good, `"version":"pqtrail-ev`, `"x":1,"version":"pqtrail-ev`, 1)),
		"case variant":     recanon(strings.Replace(good, `"version":"pqtrail-ev`, `"Version":"x","version":"pqtrail-ev`, 1)),
		"other version":    strings.Replace(good, Version, "pqtrail-context/v0.2", 1),
		"context":          strings.Replace(good, `"quantumThreatYear":2030`, `"quantumThreatYear":2040`, 1),
		"one date differs": strings.Replace(good, `"evaluationDate":"2026-12-15"`, `"evaluationDate":"2026-12-16"`, 1),
		"missing ruleId":   strings.Replace(good, `"ruleId":"TR02102-1-MD5",`, "", 1),
		"empty":            `{}`,
		"not json":         `x`,
	} {
		if bad == good {
			t.Fatalf("%s: mutation had no effect", name)
		}
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: got %v, want ErrMalformed", name, err)
		}
	}
}

// Review F2 A17: evidence of another format is not comparable, but it is not
// tampered with either; the error has to keep the two apart.
func TestOtherFormatIsNotCalledTampering(t *testing.T) {
	good := string(runSet(t, input(t), tr).JSON)
	if !strings.Contains(good, `"version":"pqtrail-evaluations/v0.2"`) {
		t.Fatalf("evaluation semantics changed without a new version: %.0s", good)
	}
	for _, bad := range []string{
		strings.Replace(good, Version, "pqtrail-evaluations/v9", 1),
		strings.Replace(good, Version, "pqtrail-evaluations/v0.1", 1),
		`{"new":1,"version":"pqtrail-evaluations/v0.4"}`, // unknown members of a later format
	} {
		_, err := Parse([]byte(bad))
		if !errors.Is(err, ErrFormat) || errors.Is(err, ErrMalformed) {
			t.Fatalf("got %v, want ErrFormat", err)
		}
		for _, want := range []string{"different evaluation format", "the pqtrail version that produced it", "does not mean that the evidence was altered"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error lacks %q: %v", want, err)
			}
		}
	}
}

// A context that leaves testCode out would let the reader guess its meaning.
func TestParseNeedsCompleteContext(t *testing.T) {
	o := runSet(t, input(t), tr)
	short := bytes.Replace(o.Set.Context, []byte(`"testCode":"none",`), nil, 1)
	if len(short) == len(o.Set.Context) {
		t.Fatal("testCode not recorded")
	}
	s := *o.Set
	s.Context, s.ContextDigest = short, digest(short)
	for _, r := range s.Results {
		r.ContextDigest = s.ContextDigest
	}
	raw, err := s.canonical()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "does not state all defaults") {
		t.Fatalf("got %v", err)
	}
}

// Review F2 A15b.
func TestReproduceNamesOtherEngineVersion(t *testing.T) {
	in := input(t)
	s, err := Parse(runSet(t, in, tr).JSON)
	if err != nil {
		t.Fatal(err)
	}
	s.Results[0].EngineVersion = "0.0.1"
	_, err = s.Reproduce(context.Background(), policyRoot, in.BOM, in.BOMDigest)
	if err == nil || !strings.Contains(err.Error(), "different engine version") || !strings.Contains(err.Error(), "0.0.1") {
		t.Fatalf("got %v", err)
	}
}

// Review F2 C3: the recorded context is complete, so the bundle alone
// reproduces the treatment of marked uses in every mode.
func TestReproduceTestCode(t *testing.T) {
	in := input(t)
	in.BOM = bytes.Replace(in.BOM, []byte(`"line":4,"location":"src/kx.ts"`), []byte(`"additionalContext":"x pqtrail:context=test","line":4,"location":"src/kx.ts"`), 1)
	if canon, err := jcs.Canonicalize(in.BOM); err != nil || !bytes.Contains(canon, []byte("context=test")) {
		t.Fatalf("mark not inserted: %v", err)
	} else {
		in.BOM, in.BOMDigest = canon, digest(canon)
	}
	for members, want := range map[string]string{"-": "none", "": "normal", `,"testCode":"none"`: "none", `,"testCode":"production"`: "normal"} {
		in.Context = nil
		if members != "-" {
			f, err := bomcontext.Parse([]byte(`{"version":"pqtrail-context/v0.1"` + members + `}`))
			if err != nil {
				t.Fatal(err)
			}
			in.Context = f
		}
		o := runSet(t, in, tr, bafin)
		found := false
		for _, a := range o.Assets {
			found = found || a.Criticality == "none"
		}
		if found != (want == "none") {
			t.Errorf("%q: criticality none present: %v, want %s", members, found, want)
		}
		s, err := Parse(o.JSON)
		if err != nil {
			t.Fatal(err)
		}
		again, err := s.Reproduce(context.Background(), policyRoot, in.BOM, in.BOMDigest)
		if err != nil || again.Digest != o.Digest {
			t.Errorf("%q: not reproducible: %v", members, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	good := runSet(f, input(f), tr).JSON
	f.Add(good)
	f.Add(bytes.Replace(good, []byte(`"ruleId":"TR02102-1-MD5",`), nil, 1))
	f.Add([]byte(`{"results":[null],"version":"pqtrail-evaluations/v0.1"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := Parse(data)
		if err != nil {
			return
		}
		out, err := s.canonical()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out, data) {
			t.Fatalf("accepted set does not re-encode to itself:\n%s\n%s", data, out)
		}
	})
}
