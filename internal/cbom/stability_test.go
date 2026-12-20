package cbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// stabilityGolden was written by the code as it was before F3-4 (merge and
// import). It pins the digest and the bom-refs of existing CBOMs; a difference
// means that published evidence no longer matches. Do not regenerate it to
// make a failing test pass: only entries of corpus examples that changed
// themselves may be replaced.
const stabilityGolden = "testdata/stability.golden.json"

type stabilityEntry struct {
	Digest string   `json:"digest"`
	Refs   []string `json:"refs"`
}

func stabilityInputs(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "corpus", "jsts", "*", "expected.cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	demo, err := filepath.Glob(filepath.Join("..", "..", "demo", "*", "out", "cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 69 || len(demo) < 1 {
		t.Fatalf("found %d corpus and %d demo CBOMs, want at least 69 and 1", len(files), len(demo))
	}
	return append(files, demo...)
}

func TestExistingRefsAndDigestsAreStable(t *testing.T) {
	got := map[string]stabilityEntry{}
	for _, f := range stabilityInputs(t) {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		b := mustParse(t, raw)
		if err := Normalize(b); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		e := stabilityEntry{Digest: mustDigest(t, b), Refs: []string{}}
		for _, c := range b.Components {
			e.Refs = append(e.Refs, c.BOMRef)
		}
		got[filepath.ToSlash(f)] = e
	}
	if *update {
		if _, err := os.Stat(stabilityGolden); err == nil {
			t.Fatalf("%s exists; it is not updated automatically", stabilityGolden)
		}
		out, err := json.MarshalIndent(got, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stabilityGolden, append(out, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(stabilityGolden)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]stabilityEntry
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	for f, w := range want {
		g, ok := got[f]
		if !ok {
			t.Errorf("%s: input is gone", f)
			continue
		}
		wj, _ := json.Marshal(w)
		gj, _ := json.Marshal(g)
		if string(wj) != string(gj) {
			t.Errorf("%s: digest or bom-refs changed\n got %s\nwant %s", f, gj, wj)
		}
	}
}

// The demo CBOM is published, signed output: normalizing it again must give
// back the same bytes.
func TestDemoCBOMIsFixedPoint(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "demo", "*", "out", "cbom.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no demo CBOM: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		b := mustParse(t, raw)
		if err := Normalize(b); err != nil {
			t.Fatal(err)
		}
		got, err := Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(raw) {
			t.Errorf("%s changes when normalized again", f)
		}
	}
}
