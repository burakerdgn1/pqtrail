package cbom

import (
	"os"
	"path/filepath"
	"testing"
)

// TestSchemaCorpusExpected validates every hand-written expected CBOM of the
// ground-truth corpus against the official CycloneDX 1.7 schema and checks
// that Normalize accepts it.
func TestSchemaCorpusExpected(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "corpus", "*", "*", "expected.cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 40 {
		t.Fatalf("corpus has %d expected files, want >= 40", len(files))
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(raw); err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		b, err := Parse(raw)
		if err != nil {
			t.Errorf("%s: parse: %v", f, err)
			continue
		}
		if err := Normalize(b); err != nil {
			t.Errorf("%s: normalize: %v", f, err)
		}
	}
}
