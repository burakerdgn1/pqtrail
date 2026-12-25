package cbomkit

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"pqtrail/internal/policy"
)

// outcomes lists "<rule> <result>" of every finding once, sorted, without the
// bom-ref.
func outcomes(t *testing.T, raw []byte) []string {
	t.Helper()
	fs, err := decodeResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range fs {
		seen[*f.Rule+" "+*f.Result] = true
	}
	return sortedKeys(seen)
}

// findingRefs lists the bom-refs of the findings once, sorted.
func findingRefs(t *testing.T, raw []byte) []string {
	t.Helper()
	fs, err := decodeResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, f := range fs {
		seen[*f.BomRef] = true
	}
	return sortedKeys(seen)
}

// The results of these three assets, each with a bom-ref of its own.
var ownRefOutcomes = []string{
	"TR02102-1-MD5 quantum-vulnerable",
	"TR02102-1-MLKEM quantum-safe",
	"TR02102-1-TLS-SCOPE unknown",
}

// TestEmptyBomRef: an empty bom-ref is no identity. Each asset with one gets
// a location key of its own, also when it is the only asset with an empty
// bom-ref, and its results are those it has with a bom-ref of its own.
func TestEmptyBomRef(t *testing.T) {
	t.Parallel()
	const loc = "pqtrail-location:"
	for _, tc := range []struct {
		name       string
		components []any
		wantRefs   []string
	}{
		{"one empty", []any{tlsAsset(""), asset("kem", "ML-KEM-768", "kem"), asset("md5", "MD5", "hash")},
			[]string{"kem", "md5", loc + "/components/0"}},
		{"all empty", []any{tlsAsset(""), asset("", "ML-KEM-768", "kem"), asset("", "MD5", "hash")},
			[]string{loc + "/components/0", loc + "/components/1", loc + "/components/2"}},
	} {
		for _, ref := range []policy.Ref{trPolicy(t), currentTR} {
			raw := cbomkitQuery(t, ref.Name, exportDir(t, ref, date))(wrapInput(bomOf(t, tc.components...)))
			if got := findingRefs(t, raw); !reflect.DeepEqual(got, tc.wantRefs) {
				t.Errorf("%s, %s: bom-refs %q, want %q", ref, tc.name, got, tc.wantRefs)
			}
			for _, r := range findingRefs(t, raw) {
				if r == "" {
					t.Errorf("%s, %s: finding with an empty bom-ref", ref, tc.name)
				}
			}
			if got := outcomes(t, raw); !reflect.DeepEqual(got, ownRefOutcomes) {
				t.Errorf("%s, %s: results %q, want %q", ref, tc.name, got, ownRefOutcomes)
			}
		}
	}
}

// TestDuplicateBomRef: assets that share a bom-ref are evaluated apart. Their
// findings keep the shared bom-ref of the CBOM, with the results each asset
// has with a bom-ref of its own; another bom-ref is not affected.
func TestDuplicateBomRef(t *testing.T) {
	t.Parallel()
	for _, ref := range []policy.Ref{trPolicy(t), currentTR} {
		query := cbomkitQuery(t, ref.Name, exportDir(t, ref, date))

		own := query(wrapInput(bomOf(t, tlsAsset("tls"), asset("kem", "ML-KEM-768", "kem"), asset("md5", "MD5", "hash"))))
		if got := outcomes(t, own); !reflect.DeepEqual(got, ownRefOutcomes) {
			t.Fatalf("%s: own bom-refs: results %q, want %q", ref, got, ownRefOutcomes)
		}

		shared := query(wrapInput(bomOf(t, tlsAsset("x"), asset("x", "ML-KEM-768", "kem"), asset("x", "MD5", "hash"))))
		if got := findingRefs(t, shared); !reflect.DeepEqual(got, []string{"x"}) {
			t.Errorf("%s: shared bom-ref: bom-refs %q, want [x]", ref, got)
		}
		if got := outcomes(t, shared); !reflect.DeepEqual(got, ownRefOutcomes) {
			t.Errorf("%s: shared bom-ref: results %q, want %q", ref, got, ownRefOutcomes)
		}

		// Next to the shared bom-ref, an asset with its own keeps its result.
		mixed := ruleResults(t, query(wrapInput(bomOf(t, tlsAsset("x"), asset("x", "ML-KEM-768", "kem"), asset("y", "ML-KEM-768", "kem")))))
		want := []string{"x TR02102-1-MLKEM quantum-safe", "x TR02102-1-TLS-SCOPE unknown", "y TR02102-1-MLKEM quantum-safe"}
		sort.Strings(want)
		if !reflect.DeepEqual(mixed, want) {
			t.Errorf("%s: shared and own bom-ref:\n got %q\nwant %q", ref, mixed, want)
		}
		for _, line := range mixed {
			if strings.HasPrefix(line, "pqtrail-location") {
				t.Errorf("%s: location key in the output: %q", ref, line)
			}
		}
	}
}
