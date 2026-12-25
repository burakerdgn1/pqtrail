package cbomkit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"pqtrail/internal/policy"
)

// currentTR is the policy version CBOMkit ships; trPolicy is the oldest one.
var currentTR = policy.Ref{Name: "tr-02102-1", Version: "2026-01.2"}

// withRef returns the asset with another bom-ref; nil removes the member.
func withRef(a map[string]any, ref any) map[string]any {
	if ref == nil {
		delete(a, "bom-ref")
	} else {
		a["bom-ref"] = ref
	}
	return a
}

func tlsAsset(ref any) map[string]any {
	return withRef(map[string]any{
		"type": "cryptographic-asset", "name": "TLS",
		"cryptoProperties": map[string]any{
			"assetType":          "protocol",
			"protocolProperties": map[string]any{"type": "tls", "version": "1.3"},
		},
	}, ref)
}

func bomOf(t *testing.T, components ...any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ruleResults lists "<bom-ref> <rule> <result>" of every finding, sorted.
func ruleResults(t *testing.T, raw []byte) []string {
	t.Helper()
	fs, err := decodeResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, f := range fs {
		out = append(out, *f.BomRef+" "+*f.Rule+" "+*f.Result)
	}
	sort.Strings(out)
	return out
}

// TestAssetIdentity: an asset's result depends on that asset only, whatever
// its bom-ref is, and every finding names the original bom-ref or, where there
// is none, the location of the asset.
func TestAssetIdentity(t *testing.T) {
	t.Parallel()
	const (
		tls, kem, rsa = "TR02102-1-TLS-SCOPE", "TR02102-1-MLKEM", "TR02102-1-CLASSIC-KA"
		loc           = "pqtrail-location:"
	)
	mlkem := func(ref any) map[string]any { return withRef(asset("", "ML-KEM-768", "kem"), ref) }
	md5 := func(ref any) map[string]any { return withRef(asset("", "MD5", "hash"), ref) }
	library := func(components ...any) map[string]any {
		return map[string]any{"type": "library", "name": "lib", "components": components}
	}
	for _, tc := range []struct {
		name       string
		components []any
		want       []string
	}{
		{"missing", []any{tlsAsset(nil), mlkem(nil)},
			[]string{loc + "/components/0 " + tls + " unknown", loc + "/components/1 " + kem + " quantum-safe"}},
		{"missing, other order", []any{mlkem(nil), tlsAsset(nil)},
			[]string{loc + "/components/0 " + kem + " quantum-safe", loc + "/components/1 " + tls + " unknown"}},
		{"empty", []any{tlsAsset(""), mlkem("")},
			[]string{loc + "/components/0 " + tls + " unknown", loc + "/components/1 " + kem + " quantum-safe"}},
		{"not a string", []any{tlsAsset(7), mlkem(7), md5(map[string]any{"a": 1}), md5([]any{})},
			[]string{loc + "/components/0 " + tls + " unknown", loc + "/components/1 " + kem + " quantum-safe",
				loc + "/components/2 TR02102-1-MD5 quantum-vulnerable", loc + "/components/3 TR02102-1-MD5 quantum-vulnerable"}},
		{"duplicate", []any{tlsAsset("x"), mlkem("x"), md5("x"), mlkem("y")},
			[]string{"x " + kem + " quantum-safe", "x TR02102-1-MD5 quantum-vulnerable", "x " + tls + " unknown", "y " + kem + " quantum-safe"}},
		{"identical duplicates", []any{mlkem("x"), mlkem("x")}, []string{"x " + kem + " quantum-safe"}},
		{"duplicate at another depth", []any{tlsAsset("x"), library(library(mlkem("x")))},
			[]string{"x " + kem + " quantum-safe", "x " + tls + " unknown"}},
		{"nested", []any{library(tlsAsset(nil), library(mlkem(nil))), mlkem(nil)},
			[]string{loc + "/components/0/components/0 " + tls + " unknown",
				loc + "/components/0/components/1/components/0 " + kem + " quantum-safe",
				loc + "/components/1 " + kem + " quantum-safe"}},
		{"asset inside an asset", []any{func() map[string]any {
			outer := tlsAsset(nil)
			outer["components"] = []any{mlkem(nil)}
			return outer
		}()}, []string{loc + "/components/0 " + tls + " unknown", loc + "/components/0/components/0 " + kem + " quantum-safe"}},
		// A real bom-ref that looks like a location key keeps its own result,
		// and the asset without a bom-ref gets a key no bom-ref begins with.
		{"looks like a location", []any{tlsAsset(loc + "/components/1"), mlkem(nil)},
			[]string{"pqtrail-location-1:/components/1 " + kem + " quantum-safe", loc + "/components/1 " + tls + " unknown"}},
		{"looks like the next location", []any{tlsAsset(loc + "/components/2"), md5("pqtrail-location-1:/components/2"), mlkem(nil)},
			[]string{"pqtrail-location-1:/components/2 TR02102-1-MD5 quantum-vulnerable",
				"pqtrail-location-2:/components/2 " + kem + " quantum-safe", loc + "/components/2 " + tls + " unknown"}},
		{"bom-ref of a library looks like a location", []any{map[string]any{"type": "library", "name": "lib", "bom-ref": loc + "/components/1"}, mlkem(nil)},
			[]string{"pqtrail-location-1:/components/1 " + kem + " quantum-safe"}},
		{"library with the bom-ref of an asset", []any{map[string]any{"type": "library", "name": "lib", "bom-ref": "x"}, mlkem("x")},
			[]string{"x " + kem + " quantum-safe"}},
	} {
		for _, ref := range []policy.Ref{trPolicy(t), currentTR} {
			got := ruleResults(t, cbomkitQuery(t, ref.Name, exportDir(t, ref, date))(wrapInput(bomOf(t, tc.components...))))
			want := append([]string{}, tc.want...)
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s, %s:\n got %q\nwant %q", ref, tc.name, got, want)
			}
		}
	}

	raw, err := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6",
		"metadata":   map[string]any{"component": withRef(asset("", "RSA-4096", "key-agree"), nil)},
		"components": []any{mlkem(nil)},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := ruleResults(t, cbomkitQuery(t, currentTR.Name, exportDir(t, currentTR, date))(wrapInput(raw)))
	for _, want := range []string{loc + "/metadata/component " + rsa + " quantum-vulnerable", loc + "/components/0 " + kem + " quantum-safe"} {
		if !contains(got, want) {
			t.Errorf("metadata.component: missing %q in %q", want, got)
		}
	}
}

// syntheticHead is a minimal policy without a findings rule.
const syntheticHead = `package pqtrail.p

crypto_assets contains a if some a in input.bom.components

unresolved(a) if a.name == "x"

is_pq(a) if a.name == "ML-KEM"

conflicting(a) if a.name == "w"

quantum_vulnerable(a) if a.name == "z"

source := {"document": "d", "version": "1", "section": "s", "page": ""}

`

// syntheticQuery exports syntheticHead plus rules and returns its query.
func syntheticQuery(t *testing.T, rules string) func([]byte) []byte {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "p"), 0o750); err != nil {
		t.Fatal(err)
	}
	for f, c := range map[string]string{
		dataFile:     `{"pqtrail":{"policy":{"name":"p","version":"1","query":"data.pqtrail.p.findings"}}}`,
		"rules.rego": syntheticHead + rules,
	} {
		if err := os.WriteFile(filepath.Join(root, "p", f), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := Export(root, policy.Ref{Name: "p", Version: "1"}, Options{EvaluationDate: date})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "bundle")
	if err := WriteDir(dir, files); err != nil {
		t.Fatal(err)
	}
	return cbomkitQuery(t, "p", dir)
}

// A policy that names an asset the CBOM does not hold must not lose the
// finding: an empty list would pass.
func TestFindingWithoutAssetIsUnknown(t *testing.T) {
	query := syntheticQuery(t, `findings contains f if {
	some ref in ["nowhere", "", 5, null]
	f := {"rule_id": "R", "severity": "info", "deadline": "", "asset_ref": ref, "source": source}
}

findings contains {"rule_id": "NO-REF", "severity": "info", "deadline": "", "source": source}

findings contains f if {
	some a in crypto_assets
	f := {"rule_id": "PQ", "severity": "info", "deadline": "", "asset_ref": a["bom-ref"], "source": source}
}
`)
	got := ruleResults(t, query(wrapInput(bomOf(t, withRef(asset("", "ML-KEM", "kem"), nil)))))
	want := []string{" NO-REF unknown", " R unknown", "nowhere R unknown", "pqtrail-location:/components/0 PQ quantum-safe"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// TestHashWithoutPrimitive: a hash the policy recognizes by name is not
// applicable even if the CBOM leaves its primitive out, unless a finding
// objects to it. Policies without is_hash_function keep the former result.
func TestHashWithoutPrimitive(t *testing.T) {
	noPrimitive := func(ref, name string) map[string]any {
		a := asset(ref, name, "")
		delete(a["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any), "primitive")
		return a
	}
	certificate := noPrimitive("certificate", "SHA-256")
	certificate["cryptoProperties"].(map[string]any)["assetType"] = "certificate"
	raw := bomOf(t,
		noPrimitive("omitted", "SHA-256"), asset("unknown", "SHA-256", "unknown"), asset("hash", "SHA-256", "hash"),
		asset("weak", "SHA-224", "unknown"), noPrimitive("md5", "MD5"), certificate,
		asset("unresolved", "UNRESOLVED", ""), asset("other", "SomethingElse", "unknown"),
	)
	for _, tc := range []struct {
		ref  policy.Ref
		want map[string]string
	}{
		{currentTR, map[string]string{
			"omitted": NotApplicable, "unknown": NotApplicable, "hash": NotApplicable,
			"weak": QuantumVulnerable, "md5": QuantumVulnerable, "certificate": Unknown,
			"unresolved": Unknown, "other": Unknown,
		}},
		{trPolicy(t), map[string]string{"omitted": Unknown, "unknown": Unknown, "hash": NotApplicable, "md5": Unknown}},
	} {
		got := resultsByRef(t, cbomkitQuery(t, tc.ref.Name, exportDir(t, tc.ref, date))(wrapInput(raw)))
		for ref, want := range tc.want {
			if !reflect.DeepEqual(got[ref], []string{want}) {
				t.Errorf("%s: %s: results %v, want only %s", tc.ref, ref, got[ref], want)
			}
		}
	}
}

// TestCoverageNotice: an asset the policy only reports as not covered is
// unknown. Any other objection keeps its result.
func TestCoverageNotice(t *testing.T) {
	raw := bomOf(t, asset("kdf", "ConcatenationKDF", "kdf"), asset("md5", "MD5", "hash"), asset("kyber", "Kyber768", "kem"))
	for _, ref := range []policy.Ref{trPolicy(t), currentTR} {
		got := ruleResults(t, cbomkitQuery(t, ref.Name, exportDir(t, ref, date))(wrapInput(raw)))
		want := []string{
			"kdf TR02102-1-NOT-COVERED unknown",
			"kyber TR02102-1-NOT-COVERED unknown",
			"md5 TR02102-1-MD5 quantum-vulnerable",
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %q\nwant %q", ref, got, want)
		}
	}

	// With both kinds of finding on one asset the objection decides.
	query := syntheticQuery(t, `findings contains f if {
	some a in crypto_assets
	some rule in split(a.description, " ")
	parts := split(rule, "=")
	f := {"rule_id": parts[0], "severity": parts[1], "deadline": "", "asset_ref": a["bom-ref"], "source": source}
}
`)
	var components []any
	want := map[string]string{}
	for _, tc := range []struct{ ref, name, primitive, rules, want string }{
		{"notice", "n", "hash", "P-NOT-COVERED=low", Unknown},
		{"info notice", "n", "hash", "P-NOT-COVERED=info", Unknown},
		{"notice and info", "n", "hash", "P-NOT-COVERED=low P-A=info", Unknown},
		{"notice and objection", "n", "hash", "P-NOT-COVERED=low P-A=low", QuantumVulnerable},
		{"info", "n", "hash", "P-A=info", NotApplicable},
		{"other id", "n", "hash", "P-NOT-COVERED-BY-TABLE=low", QuantumVulnerable},
		{"post-quantum", "ML-KEM", "kem", "P-NOT-COVERED=low", Unknown},
		{"vulnerable", "z", "pke", "P-NOT-COVERED=low", QuantumVulnerable},
	} {
		a := asset(tc.ref, tc.name, tc.primitive)
		a["description"] = tc.rules
		components = append(components, a)
		want[tc.ref] = tc.want
	}
	got := resultsByRef(t, query(wrapInput(bomOf(t, components...))))
	for ref, w := range want {
		if !reflect.DeepEqual(got[ref], []string{w}) {
			t.Errorf("%s: results %v, want only %s", ref, got[ref], w)
		}
	}
}

// Everything exported for CBOMkit is English: no file holds a Turkish letter
// (o and u with diaeresis would also be German, but no source title needs them).
func TestExportIsEnglish(t *testing.T) {
	files, err := Export(policyRoot, currentTR, Options{EvaluationDate: date})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range sortedKeys(files) {
		for i, line := range strings.Split(string(files[p]), "\n") {
			if strings.ContainsAny(line, "çğıöşüÇĞİÖŞÜ") {
				t.Errorf("%s:%d: not English: %s", p, i+1, line)
			}
		}
	}
}
