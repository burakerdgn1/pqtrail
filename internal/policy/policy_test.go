package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/fingerprint"
)

const (
	repoPolicyRoot = "../../policy"
	testDate       = "2026-12-15"
)

var trRef = Ref{Name: "tr-02102-1", Version: "2026-01"}

func loadFixture(t *testing.T) ([]byte, string) {
	t.Helper()
	raw, err := os.ReadFile("testdata/small.cbom.json")
	if err != nil {
		t.Fatal(err)
	}
	canon, err := canonicalJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canon)
	return canon, "sha256:" + hex.EncodeToString(sum[:])
}

func mustLoad(t *testing.T, root string) *Bundle {
	t.Helper()
	b, err := Load(root, trRef)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return b
}

func evaluate(t *testing.T, b *Bundle, date string) *Result {
	t.Helper()
	bom, digest := loadFixture(t)
	r, err := Evaluate(context.Background(), b, bom, digest, date)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return r
}

func digestOf(t *testing.T, r *Result) string {
	t.Helper()
	d, err := ResultDigest(r)
	if err != nil {
		t.Fatalf("ResultDigest: %v", err)
	}
	return d
}

// copyBundle copies the repository bundle into a temporary policy root.
func copyBundle(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	src := filepath.Join(repoPolicyRoot, trRef.Name)
	dst := filepath.Join(root, trRef.Name)
	if err := os.MkdirAll(dst, 0o750); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			t.Fatalf("unexpected non-regular entry %s in bundle", e.Name())
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestParseRef(t *testing.T) {
	r, err := ParseRef("tr-02102-1@2026-01")
	if err != nil {
		t.Fatal(err)
	}
	if r != trRef || r.String() != "tr-02102-1@2026-01" {
		t.Fatalf("got %+v", r)
	}
	for _, bad := range []string{"", "tr-02102-1", "@2026-01", "tr-02102-1@", "../x@1", "a/b@1", "TR@1", "a@1/2", "a@1@2", "a@.."} {
		if _, err := ParseRef(bad); err == nil {
			t.Errorf("ParseRef(%q) succeeded", bad)
		}
	}
}

func TestLoad(t *testing.T) {
	b := mustLoad(t, repoPolicyRoot)
	if !digestRe.MatchString(b.Digest) {
		t.Fatalf("bad digest %q", b.Digest)
	}
	if _, ok := b.files["rules.rego"]; !ok {
		t.Fatal("rules.rego not loaded")
	}
	if b.query != "data.pqtrail.tr02102_1.findings" {
		t.Fatalf("query = %q", b.query)
	}
	// Stable across loads.
	if b2 := mustLoad(t, repoPolicyRoot); b2.Digest != b.Digest {
		t.Fatalf("digest not stable: %s vs %s", b.Digest, b2.Digest)
	}
	got, err := fingerprint.PackDigest(b.files)
	if err != nil || got != b.Digest {
		t.Fatalf("pack digest %s, bundle %s (%v)", got, b.Digest, err)
	}
}

func TestLoadWrongVersionFails(t *testing.T) {
	_, err := Load(repoPolicyRoot, Ref{Name: "tr-02102-1", Version: "2025-01"})
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("want version mismatch error, got %v", err)
	}
}

func TestLoadUnknownBundleFails(t *testing.T) {
	if _, err := Load(repoPolicyRoot, Ref{Name: "does-not-exist", Version: "1"}); err == nil {
		t.Fatal("want error")
	}
	if _, err := Load(repoPolicyRoot, Ref{Name: "..", Version: "1"}); err == nil {
		t.Fatal("want error for invalid name")
	}
}

func TestLoadRejectsSymlink(t *testing.T) {
	root := copyBundle(t)
	link := filepath.Join(root, trRef.Name, "extra.rego")
	if err := os.Symlink(filepath.Join(root, trRef.Name, "rules.rego"), link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if _, err := Load(root, trRef); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("want symlink error, got %v", err)
	}
}

func TestLoadRejectsSymlinkedBundleDir(t *testing.T) {
	root := copyBundle(t)
	other := t.TempDir()
	if err := os.Rename(filepath.Join(root, trRef.Name), filepath.Join(other, trRef.Name)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, trRef.Name), filepath.Join(root, trRef.Name)); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if _, err := Load(root, trRef); err == nil {
		t.Fatal("want error for symlinked bundle directory")
	}
}

func TestManifestDigestFormat(t *testing.T) {
	files := map[string][]byte{"b.rego": []byte("x"), "a/data.json": []byte("{}")}
	got, err := manifestDigest(files)
	if err != nil {
		t.Fatal(err)
	}
	ha := sha256.Sum256([]byte("{}"))
	hb := sha256.Sum256([]byte("x"))
	manifest := `{"a/data.json":"` + hex.EncodeToString(ha[:]) + `","b.rego":"` + hex.EncodeToString(hb[:]) + `"}`
	// The hand-built manifest must equal the canonical form of itself.
	canon, err := canonicalJSON([]byte(manifest))
	if err != nil || string(canon) != manifest {
		t.Fatalf("manifest not canonical: %s (%v)", canon, err)
	}
	sum := sha256.Sum256([]byte(manifest))
	if want := "sha256:" + hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

type tuple struct{ severity, deadline, rule, asset string }

func TestEvaluateFixture(t *testing.T) {
	b := mustLoad(t, repoPolicyRoot)
	r := evaluate(t, b, testDate)

	if r.Engine != "opa" || r.EngineVersion != "1.23.2" {
		t.Errorf("engine = %s %s", r.Engine, r.EngineVersion)
	}
	if r.Policy != "tr-02102-1" || r.PolicyVersion != "2026-01" || r.PolicyDigest != b.Digest {
		t.Errorf("policy fields = %s %s %s", r.Policy, r.PolicyVersion, r.PolicyDigest)
	}
	_, cbomDigest := loadFixture(t)
	if r.EvaluationDate != testDate || r.CBOMDigest != cbomDigest {
		t.Errorf("date/cbom = %s %s", r.EvaluationDate, r.CBOMDigest)
	}

	want := []tuple{
		{"critical", "", "TR02102-1-ECB", "crypto:aes128ecb"},
		{"critical", "", "TR02102-1-MD5", "crypto:md5"},
		{"high", "", "TR02102-1-RSA-KEYLEN", "crypto:rsa2048"},
		{"medium", "", "TR02102-1-UNRESOLVED", "crypto:unresolved"},
		{"medium", "2031-12-31", "TR02102-1-CLASSIC-KA", "crypto:rsa2048"},
		{"medium", "2031-12-31", "TR02102-1-CLASSIC-KA", "crypto:x25519"},
		{"low", "", "TR02102-1-EC-PARAMS", "crypto:x25519"},
		{"info", "", "TR02102-1-HASH", "crypto:sha256"},
		{"info", "", "TR02102-1-MLKEM", "crypto:mlkem768"},
	}
	got := make([]tuple, 0, len(r.Findings))
	for _, f := range r.Findings {
		got = append(got, tuple{f.Severity, f.Deadline, f.RuleID, f.AssetRef})
	}
	if len(got) != len(want) {
		t.Fatalf("got %d findings, want %d:\n%v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("finding %d = %v, want %v", i, got[i], want[i])
		}
	}

	for _, f := range r.Findings {
		if f.Message == "" || f.Source.Document == "" || f.Source.Version == "" {
			t.Errorf("finding %s/%s lacks message or source: %+v", f.RuleID, f.AssetRef, f)
		}
		switch f.RuleID {
		case "TR02102-1-HASH":
			wantLocs := []Location{{"src/a.ts", 3}, {"src/a.ts", 9}}
			if len(f.Locations) != 2 || f.Locations[0] != wantLocs[0] || f.Locations[1] != wantLocs[1] {
				t.Errorf("sha256 locations = %v, want %v", f.Locations, wantLocs)
			}
		case "TR02102-1-RSA-KEYLEN":
			if f.Source != (Source{"BSI TR-02102-1", "2026-01", "2.3.2", "33"}) {
				t.Errorf("RSA-KEYLEN source = %+v", f.Source)
			}
		}
	}
}

func TestEvaluateEscalatesAfterDeadline(t *testing.T) {
	b := mustLoad(t, repoPolicyRoot)
	r := evaluate(t, b, "2032-01-01")
	n := 0
	for _, f := range r.Findings {
		if f.RuleID == "TR02102-1-CLASSIC-KA" {
			n++
			if f.Severity != "critical" {
				t.Errorf("%s on %s: severity %s, want critical", f.RuleID, f.AssetRef, f.Severity)
			}
		}
	}
	if n != 2 {
		t.Fatalf("want 2 CLASSIC-KA findings, got %d", n)
	}
}

func TestResultDigestDeterministic(t *testing.T) {
	b := mustLoad(t, repoPolicyRoot)
	first := digestOf(t, evaluate(t, b, testDate))
	for i := range 20 {
		bi := mustLoad(t, repoPolicyRoot)
		if d := digestOf(t, evaluate(t, bi, testDate)); d != first {
			t.Fatalf("run %d: digest %s != %s", i, d, first)
		}
	}
}

func TestResultDigestChangesWithDate(t *testing.T) {
	b := mustLoad(t, repoPolicyRoot)
	d1 := digestOf(t, evaluate(t, b, testDate))
	d2 := digestOf(t, evaluate(t, b, "2026-12-16"))
	if d1 == d2 {
		t.Fatal("different evaluation dates produced the same result digest")
	}
}

func TestModifiedRegoChangesDigests(t *testing.T) {
	orig := mustLoad(t, repoPolicyRoot)
	root := copyBundle(t)
	copied := mustLoad(t, root)
	if copied.Digest != orig.Digest {
		t.Fatalf("copied bundle digest %s != %s", copied.Digest, orig.Digest)
	}

	p := filepath.Join(root, trRef.Name, "rules.rego")
	src, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	mod := strings.Replace(string(src), `"TR02102-1-MD5", "critical"`, `"TR02102-1-MD5", "low"`, 1)
	if mod == string(src) {
		t.Fatal("rule text to modify not found")
	}
	if err := os.WriteFile(p, []byte(mod), 0o600); err != nil {
		t.Fatal(err)
	}
	changed := mustLoad(t, root)
	if changed.Digest == orig.Digest {
		t.Fatal("modified rego file did not change the policy digest")
	}
	if digestOf(t, evaluate(t, changed, testDate)) == digestOf(t, evaluate(t, orig, testDate)) {
		t.Fatal("modified rego file did not change the result digest")
	}

	// A comment-only change does not alter findings but must alter PolicyDigest.
	if err := os.WriteFile(p, append(src, []byte("\n# comment\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if commented := mustLoad(t, root); commented.Digest == orig.Digest {
		t.Fatal("comment change did not change the policy digest")
	}
}

func TestTestFilesNotEvaluatedButDigested(t *testing.T) {
	root := copyBundle(t)
	p := filepath.Join(root, trRef.Name, "rules_test.rego")
	// A broken test file must not affect evaluation, but must affect the digest.
	if err := os.WriteFile(p, []byte("this is not rego"), 0o600); err != nil {
		t.Fatal(err)
	}
	b := mustLoad(t, root)
	if b.Digest == mustLoad(t, repoPolicyRoot).Digest {
		t.Fatal("test file change did not change digest")
	}
	_ = evaluate(t, b, testDate)
}

func TestEvaluateRejectsBadInput(t *testing.T) {
	b := mustLoad(t, repoPolicyRoot)
	bom, digest := loadFixture(t)
	ctx := context.Background()
	if _, err := Evaluate(ctx, b, bom, digest, "2026-13-01"); err == nil {
		t.Error("invalid date accepted")
	}
	if _, err := Evaluate(ctx, b, bom, digest, "15.12.2026"); err == nil {
		t.Error("non-ISO date accepted")
	}
	if _, err := Evaluate(ctx, b, bom, "sha256:"+strings.Repeat("0", 64), testDate); err == nil {
		t.Error("mismatching CBOM digest accepted")
	}
	if _, err := Evaluate(ctx, b, bom, "md5:x", testDate); err == nil {
		t.Error("malformed CBOM digest accepted")
	}
	if _, err := Evaluate(ctx, &Bundle{Ref: trRef}, bom, digest, testDate); err == nil {
		t.Error("bundle not created by Load accepted")
	}
	notObj := []byte(`[1]`)
	sum := sha256.Sum256(notObj)
	if _, err := Evaluate(ctx, b, notObj, "sha256:"+hex.EncodeToString(sum[:]), testDate); err == nil {
		t.Error("non-object CBOM accepted")
	}
}

func TestEmptyFindingsDigest(t *testing.T) {
	r := &Result{Engine: "opa"}
	d1 := digestOf(t, r)
	r.Findings = []Finding{}
	if d2 := digestOf(t, r); d1 != d2 {
		t.Fatal("nil and empty findings must hash identically")
	}
}

func TestCanonicalJSON(t *testing.T) {
	cases := map[string]string{
		`{"b":1,"a":[true,null,"x"]}`:        `{"a":[true,null,"x"],"b":1}`,
		`{"s":"<>&\u2028é\u0001\n\""}`:       "{\"s\":\"<>&\u2028é\\u0001\\n\\\"\"}",
		` { "k" : { "z" : 0 , "y" : -3 } } `: `{"k":{"y":-3,"z":0}}`,
		// Full RFC 8785 number serialisation (internal/jcs), not integers only.
		`{"a":1.5}`: `{"a":1.5}`,
		`{"a":1e3}`: `{"a":1000}`,
	}
	for in, want := range cases {
		got, err := canonicalJSON([]byte(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if string(got) != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
	for _, bad := range []string{`{"a":1}{}`, `{"a":1,"a":2}`, "{\"a\":\"\xff\"}"} {
		if _, err := canonicalJSON([]byte(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestNondeterministicBuiltinsRejected(t *testing.T) {
	root := copyBundle(t)
	extra := "package pqtrail.tr02102_1\n\nnow := time.now_ns()\n"
	if err := os.WriteFile(filepath.Join(root, trRef.Name, "clock.rego"), []byte(extra), 0o600); err != nil {
		t.Fatal(err)
	}
	b := mustLoad(t, root)
	bom, digest := loadFixture(t)
	if _, err := Evaluate(context.Background(), b, bom, digest, testDate); err == nil {
		t.Fatal("policy using time.now_ns compiled")
	}
}

func TestProtectionNeedRecordedAndValidated(t *testing.T) {
	b, err := Load(filepath.Join("..", "..", "policy"), Ref{Name: "tr-02102-1", Version: "2026-01"})
	if err != nil {
		t.Fatal(err)
	}
	bom := []byte(`{"bomFormat":"CycloneDX","components":[{"bom-ref":"crypto:x","cryptoProperties":{"algorithmProperties":{"algorithmFamily":"ECDH","ellipticCurve":"other/Curve25519","nistQuantumSecurityLevel":0,"primitive":"key-agree"},"assetType":"algorithm"},"name":"X25519","type":"cryptographic-asset"}],"specVersion":"1.7"}`)
	sum := sha256.Sum256(bom)
	d := "sha256:" + hex.EncodeToString(sum[:])
	normal, err := EvaluateWith(context.Background(), b, bom, d, "2026-12-15", Params{})
	if err != nil {
		t.Fatal(err)
	}
	vh, err := EvaluateWith(context.Background(), b, bom, d, "2026-12-15", Params{ProtectionNeed: "very-high"})
	if err != nil {
		t.Fatal(err)
	}
	if vh.ProtectionNeed != "very-high" || normal.ProtectionNeed != "" {
		t.Fatal("protection need not recorded")
	}
	has := func(r *Result, id string) bool {
		for _, f := range r.Findings {
			if f.RuleID == id {
				return true
			}
		}
		return false
	}
	if has(normal, "TR02102-1-CLASSIC-KA-VH") || !has(vh, "TR02102-1-CLASSIC-KA-VH") {
		t.Fatalf("very-high rule: normal=%v vh=%v", has(normal, "TR02102-1-CLASSIC-KA-VH"), has(vh, "TR02102-1-CLASSIC-KA-VH"))
	}
	dn, _ := ResultDigest(normal)
	dv, _ := ResultDigest(vh)
	if dn == dv {
		t.Fatal("digest must differ")
	}
	if _, err := EvaluateWith(context.Background(), b, bom, d, "2026-12-15", Params{ProtectionNeed: "high"}); err == nil {
		t.Fatal("invalid protection need accepted")
	}
}
