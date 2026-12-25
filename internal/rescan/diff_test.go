package rescan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
	"pqtrail/internal/fingerprint"
)

const (
	ruleMD5  = "RULE-MD5"
	ruleSHA1 = "RULE-SHA1"
	content  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	snippet  = "sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312"
)

func TestDiffClassifiesNewResolvedUnchangedByFingerprint(t *testing.T) {
	prev := scan(t, "scan-a", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"}, findingSpec{ruleSHA1, "crypto:sha1", "b.js", 4, "high"})
	next := scan(t, "scan-b", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 99, "critical"}, findingSpec{"RULE-RSA", "crypto:rsa", "c.js", 1, "medium"})

	got, err := Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	if got.Incomplete {
		t.Fatal("complete scan marked incomplete")
	}
	if len(got.Unchanged) != 1 || got.Unchanged[0].RuleID != ruleMD5 {
		t.Fatalf("unchanged %+v", got.Unchanged)
	}
	if len(got.Resolved) != 1 || got.Resolved[0].RuleID != ruleSHA1 {
		t.Fatalf("resolved %+v", got.Resolved)
	}
	if len(got.New) != 1 || got.New[0].RuleID != "RULE-RSA" {
		t.Fatalf("new %+v", got.New)
	}
	if len(got.Unverified) != 0 {
		t.Fatalf("unverified %+v", got.Unverified)
	}
	if got.Unchanged[0].Fingerprint == "" || !strings.HasPrefix(got.Unchanged[0].Fingerprint, "sha256:") {
		t.Fatalf("fingerprint %q", got.Unchanged[0].Fingerprint)
	}
}

func TestDiffKeysByFingerprintNotLineNumber(t *testing.T) {
	prev := scan(t, "scan-a", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 3, "critical"})
	next := scan(t, "scan-b", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 80, "critical"})
	got, err := Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Unchanged) != 1 || len(got.New) != 0 || len(got.Resolved) != 0 {
		t.Fatalf("line move classified as %+v", got)
	}
}

// With other policies the diff would call resolved what only the rules changed.
func TestSamePolicies(t *testing.T) {
	set := func(policies ...string) Scan {
		var results []string
		for _, p := range policies {
			f := strings.Split(p, " ")
			results = append(results, `{"policy":"`+f[0]+`","policyVersion":"`+f[1]+`","policyDigest":"`+f[2]+`","findings":[]}`)
		}
		return Scan{Evaluation: []byte(`{"version":"x","results":[` + strings.Join(results, ",") + `]}`)}
	}
	single := Scan{Evaluation: []byte(`{"policy":"p","policyVersion":"1","policyDigest":"d1","findings":[]}`)}
	for _, tc := range []struct {
		name       string
		prev, next Scan
		want       error
	}{
		{"same", set("p 1 d1", "q 1 d2"), set("q 1 d2", "p 1 d1"), nil},
		{"single result and set", single, set("p 1 d1"), nil},
		{"other version", set("p 1 d1"), set("p 2 d3"), ErrOtherPolicies},
		{"other content", set("p 1 d1"), set("p 1 d3"), ErrOtherPolicies},
		{"one more", set("p 1 d1"), set("p 1 d1", "q 1 d2"), ErrOtherPolicies},
		{"no JSON", set("p 1 d1"), Scan{Evaluation: []byte("{")}, ErrMalformed},
	} {
		if err := SamePolicies(tc.prev, tc.next); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestDiffIncompleteMissingFindingIsUnverified(t *testing.T) {
	prev := scan(t, "scan-a", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next := scan(t, "scan-b", false, findingSpec{ruleSHA1, "crypto:sha1", "b.js", 2, "high"})
	got, err := Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Incomplete {
		t.Fatal("unresolved crypto asset did not mark the scan incomplete")
	}
	if len(got.Resolved) != 0 {
		t.Fatalf("incomplete scan marked resolved: %+v", got.Resolved)
	}
	if len(got.Unverified) != 1 || got.Unverified[0].RuleID != ruleMD5 {
		t.Fatalf("unverified %+v", got.Unverified)
	}
	if len(got.New) != 1 || got.New[0].RuleID != ruleSHA1 {
		t.Fatalf("new %+v", got.New)
	}
}

func TestDiffFileComponentWithoutResolutionIsComplete(t *testing.T) {
	prev := scan(t, "scan-a", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next := scan(t, "scan-b", true)
	got, err := Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	if got.Incomplete {
		t.Fatal("file component without pqtrail:resolution made the scan incomplete")
	}
	if len(got.Resolved) != 1 {
		t.Fatalf("resolved %+v", got.Resolved)
	}
}

func TestDiffRejectsIdenticalScanIDs(t *testing.T) {
	prev := scan(t, "same-id", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next := scan(t, "same-id", true, findingSpec{ruleSHA1, "crypto:sha1", "b.js", 2, "high"})
	_, err := Diff(prev, next)
	if !errors.Is(err, ErrIdenticalScanID) {
		t.Fatalf("identical scan ids: %v", err)
	}
}

func TestDiffRejectsIdenticalPackageBytes(t *testing.T) {
	pkg := []byte("same-package-bytes")
	prev := scan(t, ScanIDFromPackage(pkg), true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next := scan(t, "other-id", true, findingSpec{ruleSHA1, "crypto:sha1", "b.js", 2, "high"})
	prev.Package = pkg
	next.Package = pkg
	_, err := Diff(prev, next)
	if !errors.Is(err, ErrSamePackage) && !errors.Is(err, ErrIdenticalScanID) {
		t.Fatalf("same package bytes: %v", err)
	}
}

func TestDiffRejectsTamperedFingerprint(t *testing.T) {
	prev := scan(t, "scan-a", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next := scan(t, "scan-b", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next.CBOM = tamperFingerprint(t, next.CBOM, ruleMD5)
	_, err := Diff(prev, next)
	if !errors.Is(err, ErrTamperedFingerprint) {
		t.Fatalf("tampered fingerprint: %v", err)
	}
}

func TestDiffRejectsTruncatedJSON(t *testing.T) {
	prev := scan(t, "scan-a", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next := scan(t, "scan-b", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next.CBOM = next.CBOM[:len(next.CBOM)/2]
	if _, err := Diff(prev, next); !errors.Is(err, ErrMalformed) {
		t.Fatalf("truncated cbom: %v", err)
	}
	next = scan(t, "scan-b", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next.Evaluation = []byte(`{"results":[`)
	if _, err := Diff(prev, next); !errors.Is(err, ErrMalformed) {
		t.Fatalf("truncated evaluation: %v", err)
	}
}

func TestStatementIsDeterministicAndStrict(t *testing.T) {
	prev := scan(t, "scan-a", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next := scan(t, "scan-b", true, findingSpec{ruleSHA1, "crypto:sha1", "b.js", 2, "high"})
	diff, err := Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	a, err := StatementBytes(diff)
	if err != nil {
		t.Fatal(err)
	}
	b, err := StatementBytes(diff)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("statement bytes were not deterministic")
	}
	if !bytes.Contains(a, []byte(PredicateType)) {
		t.Fatalf("predicate type missing: %s", a)
	}
	parsed, err := ParseStatement(a)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.PreviousScanID != "scan-a" || parsed.NewScanID != "scan-b" {
		t.Fatalf("parsed ids %+v", parsed)
	}

	if _, err := ParseStatement(a[:len(a)/2]); !errors.Is(err, ErrMalformed) {
		t.Fatalf("truncated statement: %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(a, &raw); err != nil {
		t.Fatal(err)
	}
	raw["extra"] = true
	extra, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseStatement(extra); !errors.Is(err, ErrMalformed) {
		t.Fatalf("extra field: %v", err)
	}
}

func TestParseStatementRejectsIncompleteMarkedResolved(t *testing.T) {
	prev := scan(t, "scan-a", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next := scan(t, "scan-b", false)
	diff, err := Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Unverified) != 1 || len(diff.Resolved) != 0 {
		t.Fatalf("setup %+v", diff)
	}
	diff.Resolved = diff.Unverified
	diff.Unverified = nil
	raw, err := StatementBytes(diff)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseStatement(raw); !errors.Is(err, ErrIncompleteResolved) {
		t.Fatalf("incomplete marked resolved: %v", err)
	}
}

func TestSignAndAppendUseBuiltStatementBytes(t *testing.T) {
	prev := scan(t, "scan-a", true, findingSpec{ruleMD5, "crypto:md5", "a.js", 10, "critical"})
	next := scan(t, "scan-b", true)
	diff, err := Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := StatementBytes(diff)
	if err != nil {
		t.Fatal(err)
	}
	signer := &stubSigner{}
	env, err := Sign(stmt, signer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signer.got, stmt) {
		t.Fatal("signer did not receive the statement bytes")
	}
	app := &stubAppender{}
	if err := Append(env, app); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(app.got, env) {
		t.Fatal("appender did not receive the envelope bytes")
	}
}

type findingSpec struct {
	rule, ref, path string
	line            int
	severity        string
}

func scan(t *testing.T, id string, complete bool, findings ...findingSpec) Scan {
	t.Helper()
	bom, eval := documents(t, complete, findings...)
	return Scan{ID: id, CBOM: bom, Evaluation: eval}
}

func documents(t *testing.T, complete bool, findings ...findingSpec) ([]byte, []byte) {
	t.Helper()
	comps := []cbom.Component{{
		Type:   cbom.TypeFile,
		BOMRef: "file:a.js",
		Name:   "a.js",
	}}
	evalFindings := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		line := f.line
		c := cbom.Component{
			Type:   cbom.TypeCryptoAsset,
			BOMRef: f.ref,
			Name:   f.rule,
			Properties: []cbom.Property{
				{Name: cbom.PropSource, Value: "jsts"},
				{Name: fingerprint.PropRuleContent + "." + f.rule, Value: content},
			},
			Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{{
				Location:          f.path,
				Line:              &line,
				AdditionalContext: "pqtrail:snippet=" + snippet,
			}}},
		}
		if complete {
			c.Properties = append(c.Properties, cbom.Property{Name: cbom.PropResolution, Value: "resolved"})
		} else {
			c.Properties = append(c.Properties, cbom.Property{Name: cbom.PropResolution, Value: "unresolved"})
		}
		locs, err := fingerprint.FromComponent(c)
		if err != nil {
			t.Fatal(err)
		}
		fp, err := fingerprint.Fingerprint(c.BOMRef, f.rule, content, locs)
		if err != nil {
			t.Fatal(err)
		}
		c.Properties = append(c.Properties, cbom.Property{Name: fingerprint.PropFindingFingerprint, Value: f.rule + " " + fp})
		comps = append(comps, c)
		evalFindings = append(evalFindings, map[string]any{
			"ruleId": f.rule, "severity": f.severity, "deadline": "", "message": f.rule,
			"assetRef": f.ref, "source": map[string]string{"document": "t", "version": "1", "section": "1", "page": "1"},
			"locations": []map[string]any{{"location": f.path, "line": f.line}},
		})
	}
	if len(findings) == 0 {
		line := 1
		res := "resolved"
		if !complete {
			res = "unresolved"
		}
		c := cbom.Component{
			Type:   cbom.TypeCryptoAsset,
			BOMRef: "crypto:aes",
			Name:   "AES",
			Properties: []cbom.Property{
				{Name: cbom.PropSource, Value: "jsts"},
				{Name: cbom.PropResolution, Value: res},
			},
			Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{{
				Location: "a.js", Line: &line, AdditionalContext: "pqtrail:snippet=" + snippet,
			}}},
		}
		comps = append(comps, c)
	}
	bom := cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.7", Components: comps}
	rawBOM, err := cbom.Marshal(&bom)
	if err != nil {
		t.Fatal(err)
	}
	eval := map[string]any{
		"results": []map[string]any{{
			"policy": "test-pack", "findings": evalFindings,
		}},
	}
	rawEval, err := json.Marshal(eval)
	if err != nil {
		t.Fatal(err)
	}
	return rawBOM, rawEval
}

func tamperFingerprint(t *testing.T, raw []byte, rule string) []byte {
	t.Helper()
	bom, err := cbom.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	fake := "sha256:" + strings.Repeat("ab", 32)
	for i := range bom.Components {
		for j, p := range bom.Components[i].Properties {
			if p.Name == fingerprint.PropFindingFingerprint && strings.HasPrefix(p.Value, rule+" ") {
				bom.Components[i].Properties[j].Value = rule + " " + fake
			}
		}
	}
	out, err := cbom.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestScanIDFromPackageMatchesSHA256(t *testing.T) {
	pkg := []byte("pkg")
	sum := sha256.Sum256(pkg)
	if got := ScanIDFromPackage(pkg); got != hex.EncodeToString(sum[:]) {
		t.Fatalf("scan id %s", got)
	}
}

type stubSigner struct{ got []byte }

func (s *stubSigner) Sign(statement []byte) ([]byte, error) {
	s.got = append([]byte(nil), statement...)
	return append([]byte("env:"), statement...), nil
}

type stubAppender struct{ got []byte }

func (a *stubAppender) Append(envelope []byte) error {
	a.got = append([]byte(nil), envelope...)
	return nil
}
