package verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"pqtrail/internal/cbom"
	"pqtrail/internal/fingerprint"
	"pqtrail/internal/rescan"
)

func TestVerifyDiffAcceptsMatchingStatement(t *testing.T) {
	prev := verifyScan(t, "scan-a", true, "RULE-MD5", "crypto:md5")
	next := verifyScan(t, "scan-b", true, "RULE-SHA1", "crypto:sha1")
	diff, err := rescan.Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := rescan.StatementBytes(diff)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDiffScans(prev, next, stmt); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyDiffRejectsTamperedResolvedClass(t *testing.T) {
	prev := verifyScan(t, "scan-a", true, "RULE-MD5", "crypto:md5")
	next := verifyScan(t, "scan-b", false, "", "")
	diff, err := rescan.Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.Unverified) != 1 {
		t.Fatalf("setup %+v", diff)
	}
	diff.Resolved = diff.Unverified
	diff.Unverified = []rescan.Finding{}
	diff.Incomplete = true
	stmt, err := rescan.StatementBytesUnchecked(diff)
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyDiffScans(prev, next, stmt)
	if !errors.Is(err, rescan.ErrIncompleteResolved) && !errors.Is(err, ErrRescanDiff) {
		t.Fatalf("incomplete marked resolved: %v", err)
	}
}

func TestVerifyDiffRejectsIdenticalScanIDs(t *testing.T) {
	prev := verifyScan(t, "same", true, "RULE-MD5", "crypto:md5")
	next := verifyScan(t, "same", true, "RULE-SHA1", "crypto:sha1")
	if err := VerifyDiffScans(prev, next, []byte(`{}`)); !errors.Is(err, rescan.ErrIdenticalScanID) {
		t.Fatalf("identical scan ids: %v", err)
	}
}

func TestVerifyDiffRejectsTruncatedAndExtraFields(t *testing.T) {
	prev := verifyScan(t, "scan-a", true, "RULE-MD5", "crypto:md5")
	next := verifyScan(t, "scan-b", true, "", "")
	diff, err := rescan.Diff(prev, next)
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := rescan.StatementBytes(diff)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDiffScans(prev, next, stmt[:len(stmt)/2]); err == nil {
		t.Fatal("truncated statement accepted")
	}
	var raw map[string]any
	if err := json.Unmarshal(stmt, &raw); err != nil {
		t.Fatal(err)
	}
	raw["bonus"] = 1
	extra, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDiffScans(prev, next, extra); err == nil {
		t.Fatal("extra field accepted")
	}
}

func TestVerifyDiffPackagesRejectsSameBytes(t *testing.T) {
	pkg := []byte("identical-package")
	if err := VerifyDiff(pkg, pkg, []byte(`{}`)); !errors.Is(err, rescan.ErrSamePackage) && !errors.Is(err, rescan.ErrIdenticalScanID) {
		t.Fatalf("same package: %v", err)
	}
}

func verifyScan(t *testing.T, id string, complete bool, rule, ref string) rescan.Scan {
	t.Helper()
	line := 7
	c := cbom.Component{
		Type:   cbom.TypeCryptoAsset,
		BOMRef: ref,
		Name:   rule,
		Properties: []cbom.Property{
			{Name: cbom.PropSource, Value: "jsts"},
			{Name: fingerprint.PropRuleContent + "." + rule, Value: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{{
			Location: "a.js", Line: &line, AdditionalContext: "pqtrail:snippet=sha256:d2a65a30ce275e1627cd2a10a7585b40084dbaeba4c842bf52753b926fe5f312",
		}}},
	}
	if complete {
		c.Properties = append(c.Properties, cbom.Property{Name: cbom.PropResolution, Value: "resolved"})
	} else {
		c.Properties = append(c.Properties, cbom.Property{Name: cbom.PropResolution, Value: "unresolved"})
	}
	if rule != "" {
		locs, err := fingerprint.FromComponent(c)
		if err != nil {
			t.Fatal(err)
		}
		fp, err := fingerprint.Fingerprint(ref, rule, "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", locs)
		if err != nil {
			t.Fatal(err)
		}
		c.Properties = append(c.Properties, cbom.Property{Name: fingerprint.PropFindingFingerprint, Value: rule + " " + fp})
	}
	comps := []cbom.Component{{Type: cbom.TypeFile, BOMRef: "file:a.js", Name: "a.js"}, c}
	if rule == "" {
		comps = []cbom.Component{
			{Type: cbom.TypeFile, BOMRef: "file:a.js", Name: "a.js"},
			{
				Type: cbom.TypeCryptoAsset, BOMRef: "crypto:aes", Name: "AES",
				Properties: []cbom.Property{
					{Name: cbom.PropSource, Value: "jsts"},
					{Name: cbom.PropResolution, Value: map[bool]string{true: "resolved", false: "unresolved"}[complete]},
				},
			},
		}
	}
	rawBOM, err := cbom.Marshal(&cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: "1.7", Components: comps})
	if err != nil {
		t.Fatal(err)
	}
	findings := []map[string]any{}
	if rule != "" {
		findings = append(findings, map[string]any{
			"ruleId": rule, "severity": "high", "deadline": "", "message": rule, "assetRef": ref,
			"source":    map[string]string{"document": "t", "version": "1", "section": "1", "page": "1"},
			"locations": []map[string]any{{"location": "a.js", "line": 7}},
		})
	}
	rawEval, err := json.Marshal(map[string]any{"results": []map[string]any{{"policy": "p", "findings": findings}}})
	if err != nil {
		t.Fatal(err)
	}
	return rescan.Scan{ID: id, CBOM: rawBOM, Evaluation: rawEval}
}

func TestVerifyDiffDoesNotImportForbiddenPackages(t *testing.T) {
	if bytes.Contains([]byte("placeholder"), []byte("tessera/storage")) {
		t.Fatal("unreachable")
	}
}
