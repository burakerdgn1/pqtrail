package cbomkit

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"pqtrail/internal/policy"
)

// pr467Versions are the pack versions that took over the classification block
// of tr-02102-1@2026-01.2 (review of CBOMkit PR 467), next to the version
// before each.
var pr467Versions = []struct{ old, next policy.Ref }{
	{policy.Ref{Name: "bafin-am-11-2026", Version: "2026-12-07.1"}, policy.Ref{Name: "bafin-am-11-2026", Version: "2026-12-07.2"}},
	{policy.Ref{Name: "pqc-leitlinie-de", Version: "2026-09-11"}, policy.Ref{Name: "pqc-leitlinie-de", Version: "2026-09-11.1"}},
	{policy.Ref{Name: "bsi-ecc-hinweis", Version: "2026-12-18"}, policy.Ref{Name: "bsi-ecc-hinweis", Version: "2026-12-18.1"}},
}

// pr467CBOM holds the inputs of docs/upstream/cbomkit-pr467-repro.md, items 2,
// 5 and 6, and valid assets of the same kind, in the CycloneDX 1.6 shape that
// CBOMkit sends.
func pr467CBOM(t *testing.T) []byte {
	t.Helper()
	withOID := func(a map[string]any, oid string) map[string]any {
		a["cryptoProperties"].(map[string]any)["oid"] = oid
		return a
	}
	withCurve := func(a map[string]any, curve string) map[string]any {
		a["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)["curve"] = curve
		return a
	}
	raw, err := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6",
		"components": []any{
			withOID(asset("2-rsa-oid", "ML-KEM-768", "kem"), "1.2.840.113549.1.1.1"),
			asset("2-kem-signature", "ML-KEM-768", "signature"),
			asset("2-dsa-kem", "ML-DSA-65", "kem"),
			withCurve(asset("5-edwards25519", "Ed25519", "signature"), "Edwards25519"),
			withCurve(asset("5-edwards448", "Ed448", "signature"), "Edwards448"),
			asset("6-ecdsa-kem", "ECDSA+ML-KEM-768", "kem"),
			asset("6-ecdh-signature", "ECDH+ML-DSA-65", "signature"),
			asset("valid-mlkem", "ML-KEM-768", "kem"),
			withOID(asset("valid-mlkem-oid", "ML-KEM-768", "kem"), "2.16.840.1.101.3.4.4.2"),
			asset("valid-mldsa", "ML-DSA-65", "signature"),
			asset("valid-hybrid-kem", "X25519+ML-KEM-768", "kem"),
			asset("valid-registered", "X25519MLKEM768", "kem"),
			asset("valid-hybrid-signature", "Ed25519+ML-DSA-65", "signature"),
			withCurve(asset("valid-ed25519", "Ed25519", "signature"), "Ed25519"),
			withCurve(asset("valid-ed448", "Ed448", "signature"), "Ed448"),
			asset("valid-contradiction", "ML-KEM-768", "hash"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// changedRefs: the assets whose findings differ between two pack versions.
func changedRefs(t *testing.T, old, next policy.Ref, cbom []byte) []string {
	t.Helper()
	before, after := pqtrailFindings(t, old, cbom), pqtrailFindings(t, next, cbom)
	refs := map[string]bool{}
	for f := range before {
		if !after[f] {
			refs[f.bomRef] = true
		}
	}
	for f := range after {
		if !before[f] {
			refs[f.bomRef] = true
		}
	}
	var out []string
	for r := range refs {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// TestPR467VersionsChangeOnlyTheReportedAssets: the new pack versions change
// the findings of the contradictory assets of items 2 and 6 and, for the
// elliptic-curve note, of the Edwards curve names of item 5. On every other
// asset, of the corpus and of the other test CBOMs, every finding stays.
func TestPR467VersionsChangeOnlyTheReportedAssets(t *testing.T) {
	t.Parallel()
	items26 := "2-dsa-kem 2-kem-signature 2-rsa-oid 6-ecdh-signature 6-ecdsa-kem"
	want := map[string]map[string]string{
		"bafin-am-11-2026": {"pr467": items26},
		"pqc-leitlinie-de": {"pr467": items26},
		// The note does not judge post-quantum assets, so only the classical
		// reading of item 6 and the curve names of item 5 show.
		"bsi-ecc-hinweis": {"pr467": "5-edwards25519 6-ecdh-signature 6-ecdsa-kem", "keycloak": "ed25519"},
	}
	inputs := cboms(t)
	inputs["pr467"] = pr467CBOM(t)
	inputs["keycloak"] = []byte(keycloakLikeCBOM)
	for _, v := range pr467Versions {
		for name, data := range inputs {
			got := strings.Join(changedRefs(t, v.old, v.next, data), " ")
			if w := want[v.next.Name][name]; got != w {
				t.Errorf("%s -> %s, %s: changed assets %q, want %q", v.old, v.next, name, got, w)
			}
		}
	}
}

// The new versions report every contradictory asset of items 2 and 6 and no
// longer call a mismatched pair a hybrid.
func TestPR467VersionsRejectContradictions(t *testing.T) {
	data := pr467CBOM(t)
	for _, tc := range []struct {
		ref  policy.Ref
		want map[string]string
	}{
		{pr467Versions[0].next, map[string]string{
			"2-rsa-oid": "BAFIN-AM-INVENTORY", "2-kem-signature": "BAFIN-AM-INVENTORY", "2-dsa-kem": "BAFIN-AM-INVENTORY",
			"6-ecdsa-kem": "BAFIN-AM-INVENTORY BAFIN-AM-MIGRATION", "6-ecdh-signature": "BAFIN-AM-INVENTORY BAFIN-AM-MIGRATION",
			"5-edwards25519": "BAFIN-AM-MIGRATION", "5-edwards448": "BAFIN-AM-MIGRATION",
			"valid-hybrid-kem": "BAFIN-AM-HYBRID", "valid-registered": "BAFIN-AM-HYBRID", "valid-hybrid-signature": "BAFIN-AM-HYBRID",
			"valid-ed25519": "BAFIN-AM-MIGRATION", "valid-ed448": "BAFIN-AM-MIGRATION", "valid-contradiction": "BAFIN-AM-INVENTORY",
		}},
		{pr467Versions[1].next, map[string]string{
			"2-rsa-oid": "LEITLINIE-NOT-ASSESSED", "2-kem-signature": "LEITLINIE-NOT-ASSESSED", "2-dsa-kem": "LEITLINIE-NOT-ASSESSED",
			"6-ecdsa-kem": "LEITLINIE-MEDIUM-RISK LEITLINIE-NOT-ASSESSED", "6-ecdh-signature": "LEITLINIE-MEDIUM-RISK LEITLINIE-NOT-ASSESSED",
			"5-edwards25519": "LEITLINIE-MEDIUM-RISK", "5-edwards448": "LEITLINIE-MEDIUM-RISK",
			"valid-ed25519": "LEITLINIE-MEDIUM-RISK", "valid-ed448": "LEITLINIE-MEDIUM-RISK", "valid-contradiction": "LEITLINIE-NOT-ASSESSED",
		}},
		{pr467Versions[2].next, map[string]string{
			"6-ecdsa-kem": "BSI-ECC-CURVE-UNKNOWN", "6-ecdh-signature": "BSI-ECC-CURVE-UNKNOWN",
			"5-edwards25519": "BSI-ECC-CURVE25519", "valid-ed25519": "BSI-ECC-CURVE25519",
		}},
	} {
		rules := map[string][]string{}
		for f := range pqtrailFindings(t, tc.ref, data) {
			rules[f.bomRef] = append(rules[f.bomRef], f.rule)
		}
		got := map[string]string{}
		for ref, r := range rules {
			sort.Strings(r)
			got[ref] = strings.Join(r, " ")
		}
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s:\n got %v\nwant %v", tc.ref, got, tc.want)
		}
	}
}
