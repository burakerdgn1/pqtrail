package evalset

import (
	"testing"

	"pqtrail/internal/cbom"
)

const bafinCertificates = "bafin-am-11-2026@2026-12-07.1"

// bafinClassification changed only the classification (CBOMkit PR 467) and
// keeps the certificate dates of bafinCertificates.
const bafinClassification = "bafin-am-11-2026@2026-12-07.2"

// Audit İ4-03: with the default context, an ECDSA key had to be migrated by
// 2030 and a certificate with the same algorithm by 2035, because Mosca's
// inequality left certificates and key files out. The published pack version
// keeps that, so that its evidence reproduces; the later one treats all alike.
func TestCertificateGetsTheDateOfItsAlgorithm(t *testing.T) {
	b, err := cbom.Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[
		{"type":"cryptographic-asset","bom-ref":"key","name":"ECDSA-P-256","cryptoProperties":{"assetType":"algorithm",
			"algorithmProperties":{"primitive":"signature","algorithmFamily":"ECDSA"}}},
		{"type":"cryptographic-asset","bom-ref":"cert","name":"X.509 ECDSA-SHA-256","cryptoProperties":{"assetType":"certificate"}},
		{"type":"cryptographic-asset","bom-ref":"file","name":"private-key ECDSA-P-256","cryptoProperties":{"assetType":"related-crypto-material",
			"relatedCryptoMaterialProperties":{"type":"private-key"}}},
		{"type":"cryptographic-asset","bom-ref":"named","name":"ecdsaWithSHA256","cryptoProperties":{"assetType":"certificate"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	bom, err := cbom.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	in := Input{BOM: bom, BOMDigest: digest(bom), Date: "2026-12-24"}
	for _, tc := range []struct {
		ref, version, key, others string
	}{
		{bafin, Version, "2030-12-31", "2035-12-31"},
		{bafinCertificates, VersionAllAssets, "2030-12-31", "2030-12-31"},
		{bafinClassification, VersionAllAssets, "2030-12-31", "2030-12-31"},
	} {
		o := runSet(t, in, tc.ref)
		if o.Set.Version != tc.version {
			t.Errorf("%s: set version %s, want %s", tc.ref, o.Set.Version, tc.version)
		}
		got := map[string]string{}
		for _, f := range o.Set.Results[0].Findings {
			if f.RuleID == "BAFIN-AM-PRIORITY" || f.RuleID == "BAFIN-AM-MIGRATION" {
				got[f.AssetRef] += f.Deadline
			}
		}
		if got["key"] != tc.key {
			t.Errorf("%s: algorithm %s, want %s", tc.ref, got["key"], tc.key)
		}
		for _, ref := range []string{"cert", "file", "named"} {
			if got[ref] != tc.others {
				t.Errorf("%s: %s %s, want %s", tc.ref, ref, got[ref], tc.others)
			}
		}
		s, err := Parse(o.JSON)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := s.Reproduce(t.Context(), policyRoot, bom, in.BOMDigest); err != nil || again.Digest != o.Digest {
			t.Errorf("%s does not reproduce: %v", tc.ref, err)
		}
	}
}

// A profile is recorded in both formats that can have one.
func TestProfileWithCertificates(t *testing.T) {
	in := input(t)
	for spec, version := range map[string]string{"de-finance@2026-12": VersionProfile, "de-finance@2027-01": VersionAllAssets} {
		p, refs, err := LoadProfile(policyRoot, spec)
		if err != nil {
			t.Errorf("%s: %v", spec, err)
			continue
		}
		in.Profile = p
		o, err := Run(t.Context(), policyRoot, refs, in)
		if err != nil {
			t.Fatal(err)
		}
		s, err := Parse(o.JSON)
		if err != nil || s.Version != version || s.Profile == nil || *s.Profile != *p {
			t.Errorf("%s: %+v, %v, want a set of version %s with the profile", spec, s, err, version)
			continue
		}
		if _, err := s.Reproduce(t.Context(), policyRoot, in.BOM, in.BOMDigest); err != nil {
			t.Errorf("%s does not reproduce: %v", spec, err)
		}
	}
}
