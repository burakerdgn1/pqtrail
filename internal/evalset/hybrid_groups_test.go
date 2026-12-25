package evalset

import (
	"testing"

	"pqtrail/internal/cbom"
)

// The BSI web page of 2026-12-18 says which hybrid groups can be used in TLS
// 1.3. Pack version 2026-01 and the profile that uses it stay behind that page;
// the later versions follow it, and only for the groups and the protocol
// version that the page names.
func TestHybridTLSGroupsByPackVersion(t *testing.T) {
	const (
		notListed = "TR02102-2-GROUP-NOT-LISTED low"
		hybrid    = "TR02102-2-GROUP-HYBRID info"
		usable    = "TR02102-2-GROUP-HYBRID-USABLE info"
		tr        = "BSI TR-02102-2@2026-01"
		page      = "BSI TR-02102 Anwendungshinweise (Webseite)@2026-12-18"
	)
	type want struct{ finding, source string }
	for _, tc := range []struct {
		group, tls  string
		first, next want
	}{
		{"X25519MLKEM768", "1.3", want{notListed, tr}, want{usable, page}},
		{"SecP256r1MLKEM768", "1.3", want{hybrid, tr}, want{hybrid, page}},
		{"SecP384r1MLKEM1024", "1.3", want{hybrid, tr}, want{hybrid, page}},
		{"X25519MLKEM768", "1.2", want{notListed, tr}, want{notListed, tr}},
		{"SecP256r1MLKEM768", "1.2", want{hybrid, tr}, want{notListed, tr}},
		{"X25519Kyber768Draft00", "1.3", want{notListed, tr}, want{notListed, tr}},
		{"X25519MLKEM1024", "1.3", want{notListed, tr}, want{notListed, tr}},
		{"X25519", "1.3", want{notListed, tr}, want{notListed, tr}},
	} {
		b, err := cbom.Parse([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[
			{"type":"cryptographic-asset","bom-ref":"group","name":"` + tc.group + `",
				"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"kem"}},
				"evidence":{"occurrences":[{"location":"tls://127.0.0.1:443","additionalContext":"tls:key-exchange versions=` + tc.tls + `"}]}}]}`))
		if err != nil {
			t.Fatal(err)
		}
		bom, err := cbom.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		for spec, w := range map[string]want{"de-finance@2026-12": tc.first, "de-finance@2027-01": tc.next} {
			p, refs, err := LoadProfile(policyRoot, spec)
			if err != nil {
				t.Fatal(err)
			}
			o, err := Run(t.Context(), policyRoot, refs, Input{BOM: bom, BOMDigest: digest(bom), Date: "2027-01-04", Profile: p})
			if err != nil {
				t.Fatal(err)
			}
			var got []want
			for _, r := range o.Set.Results {
				if r.Policy != "tr-02102-2" {
					continue
				}
				for _, f := range r.Findings {
					got = append(got, want{f.RuleID + " " + f.Severity, f.Source.Document + "@" + f.Source.Version})
				}
			}
			if len(got) != 1 || got[0] != w {
				t.Errorf("%s: %s in TLS %s: %v, want %v", spec, tc.group, tc.tls, got, w)
			}
		}
	}
}
