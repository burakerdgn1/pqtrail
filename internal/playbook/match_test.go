package playbook

import (
	"path/filepath"
	"testing"
)

func shipped(t *testing.T) []Playbook {
	t.Helper()
	dir := filepath.Join("..", "..", "playbooks")
	books, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir(%s): %v", dir, err)
	}
	if len(books) != 3 {
		t.Fatalf("shipped playbooks = %d, want 3", len(books))
	}
	return books
}

func TestMatchTable(t *testing.T) {
	books := shipped(t)
	cases := []struct {
		name    string
		finding Finding
		wantID  string
	}{
		{
			name:    "MD5 finding matches MD5 playbook",
			finding: Finding{RuleID: "TR02102-1-MD5", AssetName: "MD5", Primitive: "hash", Family: "MD5"},
			wantID:  "md5-to-sha2-or-sha3",
		},
		{
			name:    "SHA-256 finding matches none",
			finding: Finding{RuleID: "TR02102-1-HASH", AssetName: "SHA-256", Primitive: "hash", Family: "SHA-2"},
			wantID:  "",
		},
		{
			name:    "RSA signature finding matches RSA playbook",
			finding: Finding{RuleID: "TR02102-1-CLASSIC-SIG", AssetName: "RSASSA-PKCS1-SHA-256", Primitive: "signature", Family: "RSASSA-PKCS1"},
			wantID:  "rsa-signature-to-mldsa-or-hybrid",
		},
		{
			name:    "TLS 1.2 finding matches TLS playbook",
			finding: Finding{RuleID: "TR02102-2-TLS12", AssetName: "TLS 1.2", Primitive: "protocol"},
			wantID:  "tls12-to-tls13",
		},
		{
			name:    "unknown rule id matches none",
			finding: Finding{RuleID: "TR02102-1-NOT-A-RULE", AssetName: "MD5"},
			wantID:  "",
		},
		{
			name:    "SHA-1 finding stays without a playbook",
			finding: Finding{RuleID: "TR02102-1-SHA1", AssetName: "SHA-1", Primitive: "hash", Family: "SHA-1"},
			wantID:  "",
		},
		{
			name:    "ECDSA classic signature does not take the RSA playbook",
			finding: Finding{RuleID: "TR02102-1-CLASSIC-SIG", AssetName: "ECDSA-SHA-256", Primitive: "signature", Family: "ECDSA"},
			wantID:  "",
		},
		{
			name:    "empty rule id matches none",
			finding: Finding{},
			wantID:  "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := Match(tc.finding, books)
			if tc.wantID == "" {
				if ok || got != nil {
					t.Fatalf("matched %+v, want none", got)
				}
				return
			}
			if !ok || got == nil {
				t.Fatal("no playbook matched")
			}
			if got.ID != tc.wantID {
				t.Fatalf("matched %q, want %q", got.ID, tc.wantID)
			}
			if len(got.Steps) == 0 {
				t.Fatal("matched playbook has no steps")
			}
			if got.Acceptance.Description == "" {
				t.Fatal("matched playbook has no acceptance test")
			}
		})
	}
}

func TestMatchDoesNotInventSteps(t *testing.T) {
	books := shipped(t)
	got, ok := Match(Finding{RuleID: "TR02102-1-SHA1", AssetName: "SHA-1"}, books)
	if ok || got != nil {
		t.Fatalf("unmatched finding received a playbook: %+v", got)
	}
}

func TestShippedPlaybooksCitePolicySections(t *testing.T) {
	books := shipped(t)
	byID := map[string]Playbook{}
	for _, p := range books {
		byID[p.ID] = p
	}

	md5, ok := byID["md5-to-sha2-or-sha3"]
	if !ok {
		t.Fatal("missing MD5 playbook")
	}
	if md5.Source.Document != "BSI TR-02102-1" || md5.Source.Version != "2026-01" {
		t.Fatalf("MD5 source = %+v", md5.Source)
	}
	if md5.Source.Section != "1.1, 4 (Table 4.1)" {
		t.Fatalf("MD5 section = %q", md5.Source.Section)
	}

	rsa, ok := byID["rsa-signature-to-mldsa-or-hybrid"]
	if !ok {
		t.Fatal("missing RSA playbook")
	}
	if rsa.Source.Document != "BSI TR-02102-1" || rsa.Source.Version != "2026-01" {
		t.Fatalf("RSA source = %+v", rsa.Source)
	}
	if rsa.Source.Section != "2.1, 5.3" {
		t.Fatalf("RSA section = %q", rsa.Source.Section)
	}

	tls, ok := byID["tls12-to-tls13"]
	if !ok {
		t.Fatal("missing TLS playbook")
	}
	if tls.Source.Document != "BSI TR-02102-2" || tls.Source.Version != "2026-01" {
		t.Fatalf("TLS source = %+v", tls.Source)
	}
	if tls.Source.Section != "3.2 (Table 2)" {
		t.Fatalf("TLS section = %q", tls.Source.Section)
	}
}
