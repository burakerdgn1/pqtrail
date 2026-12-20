package playbook

import (
	"errors"
	"strings"
	"testing"
)

func validPlaybookJSON() string {
	return `{
  "schema": "pqtrail-playbook/v0.1",
  "id": "md5-to-sha2-or-sha3",
  "version": "1",
  "ruleIds": ["TR02102-1-MD5"],
  "source": {
    "document": "BSI TR-02102-1",
    "version": "2026-01",
    "section": "1.1, 4 (Table 4.1)",
    "page": "19, 47"
  },
  "target": {
    "algorithms": ["SHA-256", "SHA3-256"],
    "source": {
      "document": "BSI TR-02102-1",
      "version": "2026-01",
      "section": "4 (Table 4.1)",
      "page": "47"
    }
  },
  "fileTypes": [".js", ".ts", ".go"],
  "steps": [
    {"id": "locate", "text": "Find every MD5 use named by the finding."},
    {"id": "replace", "text": "Replace MD5 with SHA-256 or a SHA-3 function from Table 4.1."},
    {"id": "rescan", "text": "Rescan and confirm TR02102-1-MD5 is gone for that asset."}
  ],
  "acceptance": {
    "description": "A rescan of the same asset must not emit TR02102-1-MD5. The replacement hash is SHA-256 or a SHA-3 function listed in Table 4.1.",
    "absentRuleIds": ["TR02102-1-MD5"]
  }
}`
}

func TestParseAcceptsValidPlaybook(t *testing.T) {
	p, err := Parse([]byte(validPlaybookJSON()))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if p.ID != "md5-to-sha2-or-sha3" || p.Version != "1" || p.Schema != SchemaV01 {
		t.Fatalf("parsed identity = %+v", p)
	}
	if len(p.RuleIDs) != 1 || p.RuleIDs[0] != "TR02102-1-MD5" {
		t.Fatalf("ruleIds = %v", p.RuleIDs)
	}
	if len(p.Steps) != 3 {
		t.Fatalf("steps = %d", len(p.Steps))
	}
}

func TestParseRejectsMalformedWithoutPanic(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"empty-bytes", []byte{}},
		{"not-json", []byte("not-json")},
		{"truncated", []byte(`{"schema":`)},
		{"array", []byte(`[]`)},
		{"null", []byte(`null`)},
		{"yaml", []byte("schema: pqtrail-playbook/v0.1\nid: md5\nversion: 1\n")},
		{"trailing", []byte(validPlaybookJSON() + "\n{}")},
		{"unknown-field", []byte(strings.Replace(validPlaybookJSON(), `"version": "1"`, `"version": "1", "extra": true`, 1))},
		{"wrong-schema", []byte(strings.Replace(validPlaybookJSON(), SchemaV01, "pqtrail-playbook/v9", 1))},
		{"missing-id", []byte(strings.Replace(validPlaybookJSON(), `"id": "md5-to-sha2-or-sha3"`, `"id": ""`, 1))},
		{"missing-steps", []byte(`{"schema":"pqtrail-playbook/v0.1","id":"md5-to-sha2-or-sha3","version":"1","ruleIds":["TR02102-1-MD5"],"source":{"document":"BSI TR-02102-1","version":"2026-01","section":"1.1, 4 (Table 4.1)","page":"19, 47"},"target":{"algorithms":["SHA-256"],"source":{"document":"BSI TR-02102-1","version":"2026-01","section":"4 (Table 4.1)","page":"47"}},"fileTypes":[".go"],"steps":[],"acceptance":{"description":"rescan","absentRuleIds":["TR02102-1-MD5"]}}`)},
		{"binary", []byte{0xff, 0xfe, '{', '}'}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if rec := recover(); rec != nil {
					t.Fatalf("Parse panicked: %v", rec)
				}
			}()
			_, err := Parse(tc.in)
			if err == nil {
				t.Fatal("Parse accepted malformed input")
			}
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrInvalid) {
				t.Fatalf("error %v is not ErrMalformed or ErrInvalid", err)
			}
		})
	}
}

func TestParseRejectsUnknownFields(t *testing.T) {
	in := []byte(strings.Replace(validPlaybookJSON(), `"id": "md5-to-sha2-or-sha3"`, `"id": "md5-to-sha2-or-sha3", "codegen": "print(1)"`, 1))
	_, err := Parse(in)
	if err == nil {
		t.Fatal("unknown field was accepted")
	}
	if !strings.Contains(err.Error(), "unknown field") && !errors.Is(err, ErrMalformed) {
		t.Fatalf("error %v does not name the unknown field", err)
	}
}
