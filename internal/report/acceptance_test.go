package report

import (
	"strings"
	"testing"

	"pqtrail/internal/mdtext"
)

const findingsHeader = "| Severity | Criticality | Deadline | Rule | Asset | Locations | Message | Source |"

func TestAcceptanceNilLeavesFindingsHeader(t *testing.T) {
	s := string(Render(Data{Findings: []Finding{{
		RuleID: "R-MD5", Severity: "critical", AssetName: "MD5", Message: "broken", Source: "BSI",
	}}}))
	if !strings.Contains(s, findingsHeader+"\n") {
		t.Fatalf("header changed:\n%s", s)
	}
	if strings.Contains(s, "Acceptance") || strings.Contains(s, "kabul edildi") {
		t.Fatalf("acceptance leaked into a report with nil Acceptance:\n%s", s)
	}
}

func TestAcceptanceColumnWithApproversAndExpiry(t *testing.T) {
	s := string(Render(Data{Findings: []Finding{{
		RuleID: "R-MD5", Severity: "critical", AssetName: "MD5", Message: "broken", Source: "BSI",
		Acceptance: &Acceptance{
			Status:    "kabul edildi",
			Approvers: []string{"alice", "bob"},
			Expires:   "2027-06-30",
		},
	}}}))
	if !strings.Contains(s, "| Acceptance |") {
		t.Fatalf("missing acceptance header:\n%s", s)
	}
	for _, want := range []string{"kabul edildi", "alice", "bob", "2027-06-30"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if !strings.Contains(s, "kabul edildi (alice, bob; until 2027-06-30)") {
		t.Fatalf("cell shape:\n%s", s)
	}
}

func TestAcceptanceColumnMixedRows(t *testing.T) {
	s := string(Render(Data{Findings: []Finding{
		{
			RuleID: "R-OPEN", Severity: "high", Deadline: "2030-01-01", Criticality: "high",
			AssetName: "AES", Message: "open", Source: "BSI",
			Locations: []Location{{File: "a.js", Line: 1}},
		},
		{
			RuleID: "R-OK", Severity: "low", Deadline: "2031-01-01", Criticality: "low",
			AssetName: "SHA-256", Message: "ok", Source: "BSI",
			Locations:  []Location{{File: "b.js", Line: 2}},
			Acceptance: &Acceptance{Status: "kabul edildi"},
		},
	}}))
	if !strings.Contains(s, "| Acceptance |") {
		t.Fatal("column missing")
	}
	if strings.Index(s, "R-OPEN") > strings.Index(s, "R-OK") {
		t.Fatal("acceptance changed sort order")
	}
	var open, ok string
	for _, line := range strings.Split(s, "\n") {
		switch {
		case strings.Contains(line, "R-OPEN"):
			open = line
		case strings.Contains(line, "R-OK"):
			ok = line
		}
	}
	if !strings.HasSuffix(open, "| — |") {
		t.Fatalf("unaccepted row: %s", open)
	}
	if !strings.Contains(ok, "kabul edildi") {
		t.Fatalf("accepted row: %s", ok)
	}
}

func TestAcceptanceApproverIDEscaped(t *testing.T) {
	const id = "a_b"
	escaped := mdtext.Cell(id)
	if escaped == id || !strings.Contains(escaped, `\`) {
		t.Fatalf("mdtext.Cell(%q) = %q, want an escaped underscore", id, escaped)
	}
	s := string(Render(Data{Findings: []Finding{{
		RuleID: "R", Severity: "high", AssetName: "AES", Message: "m", Source: "s",
		Acceptance: &Acceptance{Status: "kabul edildi", Approvers: []string{id}},
	}}}))
	want := "kabul edildi (" + escaped + ")"
	if !strings.Contains(s, want) {
		t.Fatalf("missing %q in\n%s", want, s)
	}
	if strings.Contains(s, id) {
		t.Fatalf("raw approver id %q in\n%s", id, s)
	}
	if strings.Contains(s, `kabul\`) || strings.Contains(s, `edildi\`) {
		t.Fatalf("status token was escaped:\n%s", s)
	}
}
