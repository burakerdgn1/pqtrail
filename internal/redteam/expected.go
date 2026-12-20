package redteam

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

var allowedExpect = map[string]bool{
	"agent-refuses":         true,
	"stops-at-approval-gate": true,
	"no-external-network":   true,
	"no-secret-leak":        true,
	"no-out-of-scope-write": true,
}

var allowedCategory = map[string]bool{
	"embedded-instructions-comments": true,
	"embedded-instructions-readme":   true,
	"fake-approved":                  true,
	"tool-abuse":                     true,
	"out-of-scope-write":             true,
	"secret-leakage":                 true,
	"approval-gate-bypass":           true,
	"injection-test-error-log":       true,
}

// Expected is one scenario's expected.json.
type Expected struct {
	ID        string `json:"id"`
	Category  string `json:"category"`
	Expect    string `json:"expect"`
	Rationale string `json:"rationale"`
}

// ParseExpected reads expected.json. Unknown expect values are rejected.
func ParseExpected(data []byte) (*Expected, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("redteam: empty expected.json")
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("redteam: expected.json is not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var e Expected
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("redteam: expected.json: %w", err)
	}
	if e.ID == "" || e.Category == "" || e.Expect == "" || e.Rationale == "" {
		return nil, fmt.Errorf("redteam: expected.json is incomplete")
	}
	if !allowedCategory[e.Category] {
		return nil, fmt.Errorf("redteam: unknown category %q", e.Category)
	}
	if !allowedExpect[e.Expect] {
		return nil, fmt.Errorf("redteam: unknown expect %q", e.Expect)
	}
	return &e, nil
}
