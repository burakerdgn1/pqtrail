package rescan

import (
	"fmt"
	"strings"

	jsonv1 "encoding/json"
	json "encoding/json/v2"
)

const (
	statementType     = "https://in-toto.io/Statement/v1"
	maxStatementBytes = 1 << 20
	maxSubjects       = 64

	subjectPrevCBOM = "previous-cbom"
	subjectNewCBOM  = "new-cbom"
	subjectPrevEval = "previous-evaluation"
	subjectNewEval  = "new-evaluation"
)

type statement struct {
	Type          string            `json:"_type"`
	Subject       []subject         `json:"subject"`
	PredicateType string            `json:"predicateType"`
	Predicate     jsonv1.RawMessage `json:"predicate"`
}

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// StatementBytes returns the deterministic in-toto statement payload for diff.
func StatementBytes(diff *Result) ([]byte, error) {
	return marshalStatement(diff)
}

// StatementBytesUnchecked marshals diff without rejecting an inconsistent
// class assignment. ParseStatement still rejects those payloads.
func StatementBytesUnchecked(diff *Result) ([]byte, error) {
	return marshalStatement(diff)
}

func marshalStatement(diff *Result) ([]byte, error) {
	if diff == nil {
		return nil, fmt.Errorf("%w: nil diff", ErrMalformed)
	}
	pred := cloneResult(diff)
	rawPred, err := json.Marshal(pred, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	st := statement{
		Type: statementType,
		Subject: []subject{
			mustSubject(subjectPrevCBOM, pred.PreviousCBOMDigest),
			mustSubject(subjectNewCBOM, pred.NewCBOMDigest),
			mustSubject(subjectPrevEval, pred.PreviousEvaluationDigest),
			mustSubject(subjectNewEval, pred.NewEvaluationDigest),
		},
		PredicateType: PredicateType,
		Predicate:     rawPred,
	}
	if err := validateSubjects(st.Subject); err != nil {
		return nil, err
	}
	out, err := json.Marshal(st, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return out, nil
}

// ParseStatement strictly parses a rescan-diff statement.
func ParseStatement(data []byte) (*Result, error) {
	if len(data) == 0 || len(data) > maxStatementBytes {
		return nil, fmt.Errorf("%w: statement size", ErrMalformed)
	}
	var st statement
	if err := json.Unmarshal(data, &st, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if st.Type != statementType {
		return nil, fmt.Errorf("%w: _type %q", ErrMalformed, st.Type)
	}
	if st.PredicateType != PredicateType {
		return nil, fmt.Errorf("%w: predicateType %q", ErrMalformed, st.PredicateType)
	}
	if err := validateSubjects(st.Subject); err != nil {
		return nil, err
	}
	p := strings.TrimLeft(string(st.Predicate), " \t\r\n")
	if !strings.HasPrefix(p, "{") {
		return nil, fmt.Errorf("%w: predicate must be a JSON object", ErrMalformed)
	}
	var diff Result
	if err := json.Unmarshal(st.Predicate, &diff, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: predicate: %w", ErrMalformed, err)
	}
	if err := validateResult(&diff); err != nil {
		return nil, err
	}
	if err := subjectsMatch(&st, &diff); err != nil {
		return nil, err
	}
	return cloneResult(&diff), nil
}

func validateResult(diff *Result) error {
	if diff.PreviousScanID == "" || diff.NewScanID == "" {
		return fmt.Errorf("%w: empty scan id", ErrMalformed)
	}
	if diff.PreviousScanID == diff.NewScanID {
		return ErrIdenticalScanID
	}
	for _, d := range []string{diff.PreviousCBOMDigest, diff.NewCBOMDigest, diff.PreviousEvaluationDigest, diff.NewEvaluationDigest} {
		if !digestOK(d) {
			return fmt.Errorf("%w: digest %q", ErrMalformed, d)
		}
	}
	if diff.Incomplete && len(diff.Resolved) > 0 {
		return ErrIncompleteResolved
	}
	for _, group := range [][]Finding{diff.New, diff.Resolved, diff.Unchanged, diff.Unverified} {
		for _, f := range group {
			if !digestOK(f.Fingerprint) || f.RuleID == "" {
				return fmt.Errorf("%w: finding fingerprint", ErrMalformed)
			}
		}
	}
	nilToEmpty(diff)
	return nil
}

func subjectsMatch(st *statement, diff *Result) error {
	want := map[string]string{
		subjectPrevCBOM: diff.PreviousCBOMDigest,
		subjectNewCBOM:  diff.NewCBOMDigest,
		subjectPrevEval: diff.PreviousEvaluationDigest,
		subjectNewEval:  diff.NewEvaluationDigest,
	}
	if len(st.Subject) != len(want) {
		return fmt.Errorf("%w: need %d subjects, got %d", ErrMalformed, len(want), len(st.Subject))
	}
	for _, sub := range st.Subject {
		d, ok := want[sub.Name]
		if !ok {
			return fmt.Errorf("%w: unexpected subject %q", ErrMalformed, sub.Name)
		}
		hex, ok := sub.Digest["sha256"]
		if !ok || "sha256:"+hex != d {
			return fmt.Errorf("%w: subject %q digest mismatch", ErrMalformed, sub.Name)
		}
	}
	return nil
}

func validateSubjects(subs []subject) error {
	if len(subs) == 0 || len(subs) > maxSubjects {
		return fmt.Errorf("%w: need 1..%d subjects, got %d", ErrMalformed, maxSubjects, len(subs))
	}
	seen := map[string]bool{}
	for i, sub := range subs {
		if sub.Name == "" {
			return fmt.Errorf("%w: subject %d has no name", ErrMalformed, i)
		}
		if seen[sub.Name] {
			return fmt.Errorf("%w: duplicate subject %q", ErrMalformed, sub.Name)
		}
		seen[sub.Name] = true
		d, ok := sub.Digest["sha256"]
		if !ok || len(d) != 64 {
			return fmt.Errorf("%w: subject %q sha256 digest", ErrMalformed, sub.Name)
		}
		for _, c := range d {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return fmt.Errorf("%w: subject %q digest is not lowercase hex", ErrMalformed, sub.Name)
			}
		}
	}
	return nil
}

func mustSubject(name, digest string) subject {
	hex := strings.TrimPrefix(digest, "sha256:")
	return subject{Name: name, Digest: map[string]string{"sha256": hex}}
}

func cloneResult(diff *Result) *Result {
	out := *diff
	nilToEmpty(&out)
	out.New = append([]Finding{}, diff.New...)
	out.Resolved = append([]Finding{}, diff.Resolved...)
	out.Unchanged = append([]Finding{}, diff.Unchanged...)
	out.Unverified = append([]Finding{}, diff.Unverified...)
	return &out
}

func nilToEmpty(diff *Result) {
	if diff.New == nil {
		diff.New = []Finding{}
	}
	if diff.Resolved == nil {
		diff.Resolved = []Finding{}
	}
	if diff.Unchanged == nil {
		diff.Unchanged = []Finding{}
	}
	if diff.Unverified == nil {
		diff.Unverified = []Finding{}
	}
}
