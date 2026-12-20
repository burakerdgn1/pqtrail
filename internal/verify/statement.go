package verify

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	jsonv1 "encoding/json"
	json "encoding/json/v2"
	"fmt"
	"strings"
)

var base64Std = base64.StdEncoding.Strict()

// in-toto Statement v1 and pqtrail predicate types.
const (
	StatementType = "https://in-toto.io/Statement/v1"

	PredicateCBOM       = "https://pqtrail.dev/cbom/v0.1"
	PredicateEvaluation = "https://pqtrail.dev/evaluation/v0.2"
	PredicateReport     = "https://pqtrail.dev/report/v0.1"

	// Decision predicates. The approval package duplicates these strings;
	// this package does not import it.
	PredicateApprovalRequest = "https://pqtrail.dev/approval-request/v0.1"
	PredicateApproval        = "https://pqtrail.dev/approval/v0.1"
	PredicateConsumption     = "https://pqtrail.dev/consumption/v0.1"
	PredicateRevocation      = "https://pqtrail.dev/revocation/v0.1"
)

// Subject names used by the pqtrail statements. They link the chain
// cbom -> evaluation -> report.
const (
	SubjectCBOM   = "cbom"
	SubjectResult = "evaluation-result"
	SubjectReport = "report"
)

const (
	maxStatementBytes = 1 << 20
	maxSubjects       = 64
)

// Subject is an in-toto ResourceDescriptor restricted to name + digest.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Statement is an in-toto Statement v1.
type Statement struct {
	Type          string            `json:"_type"`
	Subject       []Subject         `json:"subject"`
	PredicateType string            `json:"predicateType"`
	Predicate     jsonv1.RawMessage `json:"predicate"`
}

// Tool identifies a program that produced an artifact.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CBOMPredicate is the predicate of https://pqtrail.dev/cbom/v0.1.
type CBOMPredicate struct {
	Format      string `json:"format"`      // "CycloneDX"
	SpecVersion string `json:"specVersion"` // "1.7"
	Scanner     Tool   `json:"scanner"`
	Target      string `json:"target,omitempty"`
	Commit      string `json:"commit,omitempty"`
	CBOMDigest  string `json:"cbomDigest"` // "sha256:<hex>" of the JCS CBOM
}

// PolicyEvaluation is one policy's part of an evaluation set.
type PolicyEvaluation struct {
	Policy        string         `json:"policy"`
	PolicyVersion string         `json:"policyVersion"`
	PolicyDigest  string         `json:"policyDigest"`
	ResultDigest  string         `json:"resultDigest"` // "sha256:<hex>" of that policy's JCS result
	FindingCounts map[string]int `json:"findingCounts,omitempty"`
}

// EvaluationProfile names the policy profile that selected the policies.
type EvaluationProfile struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

// EvaluationPredicate is the predicate of https://pqtrail.dev/evaluation/v0.2.
// ResultDigest is the digest of the whole evaluation set artifact
// (docs/plan/F2.md), which is also the "evaluation-result" subject.
type EvaluationPredicate struct {
	Engine         string             `json:"engine"`
	EngineVersion  string             `json:"engineVersion"`
	EvaluationDate string             `json:"evaluationDate"`
	DateOverridden bool               `json:"dateOverridden"`
	ContextDigest  string             `json:"contextDigest,omitempty"`
	Evaluations    []PolicyEvaluation `json:"evaluations"`
	CBOMDigest     string             `json:"cbomDigest"`   // "sha256:<hex>"
	ResultDigest   string             `json:"resultDigest"` // "sha256:<hex>"
	Profile        *EvaluationProfile `json:"profile,omitempty"`
}

// ReportPredicate is the predicate of https://pqtrail.dev/report/v0.1.
// DecisionsDigest and EvidenceTime are empty on v0.1 and v0.2 reports.
// omitempty drops those empty strings so those statements stay byte-identical.
// EvidenceTime is the UTC evidence time T used to render acceptance, RFC3339
// with a Z suffix. A later cosignature on the bundle checkpoint is not T.
type ReportPredicate struct {
	Generator       Tool   `json:"generator"`
	Format          string `json:"format"`       // e.g. "markdown", "html"
	ResultDigest    string `json:"resultDigest"` // "sha256:<hex>"
	ReportDigest    string `json:"reportDigest"` // "sha256:<hex>"
	DecisionsDigest string `json:"decisionsDigest,omitempty"`
	EvidenceTime    string `json:"evidenceTime,omitempty"`
}

// ParseDigest accepts "sha256:<64 lowercase hex>" or bare hex and returns the hex.
func ParseDigest(d string) (string, error) {
	h := strings.TrimPrefix(d, "sha256:")
	if len(h) != 64 {
		return "", fmt.Errorf("%w: digest %q is not sha256:<64 hex>", ErrMalformedStatement, d)
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", fmt.Errorf("%w: digest %q is not lowercase hex", ErrMalformedStatement, d)
		}
	}
	return h, nil
}

// DigestOf returns "sha256:<hex>" of data.
func DigestOf(data []byte) string {
	h := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(h[:])
}

// DecisionsDigest returns "sha256:<hex>" of the canonical JSON array of
// lowercase hex encodings of leafHashes, in the given order. Elements have
// no "sha256:" prefix and the encoding has no extra whitespace. Each hash
// must be 32 bytes. An empty slice hashes the encoding of [].
func DecisionsDigest(leafHashes [][]byte) (string, error) {
	hexes := make([]string, 0, len(leafHashes))
	for i, h := range leafHashes {
		if len(h) != 32 {
			return "", fmt.Errorf("%w: leaf hash %d is %d bytes, want 32", ErrMalformedBundle, i, len(h))
		}
		hexes = append(hexes, hex.EncodeToString(h))
	}
	raw, err := json.Marshal(hexes, json.Deterministic(true))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrMalformedBundle, err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// NewStatement builds a statement with a generic predicate value.
func NewStatement(predicateType string, subjects []Subject, predicate any) (*Statement, error) {
	raw, err := json.Marshal(predicate, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedPredicate, err)
	}
	st := &Statement{Type: StatementType, Subject: subjects, PredicateType: predicateType, Predicate: raw}
	if err := st.validate(); err != nil {
		return nil, err
	}
	return st, nil
}

func subject(name, digest string) (Subject, error) {
	h, err := ParseDigest(digest)
	if err != nil {
		return Subject{}, err
	}
	return Subject{Name: name, Digest: map[string]string{"sha256": h}}, nil
}

// NewCBOMStatement: subject [cbom = cbomDigest]. p.CBOMDigest is set to cbomDigest.
func NewCBOMStatement(cbomDigest string, p CBOMPredicate) (*Statement, error) {
	s, err := subject(SubjectCBOM, cbomDigest)
	if err != nil {
		return nil, err
	}
	p.CBOMDigest = "sha256:" + s.Digest["sha256"]
	return NewStatement(PredicateCBOM, []Subject{s}, p)
}

// NewEvaluationStatement: subjects [evaluation-result = resultDigest, cbom = cbomDigest].
func NewEvaluationStatement(resultDigest, cbomDigest string, p EvaluationPredicate) (*Statement, error) {
	r, err := subject(SubjectResult, resultDigest)
	if err != nil {
		return nil, err
	}
	c, err := subject(SubjectCBOM, cbomDigest)
	if err != nil {
		return nil, err
	}
	p.ResultDigest = "sha256:" + r.Digest["sha256"]
	p.CBOMDigest = "sha256:" + c.Digest["sha256"]
	return NewStatement(PredicateEvaluation, []Subject{r, c}, p)
}

// NewReportStatement: subjects [report = reportDigest, evaluation-result = resultDigest].
func NewReportStatement(reportDigest, resultDigest string, p ReportPredicate) (*Statement, error) {
	rep, err := subject(SubjectReport, reportDigest)
	if err != nil {
		return nil, err
	}
	res, err := subject(SubjectResult, resultDigest)
	if err != nil {
		return nil, err
	}
	p.ReportDigest = "sha256:" + rep.Digest["sha256"]
	p.ResultDigest = "sha256:" + res.Digest["sha256"]
	return NewStatement(PredicateReport, []Subject{rep, res}, p)
}

// Marshal returns the compact JSON encoding of the statement (the DSSE payload).
func (s *Statement) Marshal() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(s, json.Deterministic(true))
}

// SubjectDigest returns the sha256 hex digest of the named subject.
func (s *Statement) SubjectDigest(name string) (string, bool) {
	for _, sub := range s.Subject {
		if sub.Name == name {
			return sub.Digest["sha256"], true
		}
	}
	return "", false
}

// DecodePredicate decodes the predicate into v (unknown members are allowed
// for forward compatibility; the predicate is covered by the signatures).
func (s *Statement) DecodePredicate(v any) error {
	if err := json.Unmarshal(s.Predicate, v); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformedPredicate, err)
	}
	return nil
}

// ParseStatement strictly parses an in-toto Statement v1: size limit,
// unknown/duplicate members rejected, sha256 digests required.
func ParseStatement(data []byte) (*Statement, error) {
	if len(data) > maxStatementBytes {
		return nil, fmt.Errorf("%w: statement is %d bytes", ErrTooLarge, len(data))
	}
	var s Statement
	if err := json.Unmarshal(data, &s, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedStatement, err)
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *Statement) validate() error {
	if s.Type != StatementType {
		return fmt.Errorf("%w: _type %q", ErrMalformedStatement, s.Type)
	}
	if len(s.Subject) == 0 || len(s.Subject) > maxSubjects {
		return fmt.Errorf("%w: need 1..%d subjects, got %d", ErrMalformedStatement, maxSubjects, len(s.Subject))
	}
	seen := map[string]bool{}
	for i, sub := range s.Subject {
		if sub.Name == "" {
			return fmt.Errorf("%w: subject %d has no name", ErrMalformedStatement, i)
		}
		if seen[sub.Name] {
			return fmt.Errorf("%w: duplicate subject name %q", ErrMalformedStatement, sub.Name)
		}
		seen[sub.Name] = true
		d, ok := sub.Digest["sha256"]
		if !ok {
			return fmt.Errorf("%w: subject %q has no sha256 digest", ErrMalformedStatement, sub.Name)
		}
		if _, err := ParseDigest(d); err != nil || strings.HasPrefix(d, "sha256:") {
			return fmt.Errorf("%w: subject %q sha256 digest must be 64 lowercase hex", ErrMalformedStatement, sub.Name)
		}
	}
	if s.PredicateType == "" {
		return fmt.Errorf("%w: empty predicateType", ErrMalformedStatement)
	}
	p := strings.TrimLeft(string(s.Predicate), " \t\r\n")
	if !strings.HasPrefix(p, "{") {
		return fmt.Errorf("%w: predicate must be a JSON object", ErrMalformedStatement)
	}
	return nil
}
