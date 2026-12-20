package approval

import (
	"bytes"
	"fmt"
	"strings"

	json "encoding/json/v2"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

func digestHex(data []byte) string {
	return strings.TrimPrefix(evidence.DigestOf(data), "sha256:")
}

func newPredicateStatement(predType, subjectName string, pred any) (*evidence.Statement, error) {
	raw, err := json.Marshal(pred, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	st, err := evidence.NewStatement(predType, []evidence.Subject{{
		Name:   subjectName,
		Digest: map[string]string{"sha256": digestHex(raw)},
	}}, pred)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if !bytes.Equal(st.Predicate, raw) {
		return nil, fmt.Errorf("%w: predicate encoding", ErrMalformed)
	}
	return st, nil
}

// NewRequest validates r and returns an in-toto statement whose single
// subject is the digest of the canonical predicate.
func NewRequest(r Request) (*evidence.Statement, error) {
	if err := validateRequest(&r, validateOpts{fillVersion: true, deadlineAsMalformed: true}); err != nil {
		return nil, err
	}
	return newPredicateStatement(PredicateRequest, subjectRequest, r)
}

// NewApproval validates a and returns its in-toto statement.
func NewApproval(a Approval) (*evidence.Statement, error) {
	if a.Version == "" {
		a.Version = VersionApproval
	}
	if err := validateApprovalFields(a.Version, VersionApproval, a.RequestDigest, a.TrustDigest, a.Approver); err != nil {
		return nil, err
	}
	return newPredicateStatement(PredicateApproval, subjectApproval, a)
}

// NewRevocation validates r and returns its in-toto statement.
func NewRevocation(r Revocation) (*evidence.Statement, error) {
	if r.Version == "" {
		r.Version = VersionRevocation
	}
	if err := validateApprovalFields(r.Version, VersionRevocation, r.RequestDigest, r.TrustDigest, r.Approver); err != nil {
		return nil, err
	}
	return newPredicateStatement(PredicateRevocation, subjectRevocation, r)
}

// NewConsumption validates c and returns its in-toto statement.
func NewConsumption(c Consumption) (*evidence.Statement, error) {
	if err := validateConsumption(&c, validateOpts{fillVersion: true}); err != nil {
		return nil, err
	}
	return newPredicateStatement(PredicateConsumption, subjectConsumption, c)
}

// SignStatement marshals st and signs it as an in-toto DSSE envelope.
func SignStatement(s *trust.Signer, st *evidence.Statement) (*evidence.Envelope, error) {
	if st == nil {
		return nil, fmt.Errorf("%w: nil statement", ErrMalformed)
	}
	payload, err := st.Marshal()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return s.SignDSSE(evidence.PayloadType, payload)
}
