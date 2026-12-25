package approval

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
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

// NewUseID returns a random 128-bit id for one use of an approval.
func NewUseID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("use id: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

// NewConsumption validates c and returns its in-toto statement. An empty
// version becomes v0.2 when c has a UseID and v0.1 when it has none.
func NewConsumption(c Consumption) (*evidence.Statement, error) {
	if err := validateConsumption(&c, validateOpts{fillVersion: true}); err != nil {
		return nil, err
	}
	return newPredicateStatement(PredicateConsumption, subjectConsumption, c)
}

// SameUse reports whether next is the consumption in pending, apart from the
// use id: a request sent again is signed with a new one. pending may be of the
// old format without a use id. A malformed envelope is never the same use. The
// signatures are not checked.
func SameUse(pending, next *evidence.Envelope) bool {
	p, err := consumptionIn(pending)
	if err != nil {
		return false
	}
	n, err := consumptionIn(next)
	if err != nil {
		return false
	}
	n.Version, n.UseID = p.Version, p.UseID
	st, err := NewConsumption(n)
	if err != nil {
		return false
	}
	payload, err := st.Marshal()
	return err == nil && bytes.Equal(payload, pending.Payload)
}

func consumptionIn(env *evidence.Envelope) (Consumption, error) {
	if env == nil || env.PayloadType != evidence.PayloadType {
		return Consumption{}, fmt.Errorf("%w: payload type", ErrMalformed)
	}
	st, err := evidence.ParseStatement(env.Payload)
	if err != nil {
		return Consumption{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return decodeConsumption(st)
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
