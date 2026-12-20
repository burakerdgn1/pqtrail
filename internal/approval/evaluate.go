package approval

import (
	"fmt"
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

type verifiedRequest struct {
	digest string
	pred   Request
	signer signerKey
}

type verifiedApproval struct {
	requestDigest string
	canonical     string
	identity      Identity
	maxSeverity   string
	edID          string
	mlID          string
}

type verifiedRevocation struct {
	requestDigest string
	canonical     string
	identity      Identity
}

type verifiedConsumption struct {
	requestDigest string
	canonical     string
	params        string
}

// Evaluate verifies every envelope and returns one outcome per request.
// A malformed predicate, a bad signature, or a policy violation fails the
// whole call. Status values are assigned only after those checks succeed.
// Evidence time is in.Time; the wall clock is not read.
func Evaluate(in Input) ([]Outcome, error) {
	if in.Trust == nil {
		return nil, fmt.Errorf("%w: nil trust", ErrMalformed)
	}
	if !digestRE.MatchString(in.TrustDigest) {
		return nil, fmt.Errorf("%w: trust digest", ErrMalformed)
	}
	if len(in.Consumptions) > 0 && in.Log == nil {
		return nil, fmt.Errorf("%w: nil log verifier", ErrMalformed)
	}
	findings, err := indexFindings(in.Findings)
	if err != nil {
		return nil, err
	}
	roster, err := loadRoster(in.Trust)
	if err != nil {
		return nil, err
	}
	reqs, byDigest, err := collectRequests(in, roster)
	if err != nil {
		return nil, err
	}
	approvals, err := collectApprovals(in, roster, byDigest)
	if err != nil {
		return nil, err
	}
	revocations, err := collectRevocations(in, roster, byDigest)
	if err != nil {
		return nil, err
	}
	consumptions, err := collectConsumptions(in, byDigest)
	if err != nil {
		return nil, err
	}
	out := make([]Outcome, 0, len(reqs))
	for _, req := range reqs {
		o, err := decide(in, req, findings, approvals[req.digest], revocations[req.digest], consumptions[req.digest])
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

func indexFindings(fs []FindingRef) (map[string]FindingRef, error) {
	m := make(map[string]FindingRef, len(fs))
	for _, f := range fs {
		if _, ok := m[f.Fingerprint]; ok {
			return nil, fmt.Errorf("%w: duplicate fingerprint", ErrMalformed)
		}
		if !validSeverity(f.Severity) {
			return nil, fmt.Errorf("%w: finding severity", ErrMalformed)
		}
		if f.Deadline != "" {
			if _, err := parseCivil(f.Deadline); err != nil {
				return nil, err
			}
		}
		m[f.Fingerprint] = f
	}
	return m, nil
}

func canonicalEnvelope(env *evidence.Envelope) (string, error) {
	b, err := env.Marshal()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return string(b), nil
}

func requireTrust(got, want, what string) error {
	if got != want {
		return fmt.Errorf("%w: %s", ErrTrustMismatch, what)
	}
	return nil
}

func collectRequests(in Input, roster []signerKey) ([]verifiedRequest, map[string]verifiedRequest, error) {
	out := make([]verifiedRequest, 0, len(in.Requests))
	by := make(map[string]verifiedRequest, len(in.Requests))
	seen := make(map[string]string, len(in.Requests))
	for _, env := range in.Requests {
		st, sk, err := verifyHuman(env, roster)
		if err != nil {
			return nil, nil, err
		}
		pred, err := decodeRequest(st)
		if err != nil {
			return nil, nil, err
		}
		if err := identityMatches(sk, pred.Requester); err != nil {
			return nil, nil, err
		}
		if err := requireTrust(pred.TrustDigest, in.TrustDigest, "request"); err != nil {
			return nil, nil, err
		}
		issued, err := parseCivil(pred.Issued)
		if err != nil {
			return nil, nil, err
		}
		expires, err := parseCivil(pred.Expires)
		if err != nil {
			return nil, nil, err
		}
		days := windowDays(issued, expires)
		if days > in.Trust.Policy.MaxDays {
			return nil, nil, fmt.Errorf("%w: %d days", ErrWindow, days)
		}
		canon, err := canonicalEnvelope(env)
		if err != nil {
			return nil, nil, err
		}
		digest := evidence.DigestOf(env.Payload)
		if prev, ok := seen[digest]; ok {
			if prev != canon {
				return nil, nil, fmt.Errorf("%w: request %s", ErrReplay, digest)
			}
			continue
		}
		seen[digest] = canon
		vr := verifiedRequest{digest: digest, pred: pred, signer: sk}
		out = append(out, vr)
		by[vr.digest] = vr
	}
	return out, by, nil
}

func collectApprovals(in Input, roster []signerKey, reqs map[string]verifiedRequest) (map[string][]verifiedApproval, error) {
	grouped := make(map[string][]verifiedApproval)
	keys := make(map[string]Identity)
	for _, env := range in.Approvals {
		st, sk, err := verifyHuman(env, roster)
		if err != nil {
			return nil, err
		}
		pred, err := decodeApproval(st)
		if err != nil {
			return nil, err
		}
		if err := identityMatches(sk, pred.Approver); err != nil {
			return nil, err
		}
		if err := requireTrust(pred.TrustDigest, in.TrustDigest, "approval"); err != nil {
			return nil, err
		}
		req, ok := reqs[pred.RequestDigest]
		if !ok {
			return nil, fmt.Errorf("%w: approval request", ErrMalformed)
		}
		canon, err := canonicalEnvelope(env)
		if err != nil {
			return nil, err
		}
		va := verifiedApproval{
			requestDigest: pred.RequestDigest, canonical: canon, identity: pred.Approver,
			maxSeverity: sk.maxSeverity, edID: sk.edID, mlID: sk.mlID,
		}
		// The requester's own approval is not an error and is not counted.
		// Dropping the whole set here would erase a valid acceptance, and a
		// second request in the same input (review-F4-4 Y1).
		if isRequesterApproval(va, req) {
			continue
		}
		if err := rememberKey(keys, sk.edID, va.identity); err != nil {
			return nil, err
		}
		if err := rememberKey(keys, sk.mlID, va.identity); err != nil {
			return nil, err
		}
		grouped[pred.RequestDigest] = append(grouped[pred.RequestDigest], va)
	}
	for digest, list := range grouped {
		uniq, err := dedupeApprovals(list)
		if err != nil {
			return nil, err
		}
		grouped[digest] = uniq
	}
	return grouped, nil
}

// rememberKey rejects two different identities for one key id.
func rememberKey(m map[string]Identity, keyID string, id Identity) error {
	if keyID == "" {
		return fmt.Errorf("%w: key id", ErrBadSignature)
	}
	prev, ok := m[keyID]
	if !ok {
		m[keyID] = id
		return nil
	}
	if prev != id {
		return fmt.Errorf("%w: key identity", ErrReplay)
	}
	return nil
}

// isRequesterApproval reports an approval the requester signed, or one whose
// identity or key is the requester's. It does not count toward the threshold.
func isRequesterApproval(va verifiedApproval, req verifiedRequest) bool {
	if va.identity.ID == req.pred.Requester.ID {
		return true
	}
	if va.identity.Issuer == req.pred.Requester.Issuer && va.identity.Subject == req.pred.Requester.Subject {
		return true
	}
	return va.edID == req.signer.edID || va.mlID == req.signer.mlID
}

func dedupeApprovals(list []verifiedApproval) ([]verifiedApproval, error) {
	seenBytes := make(map[string]struct{}, len(list))
	seenEd := make(map[string]struct{}, len(list))
	seenMl := make(map[string]struct{}, len(list))
	uniq := make([]verifiedApproval, 0, len(list))
	for _, va := range list {
		if _, ok := seenBytes[va.canonical]; ok {
			continue
		}
		seenBytes[va.canonical] = struct{}{}
		if _, ok := seenEd[va.edID]; ok {
			return nil, fmt.Errorf("%w: ed25519", ErrReplay)
		}
		if _, ok := seenMl[va.mlID]; ok {
			return nil, fmt.Errorf("%w: mldsa65", ErrReplay)
		}
		seenEd[va.edID] = struct{}{}
		seenMl[va.mlID] = struct{}{}
		uniq = append(uniq, va)
	}
	return uniq, nil
}

func collectRevocations(in Input, roster []signerKey, reqs map[string]verifiedRequest) (map[string][]verifiedRevocation, error) {
	grouped := make(map[string][]verifiedRevocation)
	seen := make(map[string]map[string]struct{})
	for _, env := range in.Revocations {
		st, sk, err := verifyHuman(env, roster)
		if err != nil {
			return nil, err
		}
		pred, err := decodeRevocation(st)
		if err != nil {
			return nil, err
		}
		if err := identityMatches(sk, pred.Approver); err != nil {
			return nil, err
		}
		if err := requireTrust(pred.TrustDigest, in.TrustDigest, "revocation"); err != nil {
			return nil, err
		}
		req, ok := reqs[pred.RequestDigest]
		if !ok {
			return nil, fmt.Errorf("%w: revocation request", ErrMalformed)
		}
		// An under-powered revocation does not revoke and does not fail the
		// set. Failing the set would drop an unrelated acceptance (review-F4-4 O1).
		if !revokerAllowed(sk, req) {
			continue
		}
		canon, err := canonicalEnvelope(env)
		if err != nil {
			return nil, err
		}
		if seen[pred.RequestDigest] == nil {
			seen[pred.RequestDigest] = map[string]struct{}{}
		}
		if _, ok := seen[pred.RequestDigest][canon]; ok {
			continue
		}
		seen[pred.RequestDigest][canon] = struct{}{}
		grouped[pred.RequestDigest] = append(grouped[pred.RequestDigest], verifiedRevocation{
			requestDigest: pred.RequestDigest, canonical: canon, identity: pred.Approver,
		})
	}
	return grouped, nil
}

func revokerAllowed(sk signerKey, req verifiedRequest) bool {
	if sk.edID == req.signer.edID || sk.mlID == req.signer.mlID {
		return true
	}
	if sk.id == req.pred.Requester.ID {
		return true
	}
	if sk.issuer == req.pred.Requester.Issuer && sk.subject == req.pred.Requester.Subject {
		return true
	}
	return covers(sk.maxSeverity, req.pred.Severity)
}

func collectConsumptions(in Input, reqs map[string]verifiedRequest) (map[string]verifiedConsumption, error) {
	out := make(map[string]verifiedConsumption)
	seen := make(map[string]string)
	for _, env := range in.Consumptions {
		st, err := verifyConsumption(env, in.Log)
		if err != nil {
			return nil, err
		}
		pred, err := decodeConsumption(st)
		if err != nil {
			return nil, err
		}
		if err := requireTrust(pred.TrustDigest, in.TrustDigest, "consumption"); err != nil {
			return nil, err
		}
		req, ok := reqs[pred.RequestDigest]
		if !ok {
			return nil, fmt.Errorf("%w: consumption request", ErrMalformed)
		}
		if req.pred.Kind != KindAction || req.pred.Action == nil {
			return nil, fmt.Errorf("%w: %s", ErrConsumptionKind, pred.RequestDigest)
		}
		if pred.ParametersDigest != req.pred.Action.ParametersDigest {
			return nil, fmt.Errorf("%w: consumption", ErrParameters)
		}
		canon, err := canonicalEnvelope(env)
		if err != nil {
			return nil, err
		}
		if prev, ok := seen[pred.RequestDigest]; ok {
			if prev != canon {
				return nil, fmt.Errorf("%w: %s", ErrTwoConsumptions, pred.RequestDigest)
			}
			continue
		}
		seen[pred.RequestDigest] = canon
		out[pred.RequestDigest] = verifiedConsumption{
			requestDigest: pred.RequestDigest, canonical: canon, params: pred.ParametersDigest,
		}
	}
	return out, nil
}

func decide(in Input, req verifiedRequest, findings map[string]FindingRef, approvals []verifiedApproval, revocations []verifiedRevocation, consumption verifiedConsumption) (Outcome, error) {
	base := Outcome{
		Kind: req.pred.Kind, Fingerprint: req.pred.Fingerprint, RequestDigest: req.digest,
		Severity: req.pred.Severity, Expires: req.pred.Expires, Requester: req.pred.Requester,
		Reason: req.pred.Reason,
	}
	if req.pred.Kind == KindRiskAcceptance {
		f, ok := findings[req.pred.Fingerprint]
		if !ok {
			if err := deadlines(req.pred, ""); err != nil {
				return Outcome{}, err
			}
			base.Status = StatusUnmatched
			return base, nil
		}
		if err := deadlines(req.pred, f.Deadline); err != nil {
			return Outcome{}, err
		}
		base.CurrentSeverity = f.Severity
		return finish(in, base, req, f.Severity, approvals, revocations, false)
	}
	if err := deadlines(req.pred, ""); err != nil {
		return Outcome{}, err
	}
	base.CurrentSeverity = req.pred.Severity
	return finish(in, base, req, req.pred.Severity, approvals, revocations, consumption.canonical != "")
}

func deadlines(r Request, findingDeadline string) error {
	if r.Deadline != "" && r.Expires > r.Deadline {
		return fmt.Errorf("%w: request deadline", ErrDeadline)
	}
	if findingDeadline != "" && r.Expires > findingDeadline {
		return fmt.Errorf("%w: finding deadline", ErrDeadline)
	}
	return nil
}

func finish(in Input, base Outcome, req verifiedRequest, severity string, approvals []verifiedApproval, revocations []verifiedRevocation, consumed bool) (Outcome, error) {
	counted := countApprovers(approvals, severity)
	base.Approvers = counted
	enough := len(counted) >= approversNeeded(in.Trust.Policy, severity)
	if consumed {
		if !approvedNow(in.Time, req.pred, enough) {
			return Outcome{}, fmt.Errorf("%w: %s", ErrUnapprovedConsumption, req.digest)
		}
		base.Status = StatusConsumed
		base.Revoker = firstRevoker(revocations)
		return base, nil
	}
	if in.Time.IsZero() {
		base.Status = StatusNoTime
		return base, nil
	}
	if rev := firstRevoker(revocations); rev != nil {
		base.Status = StatusRevoked
		base.Revoker = rev
		return base, nil
	}
	day := utcDay(in.Time)
	if day < req.pred.Issued {
		base.Status = StatusNotYet
		return base, nil
	}
	if day > req.pred.Expires {
		base.Status = StatusExpired
		return base, nil
	}
	if !enough {
		base.Status = StatusInsufficient
		return base, nil
	}
	base.Status = StatusAccepted
	return base, nil
}

func approversNeeded(p trust.Policy, severity string) int {
	if severity == "critical" {
		return p.CriticalApprovers
	}
	return 1
}

func countApprovers(list []verifiedApproval, severity string) []Identity {
	var out []Identity
	seenID := map[string]struct{}{}
	seenPair := map[[2]string]struct{}{}
	seenEd := map[string]struct{}{}
	seenMl := map[string]struct{}{}
	for _, a := range list {
		if !covers(a.maxSeverity, severity) {
			continue
		}
		pair := [2]string{a.identity.Issuer, a.identity.Subject}
		if _, ok := seenID[a.identity.ID]; ok {
			continue
		}
		if _, ok := seenPair[pair]; ok {
			continue
		}
		if _, ok := seenEd[a.edID]; ok {
			continue
		}
		if _, ok := seenMl[a.mlID]; ok {
			continue
		}
		seenID[a.identity.ID] = struct{}{}
		seenPair[pair] = struct{}{}
		seenEd[a.edID] = struct{}{}
		seenMl[a.mlID] = struct{}{}
		out = append(out, a.identity)
	}
	return out
}

func approvedNow(t time.Time, r Request, enough bool) bool {
	if t.IsZero() || !enough {
		return false
	}
	day := utcDay(t)
	return day >= r.Issued && day <= r.Expires
}

func firstRevoker(rs []verifiedRevocation) *Identity {
	if len(rs) == 0 {
		return nil
	}
	cp := rs[0].identity
	return &cp
}

func utcDay(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}
