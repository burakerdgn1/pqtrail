package approval

import (
	"fmt"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

// Signed is one human envelope whose key and predicate identity are the same
// trust-file record.
type Signed struct {
	Statement   *evidence.Statement
	Identity    Identity
	MaxSeverity string
}

// OpenHuman verifies env against doc and returns the approver record that signed it.
// The predicate identity must be that same record.
func OpenHuman(env *evidence.Envelope, doc *trust.Document) (Signed, error) {
	roster, err := loadRoster(doc)
	if err != nil {
		return Signed{}, err
	}
	st, sk, err := verifyHuman(env, roster)
	if err != nil {
		return Signed{}, err
	}
	return Signed{
		Statement:   st,
		Identity:    Identity{ID: sk.id, Issuer: sk.issuer, Subject: sk.subject},
		MaxSeverity: sk.maxSeverity,
	}, nil
}

// OpenRequest verifies a request envelope and decodes its predicate.
func OpenRequest(env *evidence.Envelope, doc *trust.Document) (Request, Signed, error) {
	signed, err := OpenHuman(env, doc)
	if err != nil {
		return Request{}, Signed{}, err
	}
	req, err := decodeRequest(signed.Statement)
	if err != nil {
		return Request{}, Signed{}, err
	}
	if err := identityMatches(signerKey{id: signed.Identity.ID, issuer: signed.Identity.Issuer, subject: signed.Identity.Subject}, req.Requester); err != nil {
		return Request{}, Signed{}, err
	}
	return req, signed, nil
}

// OpenApproval verifies an approval envelope and decodes its predicate.
func OpenApproval(env *evidence.Envelope, doc *trust.Document) (Approval, Signed, error) {
	signed, err := OpenHuman(env, doc)
	if err != nil {
		return Approval{}, Signed{}, err
	}
	a, err := decodeApproval(signed.Statement)
	if err != nil {
		return Approval{}, Signed{}, err
	}
	if err := identityMatches(signerKey{id: signed.Identity.ID, issuer: signed.Identity.Issuer, subject: signed.Identity.Subject}, a.Approver); err != nil {
		return Approval{}, Signed{}, err
	}
	return a, signed, nil
}

// MayRevoke reports whether revocation's signer may revoke request.
// The rule is revokerAllowed: the requester, or an approver whose maximum
// severity covers the request. An under-powered revocation is false and is
// not an error. A bad signature or a different request digest is an error.
func MayRevoke(doc *trust.Document, request, revocation *evidence.Envelope) (bool, error) {
	if doc == nil || request == nil || revocation == nil {
		return false, fmt.Errorf("%w: revocation", ErrMalformed)
	}
	roster, err := loadRoster(doc)
	if err != nil {
		return false, err
	}
	reqSt, reqKey, err := verifyHuman(request, roster)
	if err != nil {
		return false, err
	}
	reqPred, err := decodeRequest(reqSt)
	if err != nil {
		return false, err
	}
	if err := identityMatches(reqKey, reqPred.Requester); err != nil {
		return false, err
	}
	revSt, revKey, err := verifyHuman(revocation, roster)
	if err != nil {
		return false, err
	}
	revPred, err := decodeRevocation(revSt)
	if err != nil {
		return false, err
	}
	if err := identityMatches(revKey, revPred.Approver); err != nil {
		return false, err
	}
	if revPred.RequestDigest != evidence.DigestOf(request.Payload) {
		return false, fmt.Errorf("%w: revocation request", ErrMalformed)
	}
	return revokerAllowed(revKey, verifiedRequest{pred: reqPred, signer: reqKey}), nil
}

// OpenRevocation verifies a revocation envelope and decodes its predicate.
func OpenRevocation(env *evidence.Envelope, doc *trust.Document) (Revocation, Signed, error) {
	signed, err := OpenHuman(env, doc)
	if err != nil {
		return Revocation{}, Signed{}, err
	}
	r, err := decodeRevocation(signed.Statement)
	if err != nil {
		return Revocation{}, Signed{}, err
	}
	if err := identityMatches(signerKey{id: signed.Identity.ID, issuer: signed.Identity.Issuer, subject: signed.Identity.Subject}, r.Approver); err != nil {
		return Revocation{}, Signed{}, err
	}
	return r, signed, nil
}
