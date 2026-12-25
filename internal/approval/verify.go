package approval

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"

	"encoding/json/jsontext"
	json "encoding/json/v2"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

// signerKey is one trust approver's public keys, decoded from the exported
// base64 fields. The trust package keeps the parsed keys unexported.
type signerKey struct {
	id          string
	issuer      string
	subject     string
	maxSeverity string
	ed          ed25519.PublicKey
	ml          *mldsa.PublicKey
	edID        string
	mlID        string
}

func loadRoster(doc *trust.Document) ([]signerKey, error) {
	if doc == nil {
		return nil, fmt.Errorf("%w: nil trust", ErrMalformed)
	}
	out := make([]signerKey, len(doc.Approvers))
	seen := make(map[string]struct{}, len(doc.Approvers)*2)
	for i, a := range doc.Approvers {
		edRaw, err := base64.StdEncoding.Strict().DecodeString(a.Ed25519)
		if err != nil || len(edRaw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: ed25519 public key", ErrMalformed)
		}
		ed := append(ed25519.PublicKey(nil), edRaw...)
		mlRaw, err := base64.StdEncoding.Strict().DecodeString(a.MLDSA65)
		if err != nil {
			return nil, fmt.Errorf("%w: mldsa65 public key", ErrMalformed)
		}
		ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mlRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: mldsa65 public key", ErrMalformed)
		}
		edID := evidence.KeyIDEd25519(ed)
		mlID := evidence.KeyIDMLDSA65(ml)
		if _, ok := seen[edID]; ok {
			return nil, fmt.Errorf("%w: duplicate ed25519 key", ErrMalformed)
		}
		if _, ok := seen[mlID]; ok {
			return nil, fmt.Errorf("%w: duplicate mldsa65 key", ErrMalformed)
		}
		seen[edID] = struct{}{}
		seen[mlID] = struct{}{}
		out[i] = signerKey{
			id: a.ID, issuer: a.OIDC.Issuer, subject: a.OIDC.Subject, maxSeverity: a.MaxSeverity,
			ed: ed, ml: ml, edID: edID, mlID: mlID,
		}
	}
	return out, nil
}

func verifyHuman(env *evidence.Envelope, roster []signerKey) (*evidence.Statement, signerKey, error) {
	if env == nil {
		return nil, signerKey{}, fmt.Errorf("%w: nil envelope", ErrMalformed)
	}
	if env.PayloadType != evidence.PayloadType {
		return nil, signerKey{}, fmt.Errorf("%w: payload type", ErrMalformed)
	}
	if len(env.Payload) == 0 || len(env.Payload) > 1<<20 {
		return nil, signerKey{}, fmt.Errorf("%w: payload size", ErrMalformed)
	}
	if len(env.Signatures) != 2 {
		return nil, signerKey{}, fmt.Errorf("%w: signature count %d", ErrBadSignature, len(env.Signatures))
	}
	sk, err := matchAndVerify(env, roster)
	if err != nil {
		return nil, signerKey{}, err
	}
	st, err := evidence.ParseStatement(env.Payload)
	if err != nil {
		return nil, signerKey{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return st, sk, nil
}

func matchAndVerify(env *evidence.Envelope, roster []signerKey) (signerKey, error) {
	msg := evidence.PAE(env.PayloadType, env.Payload)
	found := false
	var matched signerKey
	for i := range roster {
		sk := &roster[i]
		edSig, mlSig, ok := pairSigs(env.Signatures, sk.edID, sk.mlID)
		if !ok {
			continue
		}
		if found {
			return signerKey{}, fmt.Errorf("%w: ambiguous signer", ErrBadSignature)
		}
		if len(edSig) != ed25519.SignatureSize || !ed25519.Verify(sk.ed, msg, edSig) {
			return signerKey{}, fmt.Errorf("%w: ed25519", ErrBadSignature)
		}
		if len(mlSig) != mldsa.MLDSA65().SignatureSize() {
			return signerKey{}, fmt.Errorf("%w: mldsa65 length", ErrBadSignature)
		}
		if err := mldsa.Verify(sk.ml, msg, mlSig, &mldsa.Options{Context: evidence.MLDSAContext}); err != nil {
			return signerKey{}, fmt.Errorf("%w: mldsa65", ErrBadSignature)
		}
		matched = *sk
		found = true
	}
	if !found {
		return signerKey{}, fmt.Errorf("%w: signer", ErrBadSignature)
	}
	return matched, nil
}

func pairSigs(sigs []evidence.Signature, edID, mlID string) (edSig, mlSig []byte, ok bool) {
	var edSeen, mlSeen bool
	for _, s := range sigs {
		switch s.KeyID {
		case edID:
			if edSeen {
				return nil, nil, false
			}
			edSeen = true
			edSig = s.Sig
		case mlID:
			if mlSeen {
				return nil, nil, false
			}
			mlSeen = true
			mlSig = s.Sig
		default:
			return nil, nil, false
		}
	}
	if !edSeen || !mlSeen {
		return nil, nil, false
	}
	return edSig, mlSig, true
}

func identityMatches(sk signerKey, id Identity) error {
	if id.ID != sk.id || id.Issuer != sk.issuer || id.Subject != sk.subject {
		return fmt.Errorf("%w: identity", ErrBadSignature)
	}
	return nil
}

func checkSubject(st *evidence.Statement, name string) error {
	if st == nil || len(st.Subject) != 1 || st.Subject[0].Name != name {
		return fmt.Errorf("%w: subject", ErrMalformed)
	}
	got := st.Subject[0].Digest["sha256"]
	if got != digestHex(st.Predicate) {
		return fmt.Errorf("%w: subject digest", ErrMalformed)
	}
	return nil
}

func decodePredicate(raw []byte, v any) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: empty predicate", ErrMalformed)
	}
	if err := json.Unmarshal(raw, v, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return nil
}

// requestWire tracks presence of omitempty fields. A JSON null or empty
// string for those fields is malformed rather than "absent".
type requestWire struct {
	Version     string   `json:"version"`
	Kind        string   `json:"kind"`
	Fingerprint *string  `json:"fingerprint,omitempty"`
	Action      *Action  `json:"action,omitempty"`
	Severity    string   `json:"severity"`
	Deadline    *string  `json:"deadline,omitempty"`
	Issued      string   `json:"issued"`
	Expires     string   `json:"expires"`
	Reason      string   `json:"reason"`
	TrustDigest string   `json:"trustDigest"`
	Requester   Identity `json:"requester"`
}

func wireRequest(w requestWire) (Request, error) {
	r := Request{
		Version: w.Version, Kind: w.Kind, Severity: w.Severity,
		Issued: w.Issued, Expires: w.Expires, Reason: w.Reason,
		TrustDigest: w.TrustDigest, Requester: w.Requester, Action: w.Action,
	}
	if w.Fingerprint != nil {
		if *w.Fingerprint == "" {
			return Request{}, fmt.Errorf("%w: fingerprint", ErrMalformed)
		}
		r.Fingerprint = *w.Fingerprint
	}
	if w.Deadline != nil {
		if *w.Deadline == "" {
			return Request{}, fmt.Errorf("%w: deadline", ErrMalformed)
		}
		r.Deadline = *w.Deadline
	}
	return r, nil
}

// parseRequestPredicate decodes a request predicate. It is the fuzz target.
func parseRequestPredicate(data []byte) (Request, error) {
	if len(data) > 1<<20 {
		return Request{}, fmt.Errorf("%w: predicate size", ErrMalformed)
	}
	var w requestWire
	if err := decodePredicate(data, &w); err != nil {
		return Request{}, err
	}
	r, err := wireRequest(w)
	if err != nil {
		return Request{}, err
	}
	if err := validateRequest(&r, validateOpts{}); err != nil {
		return Request{}, err
	}
	return r, nil
}

func decodeRequest(st *evidence.Statement) (Request, error) {
	if st.PredicateType != PredicateRequest {
		return Request{}, fmt.Errorf("%w: predicate type", ErrMalformed)
	}
	if err := checkSubject(st, subjectRequest); err != nil {
		return Request{}, err
	}
	return parseRequestPredicate(st.Predicate)
}

func decodeApproval(st *evidence.Statement) (Approval, error) {
	if st.PredicateType != PredicateApproval {
		return Approval{}, fmt.Errorf("%w: predicate type", ErrMalformed)
	}
	if err := checkSubject(st, subjectApproval); err != nil {
		return Approval{}, err
	}
	var a Approval
	if err := decodePredicate(st.Predicate, &a); err != nil {
		return Approval{}, err
	}
	if err := validateApprovalFields(a.Version, VersionApproval, a.RequestDigest, a.TrustDigest, a.Approver); err != nil {
		return Approval{}, err
	}
	return a, nil
}

func decodeRevocation(st *evidence.Statement) (Revocation, error) {
	if st.PredicateType != PredicateRevocation {
		return Revocation{}, fmt.Errorf("%w: predicate type", ErrMalformed)
	}
	if err := checkSubject(st, subjectRevocation); err != nil {
		return Revocation{}, err
	}
	var r Revocation
	if err := decodePredicate(st.Predicate, &r); err != nil {
		return Revocation{}, err
	}
	if err := validateApprovalFields(r.Version, VersionRevocation, r.RequestDigest, r.TrustDigest, r.Approver); err != nil {
		return Revocation{}, err
	}
	return r, nil
}

func decodeConsumption(st *evidence.Statement) (Consumption, error) {
	if st.PredicateType != PredicateConsumption {
		return Consumption{}, fmt.Errorf("%w: predicate type", ErrMalformed)
	}
	if err := checkSubject(st, subjectConsumption); err != nil {
		return Consumption{}, err
	}
	var c Consumption
	if err := decodePredicate(st.Predicate, &c); err != nil {
		return Consumption{}, err
	}
	// "useID":"" and null decode to the same as no use id. Only its absence is
	// the old format.
	var member struct {
		UseID jsontext.Value `json:"useID"`
	}
	if err := json.Unmarshal(st.Predicate, &member); err != nil || member.UseID != nil && c.UseID == "" {
		return Consumption{}, fmt.Errorf("%w: useID", ErrMalformed)
	}
	if err := validateConsumption(&c, validateOpts{}); err != nil {
		return Consumption{}, err
	}
	return c, nil
}

func verifyConsumption(env *evidence.Envelope, v *evidence.Verifier) (*evidence.Statement, error) {
	if env == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrMalformed)
	}
	if v == nil {
		return nil, fmt.Errorf("%w: nil log verifier", ErrMalformed)
	}
	st, err := evidence.VerifyEnvelope(v, env)
	if err != nil {
		if errors.Is(err, evidence.ErrBadSignature) || errors.Is(err, evidence.ErrMissingSignature) || errors.Is(err, evidence.ErrDuplicateSignature) {
			return nil, fmt.Errorf("%w: %w", ErrBadSignature, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return st, nil
}
