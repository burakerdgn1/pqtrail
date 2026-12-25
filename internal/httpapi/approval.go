package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
)

// ApprovalStore is the persistence behind the approval, consume, revoke, and
// trust routes. *store.Store implements it. A nil store leaves the routes at 501.
type ApprovalStore interface {
	PutRequest(ctx context.Context, projectID string, envelope []byte, appendFn func(context.Context) (uint64, error)) (string, error)
	PutApproval(ctx context.Context, requestID string, envelope []byte, appendFn func(context.Context) (uint64, error)) (string, error)
	PutRevocation(ctx context.Context, approvalID string, envelope []byte, appendFn func(context.Context) (uint64, error)) error
	PutTrust(ctx context.Context, root string, envelope []byte) (int, error)
	CurrentTrust(ctx context.Context) (version int, envelope []byte, ok bool, err error)
	LoadApproval(ctx context.Context, approvalID string) (requestID, requestDigest, kind, parametersDigest string, ok bool, err error)
	DecisionInputs(ctx context.Context, requestID string) (request []byte, approvals [][]byte, revocation []byte, ok bool, err error)
	Consume(ctx context.Context, requestID string, leaf []byte, append func(context.Context) (uint64, error)) error
	ProjectForApprovalRequest(ctx context.Context, requestID string) (string, bool, error)
	ProjectForApproval(ctx context.Context, approvalID string) (string, bool, error)
}

var (
	errNoTrust  = errors.New("httpapi: no current trust")
	errBadTrust = errors.New("httpapi: bad trust document")
)

func (s *Server) postApprovalRequest(w http.ResponseWriter, r *http.Request) {
	// The gate authorized this value. Reading the body again could name another project.
	req, ok := approvalRequestFrom(r)
	if !ok {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid approval request")
		return
	}
	// kind and reason are accepted by the contract and ignored. The envelope is the request.
	if req.Envelope == nil || *req.Envelope == "" {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return
	}
	doc, digest, err := s.currentTrust(r.Context())
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	envBytes := []byte(*req.Envelope)
	env, err := evidence.ParseEnvelope(envBytes)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return
	}
	opened, _, err := approval.OpenRequest(env, doc)
	if err != nil || opened.TrustDigest != digest {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return
	}
	when, fresh := s.witnessAt(r.Context())
	if !fresh {
		writeProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "witness unreachable")
		return
	}
	// issued is the witness's UTC civil date, not the server clock.
	if opened.Issued != when.UTC().Format(time.DateOnly) {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "issued date mismatch")
		return
	}
	if s.appendSigned == nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "store unavailable")
		return
	}
	var id string
	err = s.putLogged(r.Context(), envBytes, func(envelope []byte, appendFn appendFunc) (err error) {
		id, err = s.approvals.PutRequest(r.Context(), req.ProjectID, envelope, appendFn)
		return err
	})
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, Accepted{Id: id})
}

func (s *Server) postApproval(w http.ResponseWriter, r *http.Request, requestID string) {
	raw, ok := readEnvelope(w, r)
	if !ok {
		return
	}
	doc, _, err := s.currentTrust(r.Context())
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	env, err := evidence.ParseEnvelope(raw)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return
	}
	_, signed, err := approval.OpenApproval(env, doc)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return
	}
	if !approverAllowed(w, r, signed.Identity) {
		return
	}
	if s.appendSigned == nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "store unavailable")
		return
	}
	var id string
	err = s.putLogged(r.Context(), raw, func(envelope []byte, appendFn appendFunc) (err error) {
		id, err = s.approvals.PutApproval(r.Context(), requestID, envelope, appendFn)
		return err
	})
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, Accepted{Id: id})
}

func (s *Server) postConsume(w http.ResponseWriter, r *http.Request, approvalID string) {
	var req ConsumeRequest
	if err := decodeBody(r, &req); err != nil || req.ParametersDigest == "" {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid parameters")
		return
	}
	requestID, requestDigest, kind, stored, ok, err := s.approvals.LoadApproval(r.Context(), approvalID)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	if !ok {
		writeProblem(w, http.StatusNotFound, "Not Found", "resource not found")
		return
	}
	if kind != approval.KindAction || stored != req.ParametersDigest {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid parameters")
		return
	}
	when, fresh := s.witnessAt(r.Context())
	if !fresh {
		writeProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "witness unreachable")
		return
	}
	doc, trustDigest, err := s.currentTrust(r.Context())
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	if !s.consumptionAccepted(w, r, doc, trustDigest, when, requestID) {
		return
	}
	if s.signConsumption == nil || s.appendSigned == nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "store unavailable")
		return
	}
	// requestDigest is the statement hash in the consumption predicate.
	// requestID is the envelope id Consume and a later rebuild share.
	leaf, err := s.signConsumption(requestDigest, req.ParametersDigest, trustDigest)
	if err != nil || len(leaf) == 0 {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "store unavailable")
		return
	}
	err = s.putLogged(r.Context(), leaf, func(leaf []byte, appendFn appendFunc) error {
		return s.approvals.Consume(r.Context(), requestID, leaf, appendFn)
	})
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, Accepted{Id: approvalID})
}

func (s *Server) postRevocation(w http.ResponseWriter, r *http.Request, approvalID string) {
	raw, ok := readEnvelope(w, r)
	if !ok {
		return
	}
	doc, _, err := s.currentTrust(r.Context())
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	env, err := evidence.ParseEnvelope(raw)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return
	}
	_, signed, err := approval.OpenRevocation(env, doc)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return
	}
	if !approverAllowed(w, r, signed.Identity) {
		return
	}
	if s.appendSigned == nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "store unavailable")
		return
	}
	err = s.putLogged(r.Context(), raw, func(envelope []byte, appendFn appendFunc) error {
		return s.approvals.PutRevocation(r.Context(), approvalID, envelope, appendFn)
	})
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, Accepted{Id: approvalID})
}

type appendFunc = func(context.Context) (uint64, error)

// putLogged runs putOnce. When an earlier request with the same statement got
// no answer, the store holds that request's envelope, and putLogged finishes
// the write with it: the log then has the statement once.
func (s *Server) putLogged(ctx context.Context, envelope []byte, put func([]byte, appendFunc) error) error {
	err := s.putOnce(ctx, envelope, put)
	var pending *store.PendingEnvelope
	if errors.As(err, &pending) {
		return s.putOnce(ctx, pending.Envelope, put)
	}
	return err
}

// putOnce runs put, a store write that appends envelope to the log, and then
// the Logged hook if the entry is in the log: put appended it, whatever failed
// afterwards, or put found it there and succeeded. A client that hangs up stops
// neither the append, whose outcome would then be unknown, nor the hook. If the
// append fails, its outcome is unknown, and the LogUnknown hook runs instead.
func (s *Server) putOnce(ctx context.Context, envelope []byte, put func([]byte, appendFunc) error) error {
	appended, unknown := false, false
	err := put(envelope, func(ctx context.Context) (uint64, error) {
		index, err := s.appendSigned(context.WithoutCancel(ctx), envelope)
		appended, unknown = err == nil, err != nil
		return index, err
	})
	hook := s.logged
	if unknown {
		hook = s.logUnknown
	}
	if hook != nil && (appended || unknown || err == nil) {
		hook(context.WithoutCancel(ctx))
	}
	return err
}

func (s *Server) getTrust(w http.ResponseWriter, r *http.Request) {
	version, raw, ok, err := s.approvals.CurrentTrust(r.Context())
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	if !ok {
		writeProblem(w, http.StatusNotFound, "Not Found", "resource not found")
		return
	}
	writeJSON(w, http.StatusOK, TrustDocument{Version: version, Payload: string(raw)})
}

func (s *Server) postTrust(w http.ResponseWriter, r *http.Request) {
	raw, ok := readEnvelope(w, r)
	if !ok {
		return
	}
	if s.keys.TrustRoot == "" {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid trust root")
		return
	}
	version, err := s.approvals.PutTrust(r.Context(), s.keys.TrustRoot, raw)
	if err != nil {
		writeApprovalErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, TrustAccepted{Version: version})
}

func (s *Server) currentTrust(ctx context.Context) (*trust.Document, string, error) {
	_, raw, ok, err := s.approvals.CurrentTrust(ctx)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", errNoTrust
	}
	env, err := evidence.ParseEnvelope(raw)
	if err != nil {
		return nil, "", errBadTrust
	}
	doc, err := trust.Parse(env.Payload)
	if err != nil {
		return nil, "", errBadTrust
	}
	return doc, trust.Digest(env.Payload), nil
}

// witnessAt returns the witness time when it is present and not older than
// the configured maximum age. The decision uses this time, not the wall clock.
func (s *Server) witnessAt(ctx context.Context) (time.Time, bool) {
	if s.witnessTime == nil {
		return time.Time{}, false
	}
	wt, err := s.witnessTime(ctx)
	if err != nil || wt.IsZero() {
		return time.Time{}, false
	}
	if s.now().Sub(wt) > s.maxWitnessAge {
		return time.Time{}, false
	}
	return wt, true
}

// consumptionAccepted is false when Evaluate would not call this request accepted.
// The handler writes the rejection and does not sign.
func (s *Server) consumptionAccepted(w http.ResponseWriter, r *http.Request, doc *trust.Document, trustDigest string, when time.Time, requestID string) bool {
	reqRaw, apprRaw, revRaw, ok, err := s.approvals.DecisionInputs(r.Context(), requestID)
	if err != nil {
		writeApprovalErr(w, err)
		return false
	}
	if !ok {
		writeProblem(w, http.StatusNotFound, "Not Found", "resource not found")
		return false
	}
	reqEnv, err := evidence.ParseEnvelope(reqRaw)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return false
	}
	appr, err := parseEnvelopes(apprRaw)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return false
	}
	var revs []*evidence.Envelope
	if len(revRaw) > 0 {
		rev, err := evidence.ParseEnvelope(revRaw)
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
			return false
		}
		revs = []*evidence.Envelope{rev}
	}
	out, err := approval.Evaluate(approval.Input{
		Trust: doc, TrustDigest: trustDigest, Time: when,
		Requests: []*evidence.Envelope{reqEnv}, Approvals: appr, Revocations: revs,
	})
	if err != nil || len(out) != 1 {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "store unavailable")
		return false
	}
	switch out[0].Status {
	case approval.StatusAccepted:
		return true
	case approval.StatusRevoked:
		writeProblem(w, http.StatusConflict, "Conflict", "approval revoked")
		return false
	default:
		writeProblem(w, http.StatusForbidden, "Forbidden", "approval not accepted")
		return false
	}
}

func parseEnvelopes(raws [][]byte) ([]*evidence.Envelope, error) {
	out := make([]*evidence.Envelope, 0, len(raws))
	for _, raw := range raws {
		env, err := evidence.ParseEnvelope(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, env)
	}
	return out, nil
}

func approverAllowed(w http.ResponseWriter, r *http.Request, id approval.Identity) bool {
	p, ok := principalFrom(r)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "Unauthorized", "bearer token required")
		return false
	}
	if p.Issuer != id.Issuer || p.Subject != id.Subject {
		writeProblem(w, http.StatusForbidden, "Forbidden", "approver identity mismatch")
		return false
	}
	return true
}

func readEnvelope(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	var body EnvelopeBody
	if err := decodeBody(r, &body); err != nil || body.Envelope == "" {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid envelope")
		return nil, false
	}
	return []byte(body.Envelope), true
}

func decodeBody(r *http.Request, dst any) error {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	return decodeStrict(body, dst)
}

func writeApprovalErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errNoTrust):
		writeProblem(w, http.StatusBadRequest, "Bad Request", "no current trust")
	case errors.Is(err, errBadTrust):
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid trust")
	case errors.Is(err, store.ErrConsumed):
		writeProblem(w, http.StatusConflict, "Conflict", "approval already consumed")
	case errors.Is(err, store.ErrTarget):
		writeProblem(w, http.StatusNotFound, "Not Found", "resource not found")
	case errors.Is(err, store.ErrRevocationDenied):
		writeProblem(w, http.StatusForbidden, "Forbidden", "revocation not permitted")
	case errors.Is(err, store.ErrConflict):
		writeProblem(w, http.StatusConflict, "Conflict", "conflict")
	case errors.Is(err, store.ErrRevoked):
		writeProblem(w, http.StatusConflict, "Conflict", "approval revoked")
	case errors.Is(err, store.ErrRevocationPending):
		writeProblem(w, http.StatusConflict, "Conflict", "revocation pending")
	case errors.Is(err, store.ErrStatementPending):
		writeProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "statement pending")
	default:
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "store unavailable")
	}
}
