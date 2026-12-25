package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	"pqtrail/internal/oidc"
	"pqtrail/internal/rbac"
)

// gate authenticates, authorizes, limits the body, and replays a stored POST.
// Authorization runs before an idempotency hit, so a lost role does not replay.
// A key is reserved before the handler runs, then the lock is released.
// The same key waits for that call and replays it. A different key runs at the same time.
func (s *Server) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, pattern := splitPattern(r)
		if rbac.Authorize(method, pattern, "", nil) {
			next.ServeHTTP(w, r)
			return
		}
		principal, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		limit := bodyLimit(method, pattern)
		body, err := readBody(r, limit)
		if errors.Is(err, errBodyTooLarge) {
			writeProblem(w, http.StatusRequestEntityTooLarge, "Payload Too Large", "request body too large")
			return
		}
		if err != nil {
			writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid body")
			return
		}
		at, code := s.resolveProject(r, pattern, body)
		switch code {
		case http.StatusBadRequest:
			writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid approval request")
			return
		case http.StatusNotFound:
			writeProblem(w, http.StatusNotFound, "Not Found", "resource not found")
			return
		}
		bindings, err := s.directory.Bindings(r.Context(), principal.Issuer, principal.Subject)
		if err != nil {
			writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "directory unavailable")
			return
		}
		if !rbac.Authorize(method, pattern, at.projectID, bindings) {
			writeProblem(w, http.StatusForbidden, "Forbidden", "forbidden")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		ctx := withPrincipal(r.Context(), principal)
		if at.request != nil {
			ctx = withApprovalRequest(ctx, *at.request)
		}
		r = r.WithContext(ctx)
		if method == http.MethodPost {
			s.servePost(w, r, principal, body, next)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (oidc.Principal, bool) {
	raw, ok := bearerToken(r)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "Unauthorized", "bearer token required")
		return oidc.Principal{}, false
	}
	principal, err := s.verifier.Validate(r.Context(), raw)
	if err != nil {
		writeProblem(w, http.StatusUnauthorized, "Unauthorized", "bearer token rejected")
		return oidc.Principal{}, false
	}
	return principal, true
}

// target is what one call is authorized for. request is set only for the
// approval-request route, whose project comes from the body: the handler
// receives this decoded value and does not read the project a second time.
type target struct {
	projectID string
	request   *CreateApprovalRequest
}

func (s *Server) resolveProject(r *http.Request, pattern string, body []byte) (target, int) {
	switch pattern {
	case "/healthz", "/readyz", "/v1/projects", "/v1/trust", "/v1/log/{path...}":
		return target{}, 0
	case "/v1/projects/{projectID}/scans",
		"/v1/projects/{projectID}/assets",
		"/v1/projects/{projectID}/findings",
		"/v1/projects/{projectID}/history":
		return target{projectID: r.PathValue("projectID")}, 0
	case "/v1/approval-requests":
		req, err := decodeApprovalRequest(body)
		if err != nil {
			return target{}, http.StatusBadRequest
		}
		return target{projectID: req.ProjectID, request: &req}, 0
	case "/v1/approval-requests/{requestID}/approvals":
		id, ok := s.resources.ProjectForApprovalRequest(r.Context(), r.PathValue("requestID"))
		if !ok {
			return target{}, http.StatusNotFound
		}
		return target{projectID: id}, 0
	case "/v1/approvals/{approvalID}/consume", "/v1/approvals/{approvalID}/revocations":
		id, ok := s.resources.ProjectForApproval(r.Context(), r.PathValue("approvalID"))
		if !ok {
			return target{}, http.StatusNotFound
		}
		return target{projectID: id}, 0
	case "/v1/scans/{scanID}/evidence-package":
		id, ok := s.resources.ProjectForScan(r.Context(), r.PathValue("scanID"))
		if !ok {
			return target{}, http.StatusNotFound
		}
		return target{projectID: id}, 0
	default:
		return target{}, http.StatusForbidden
	}
}

// decodeApprovalRequest reads the one body whose project decides access.
// The project must be present and not empty.
func decodeApprovalRequest(body []byte) (CreateApprovalRequest, error) {
	var req CreateApprovalRequest
	if err := decodeStrict(body, &req); err != nil {
		return CreateApprovalRequest{}, err
	}
	if req.ProjectID == "" {
		return CreateApprovalRequest{}, errBadProject
	}
	return req, nil
}

var errBadProject = errors.New("httpapi: approval project")

type approvalRequestKey struct{}

func withApprovalRequest(ctx context.Context, req CreateApprovalRequest) context.Context {
	return context.WithValue(ctx, approvalRequestKey{}, req)
}

// approvalRequestFrom returns the body the gate authorized.
func approvalRequestFrom(r *http.Request) (CreateApprovalRequest, bool) {
	req, ok := r.Context().Value(approvalRequestKey{}).(CreateApprovalRequest)
	return req, ok && req.ProjectID != ""
}

type idemKey struct {
	issuer  string
	subject string
	method  string
	path    string
	key     string
}

type idemEntry struct {
	sum    [32]byte
	status int
	ctype  string
	body   []byte
	at     time.Time
}

const (
	idemTTL = 24 * time.Hour
	// One identity can post the approvals that lead to a consume and then
	// fifty parallel consumes, each with its own key. 32 stopped that burst.
	idemPerIdentity = 64
	idemTotal       = 1024

	idemTooManyDetail = "too many idempotency keys"
)

// idemStore remembers one response per caller, method, path, and key.
// A lost role never reaches the store: the gate authorizes first.
// Each entry lives 24h from its first store. A replay does not extend that.
// Live keys are capped per issuer+subject and in total. A full cap refuses
// a new key; it does not drop a live one. inflight counts toward the cap.
type idemStore struct {
	mu       sync.Mutex
	m        map[idemKey]idemEntry
	inflight map[idemKey]*idemCall
	now      func() time.Time
}

// idemCall is one handler running for a key. Waiters block on done.
type idemCall struct {
	done chan struct{}
	once sync.Once
}

func (c *idemCall) finish() {
	c.once.Do(func() { close(c.done) })
}

func newIdemStore(now func() time.Time) *idemStore {
	if now == nil {
		now = time.Now
	}
	return &idemStore{
		m:        map[idemKey]idemEntry{},
		inflight: map[idemKey]*idemCall{},
		now:      now,
	}
}

func (s *Server) servePost(w http.ResponseWriter, r *http.Request, principal oidc.Principal, body []byte, next http.Handler) {
	key := r.Header.Get("Idempotency-Key")
	if !utf8.ValidString(key) || utf8.RuneCountInString(key) < 1 || utf8.RuneCountInString(key) > maxIdempotencyKey {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid idempotency key")
		return
	}
	sum := sha256.Sum256(body)
	id := idemKey{
		issuer:  principal.Issuer,
		subject: principal.Subject,
		method:  r.Method,
		path:    r.URL.Path,
		key:     key,
	}
	for {
		s.idem.mu.Lock()
		now := s.idem.now()
		s.idem.evict(now)
		if e, ok := s.idem.m[id]; ok {
			s.idem.mu.Unlock()
			if e.sum != sum {
				writeProblem(w, http.StatusConflict, "Conflict", "idempotency key reused with a different body")
				return
			}
			replay(w, e)
			return
		}
		if call, ok := s.idem.inflight[id]; ok {
			s.idem.mu.Unlock()
			<-call.done
			continue
		}
		if s.idem.exceeds(principal.Issuer, principal.Subject) {
			s.idem.mu.Unlock()
			writeProblem(w, http.StatusTooManyRequests, "Too Many Requests", idemTooManyDetail)
			return
		}
		call := &idemCall{done: make(chan struct{})}
		s.idem.inflight[id] = call
		s.idem.mu.Unlock()

		capw := &capture{ResponseWriter: w}
		func() {
			defer func() {
				s.idem.mu.Lock()
				delete(s.idem.inflight, id)
				s.idem.mu.Unlock()
				call.finish()
			}()
			next.ServeHTTP(capw, r)
			status := capw.status
			if status == 0 {
				status = http.StatusOK
			}
			// 401 and 403 are not a finished write. A 5xx is not either, except 501:
			// unimplemented routes are stable for the life of the process, and
			// the idempotency tests replay that status. 500, 502, and 503 must
			// run the handler again. A pending statement, an unreachable
			// witness, or a handler failure is not a result to keep for 24h.
			if status == http.StatusUnauthorized ||
				status == http.StatusForbidden ||
				(status >= 500 && status != http.StatusNotImplemented) {
				return
			}
			stored := append([]byte(nil), capw.buf.Bytes()...)
			s.idem.mu.Lock()
			s.idem.m[id] = idemEntry{
				sum:    sum,
				status: status,
				ctype:  w.Header().Get("Content-Type"),
				body:   stored,
				at:     now,
			}
			s.idem.mu.Unlock()
		}()
		return
	}
}

func (s *idemStore) evict(now time.Time) {
	for k, e := range s.m {
		if !now.Before(e.at.Add(idemTTL)) {
			delete(s.m, k)
		}
	}
}

func (s *idemStore) exceeds(issuer, subject string) bool {
	if len(s.m)+len(s.inflight) >= idemTotal {
		return true
	}
	n := 0
	count := func(k idemKey) {
		if k.issuer == issuer && k.subject == subject {
			n++
		}
	}
	for k := range s.m {
		count(k)
	}
	for k := range s.inflight {
		count(k)
	}
	return n >= idemPerIdentity
}

func replay(w http.ResponseWriter, e idemEntry) {
	if e.ctype != "" {
		w.Header().Set("Content-Type", e.ctype)
	}
	w.WriteHeader(e.status)
	_, _ = w.Write(e.body)
}

type capture struct {
	http.ResponseWriter
	status int
	buf    bytes.Buffer
}

func (c *capture) WriteHeader(status int) {
	if c.status != 0 {
		return
	}
	c.status = status
	c.ResponseWriter.WriteHeader(status)
}

func (c *capture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.WriteHeader(http.StatusOK)
	}
	n, err := c.ResponseWriter.Write(p)
	_, _ = c.buf.Write(p[:n])
	return n, err
}
