package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"pqtrail/internal/oidc"
	"pqtrail/internal/rbac"
)

const (
	// DefaultBodyLimit is the maximum body for every route except a scan upload.
	DefaultBodyLimit int64 = 1 << 20
	// ScanBodyLimit is the maximum body for POST /v1/projects/{projectID}/scans.
	ScanBodyLimit int64 = 32 << 20

	maxIdempotencyKey = 200
)

// Directory returns the caller's role bindings. Bindings are not taken from the token.
type Directory interface {
	Bindings(ctx context.Context, issuer, subject string) ([]rbac.Binding, error)
}

// Resources resolves a resource id to its project.
// ok is false when this server does not know the id.
// A known id in another project is still returned so the caller can be forbidden.
type Resources interface {
	ProjectForApprovalRequest(ctx context.Context, requestID string) (projectID string, ok bool)
	ProjectForApproval(ctx context.Context, approvalID string) (projectID string, ok bool)
	ProjectForScan(ctx context.Context, scanID string) (projectID string, ok bool)
}

// EmptyDirectory grants nothing. An authenticated call is forbidden.
type EmptyDirectory struct{}

// Bindings implements Directory.
func (EmptyDirectory) Bindings(context.Context, string, string) ([]rbac.Binding, error) {
	return nil, nil
}

// EmptyResources knows no ids. Lookups answer 404.
type EmptyResources struct{}

// ProjectForApprovalRequest implements Resources.
func (EmptyResources) ProjectForApprovalRequest(context.Context, string) (string, bool) {
	return "", false
}

// ProjectForApproval implements Resources.
func (EmptyResources) ProjectForApproval(context.Context, string) (string, bool) {
	return "", false
}

// ProjectForScan implements Resources.
func (EmptyResources) ProjectForScan(context.Context, string) (string, bool) {
	return "", false
}

// Config selects the token issuer and the stores the skeleton consults.
type Config struct {
	Issuer     string
	Audience   string
	Now        func() time.Time
	HTTPClient *http.Client
	Directory  Directory
	Resources  Resources
	// Inventory serves project, scan, finding, and history routes.
	// Nil leaves those routes at 501.
	Inventory Inventory
	// Keys are the operator's log public keys, used when a scan is verified.
	Keys ScanKeys
	// Approvals stores verified approval, revocation, and trust envelopes.
	// Nil leaves those routes at 501.
	Approvals ApprovalStore
	// SignConsumption signs a consumption statement with the log key. Each call
	// is a new use with its own use id.
	// Nil rejects consume.
	SignConsumption func(requestDigest, parametersDigest, trustDigest string) ([]byte, error)
	// AppendSigned appends a signed envelope to the transparency log.
	// Nil rejects consume and revoke.
	AppendSigned func(ctx context.Context, envelope []byte) (uint64, error)
	// WitnessTime returns a trusted witness time. Nil or an error rejects consume.
	WitnessTime func(ctx context.Context) (time.Time, error)
	// Logged is called after an approval request, an approval, a consumption or
	// a revocation is in the log, also when storing it failed afterwards, and
	// before the client gets its answer. It lets the witness cosign the log that
	// now holds the entry, so that the witness refuses an older copy of the log.
	// The entry stands whatever it does. Nil does nothing.
	Logged func(ctx context.Context)
	// LogUnknown is called instead when AppendSigned failed. The entry may be in
	// the log all the same, or get there later: an append that runs out of time
	// is not taken back. Nil does nothing.
	LogUnknown func(ctx context.Context)
	// MaxWitnessAge is how old WitnessTime may be. Zero means five minutes.
	MaxWitnessAge time.Duration
}

// Server is the generated HTTP contract plus the F4-6 gate.
type Server struct {
	verifier        *oidc.Verifier
	directory       Directory
	resources       Resources
	inventory       Inventory
	approvals       ApprovalStore
	keys            ScanKeys
	signConsumption func(requestDigest, parametersDigest, trustDigest string) ([]byte, error)
	appendSigned    func(ctx context.Context, envelope []byte) (uint64, error)
	witnessTime     func(ctx context.Context) (time.Time, error)
	logged          func(ctx context.Context)
	logUnknown      func(ctx context.Context)
	maxWitnessAge   time.Duration
	now             func() time.Time
	idem            *idemStore
}

// New builds a server. It rejects the same issuer and audience mistakes as oidc.New.
func New(cfg Config) (*Server, error) {
	v, err := oidc.New(oidc.Config{
		Issuer:     cfg.Issuer,
		Audience:   cfg.Audience,
		Now:        cfg.Now,
		HTTPClient: cfg.HTTPClient,
	})
	if err != nil {
		return nil, err
	}
	dir := cfg.Directory
	if dir == nil {
		dir = EmptyDirectory{}
	}
	res := cfg.Resources
	if res == nil {
		res = EmptyResources{}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	age := cfg.MaxWitnessAge
	if age == 0 {
		age = 5 * time.Minute
	}
	return &Server{
		verifier: v, directory: dir, resources: res, inventory: cfg.Inventory,
		approvals: cfg.Approvals, keys: cfg.Keys, signConsumption: cfg.SignConsumption,
		appendSigned: cfg.AppendSigned, witnessTime: cfg.WitnessTime, logged: cfg.Logged, logUnknown: cfg.LogUnknown, maxWitnessAge: age,
		now: now, idem: newIdemStore(now),
	}, nil
}

// Handler is the resource server. The log route keeps slashes in {path}.
// A missing Idempotency-Key is checked in the gate, after authorization.
// Unmatched paths, wrong methods, and path cleaning are problem+json.
func (s *Server) Handler() http.Handler {
	mux := patternMux{ServeMux: http.NewServeMux()}
	return HandlerWithOptions(s, StdHTTPServerOptions{
		BaseRouter:       mux,
		Middlewares:      []MiddlewareFunc{s.gate},
		ErrorHandlerFunc: s.badParameter,
	})
}

func (s *Server) badParameter(w http.ResponseWriter, _ *http.Request, _ error) {
	writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid parameter")
}

func (s *Server) GetHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, Health{Status: Ok})
}

func (s *Server) GetReadyz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, Health{Status: Ok})
}

func (s *Server) PostApprovalRequest(w http.ResponseWriter, r *http.Request, _ PostApprovalRequestParams) {
	if s.approvals == nil {
		notImplemented(w)
		return
	}
	s.postApprovalRequest(w, r)
}

func (s *Server) PostApproval(w http.ResponseWriter, r *http.Request, requestID RequestID, _ PostApprovalParams) {
	if s.approvals == nil {
		notImplemented(w)
		return
	}
	s.postApproval(w, r, string(requestID))
}

func (s *Server) PostConsume(w http.ResponseWriter, r *http.Request, approvalID ApprovalID, _ PostConsumeParams) {
	if s.approvals == nil {
		notImplemented(w)
		return
	}
	s.postConsume(w, r, string(approvalID))
}

func (s *Server) PostRevocation(w http.ResponseWriter, r *http.Request, approvalID ApprovalID, _ PostRevocationParams) {
	if s.approvals == nil {
		notImplemented(w)
		return
	}
	s.postRevocation(w, r, string(approvalID))
}

func (s *Server) GetLog(w http.ResponseWriter, _ *http.Request, _ LogPath) {
	notImplemented(w)
}

func (s *Server) GetTrust(w http.ResponseWriter, r *http.Request) {
	if s.approvals == nil {
		notImplemented(w)
		return
	}
	s.getTrust(w, r)
}

func (s *Server) PostTrust(w http.ResponseWriter, r *http.Request, _ PostTrustParams) {
	if s.approvals == nil {
		notImplemented(w)
		return
	}
	s.postTrust(w, r)
}

func notImplemented(w http.ResponseWriter) {
	writeProblem(w, http.StatusNotImplemented, "Not Implemented", "not implemented")
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeProblem(w http.ResponseWriter, status int, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	d := detail
	_ = json.NewEncoder(w).Encode(Problem{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: &d,
	})
}

// patternMux rewrites the generated log pattern so a tile path may contain slashes.
// ServeHTTP turns the standard mux's 404, 405, and cleaning redirects into problems.
type patternMux struct {
	*http.ServeMux
}

func (m patternMux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	const generated = "/v1/log/{path}"
	const wildcard = "/v1/log/{path...}"
	if strings.HasSuffix(pattern, generated) {
		pattern = strings.TrimSuffix(pattern, generated) + wildcard
	}
	m.ServeMux.HandleFunc(pattern, handler)
}

func (m patternMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.RequestURI == "*" {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid request")
		return
	}
	g := &muxGuard{ResponseWriter: w}
	m.ServeMux.ServeHTTP(g, r)
	if g.held {
		g.finish(r)
	}
}

// muxGuard holds a net/http default body so the client never sees text/plain or text/html.
type muxGuard struct {
	http.ResponseWriter
	status int
	held   bool
}

func (g *muxGuard) WriteHeader(status int) {
	if g.status != 0 {
		return
	}
	g.status = status
	if holdMuxDefault(status, g.Header().Get("Content-Type")) {
		g.held = true
		return
	}
	g.ResponseWriter.WriteHeader(status)
}

func (g *muxGuard) Write(p []byte) (int, error) {
	if g.status == 0 {
		g.WriteHeader(http.StatusOK)
	}
	if g.held {
		return len(p), nil
	}
	return g.ResponseWriter.Write(p)
}

func holdMuxDefault(status int, ctype string) bool {
	switch status {
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return strings.HasPrefix(ctype, "text/plain")
	default:
		if status < 300 || status >= 400 {
			return false
		}
		return ctype == "" || strings.HasPrefix(ctype, "text/html")
	}
}

func (g *muxGuard) finish(r *http.Request) {
	h := g.Header()
	loc := h.Get("Location")
	h.Del("Content-Type")
	h.Del("X-Content-Type-Options")
	if g.status >= 300 && g.status < 400 {
		safe, ok := sameOriginLocation(r, loc)
		if !ok {
			h.Del("Location")
			writeProblem(g.ResponseWriter, http.StatusNotFound, "Not Found", "resource not found")
			return
		}
		h.Set("Location", safe)
		writeProblem(g.ResponseWriter, g.status, "Temporary Redirect", "canonical path required")
		return
	}
	h.Del("Location")
	if g.status == http.StatusMethodNotAllowed {
		writeProblem(g.ResponseWriter, http.StatusMethodNotAllowed, "Method Not Allowed", "method not allowed")
		return
	}
	writeProblem(g.ResponseWriter, http.StatusNotFound, "Not Found", "resource not found")
}

// sameOriginLocation keeps a path-only redirect on this host.
// A scheme-relative request target is refused so a cleaned Location cannot name another host.
func sameOriginLocation(r *http.Request, loc string) (string, bool) {
	if loc == "" || strings.ContainsAny(loc, "\\\r\n") || strings.Contains(loc, "://") || strings.HasPrefix(loc, "//") {
		return "", false
	}
	if strings.HasPrefix(r.RequestURI, "//") || strings.HasPrefix(r.URL.EscapedPath(), "//") || strings.HasPrefix(r.URL.Path, "//") {
		return "", false
	}
	u, err := url.Parse(loc)
	if err != nil || u.IsAbs() || u.Host != "" || u.Scheme != "" || u.Opaque != "" || u.User != nil {
		return "", false
	}
	path := u.EscapedPath()
	if path == "" || path[0] != '/' || strings.HasPrefix(path, "//") || strings.Contains(path, "\\") {
		return "", false
	}
	if u.RawQuery != "" {
		if strings.ContainsAny(u.RawQuery, "\r\n") {
			return "", false
		}
		return path + "?" + u.RawQuery, true
	}
	return path, true
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	scheme, token, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.Contains(token, " ") {
		return "", false
	}
	return token, true
}

func splitPattern(r *http.Request) (method, pattern string) {
	method, rest, ok := strings.Cut(r.Pattern, " ")
	if !ok || !strings.HasPrefix(rest, "/") {
		return r.Method, r.Pattern
	}
	return method, rest
}

func bodyLimit(method, pattern string) int64 {
	if method == http.MethodPost && pattern == "/v1/projects/{projectID}/scans" {
		return ScanBodyLimit
	}
	return DefaultBodyLimit
}

var errBodyTooLarge = errors.New("httpapi: body too large")

func readBody(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer func() { _ = r.Body.Close() }()
	if r.ContentLength > limit {
		return nil, errBodyTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errBodyTooLarge
	}
	return body, nil
}
