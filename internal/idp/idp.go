// Package idp is a loopback OpenID provider for local F5 login.
// It implements authorization code with PKCE S256. It is not a production IdP.
package idp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	codeTTL  = 2 * time.Minute
	tokenTTL = 15 * time.Minute
	kid      = "pqtrail-local"
)

// Config selects the audience and client the local provider accepts.
type Config struct {
	Audience string
	ClientID string
	Now      func() time.Time
}

// Server is the local authorization server.
type Server struct {
	audience string
	clientID string
	now      func() time.Time
	key      *rsa.PrivateKey
	mu       sync.Mutex
	issuer   string
	codes    map[string]authCode
}

type authCode struct {
	subject   string
	challenge string
	redirect  string
	clientID  string
	expires   time.Time
}

// New builds a local provider with a fresh RSA key.
func New(cfg Config) (*Server, error) {
	if cfg.Audience == "" || cfg.ClientID == "" || cfg.Now == nil {
		return nil, fmt.Errorf("idp: incomplete config")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &Server{
		audience: cfg.Audience,
		clientID: cfg.ClientID,
		now:      cfg.Now,
		key:      key,
		codes:    map[string]authCode{},
	}, nil
}

// SetIssuer records the public issuer URL after the listener is known.
func (s *Server) SetIssuer(issuer string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issuer = strings.TrimRight(issuer, "/")
}

// Handler serves discovery, JWKS, authorize, and token.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("/jwks", s.jwks)
	mux.HandleFunc("/authorize", s.authorize)
	mux.HandleFunc("/token", s.token)
	return mux
}

func (s *Server) discovery(w http.ResponseWriter, _ *http.Request) {
	iss := s.issuerURL()
	writeJSON(w, http.StatusOK, map[string]string{
		"issuer":                                iss,
		"authorization_endpoint":                iss + "/authorize",
		"token_endpoint":                        iss + "/token",
		"jwks_uri":                              iss + "/jwks",
		"response_types_supported":              "code",
		"code_challenge_methods_supported":      "S256",
		"id_token_signing_alg_values_supported": "RS256",
	})
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	pub := s.key.PublicKey
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": []map[string]string{{
			"kty": "RSA",
			"kid": kid,
			"use": "sig",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	})
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		q = r.Form
	}
	if q.Get("response_type") != "code" || q.Get("client_id") != s.clientID {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if q.Get("code_challenge_method") != "S256" || !validChallenge(q.Get("code_challenge")) {
		http.Error(w, "pkce required", http.StatusBadRequest)
		return
	}
	redirect := q.Get("redirect_uri")
	if !loopbackRedirect(redirect) {
		http.Error(w, "invalid redirect", http.StatusBadRequest)
		return
	}
	subject := strings.TrimSpace(q.Get("login"))
	if subject == "" {
		if r.Method != http.MethodGet {
			http.Error(w, "login required", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// form-action must allow the loopback redirect after POST; Chrome applies
		// form-action to the redirect target, not only the form URL.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http://127.0.0.1:* http://localhost:*")
		fmt.Fprintf(w, `<!DOCTYPE html><html lang="en"><body><form method="post" action="/authorize">
<input type="hidden" name="response_type" value="code">
<input type="hidden" name="client_id" value="%s">
<input type="hidden" name="redirect_uri" value="%s">
<input type="hidden" name="code_challenge" value="%s">
<input type="hidden" name="code_challenge_method" value="S256">
<input type="hidden" name="state" value="%s">
<label>Subject <input name="login" autocomplete="username"></label>
<button type="submit">Continue</button>
</form></body></html>`, html(q.Get("client_id")), html(redirect), html(q.Get("code_challenge")), html(q.Get("state"))) // #nosec G705 -- query values are HTML-escaped
		return
	}
	code, err := randomToken()
	if err != nil {
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	s.codes[code] = authCode{
		subject: subject, challenge: q.Get("code_challenge"), redirect: redirect,
		clientID: q.Get("client_id"), expires: s.now().Add(codeTTL),
	}
	s.mu.Unlock()
	next, err := url.Parse(redirect)
	if err != nil {
		http.Error(w, "invalid redirect", http.StatusBadRequest)
		return
	}
	vals := next.Query()
	vals.Set("code", code)
	if state := q.Get("state"); state != "" {
		vals.Set("state", state)
	}
	next.RawQuery = vals.Encode()
	http.Redirect(w, r, next.String(), http.StatusFound) // #nosec G710 -- redirect_uri is loopback-only
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form", http.StatusBadRequest)
		return
	}
	if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("client_id") != s.clientID {
		http.Error(w, "invalid grant", http.StatusBadRequest)
		return
	}
	code := r.Form.Get("code")
	verifier := r.Form.Get("code_verifier")
	redirect := r.Form.Get("redirect_uri")
	s.mu.Lock()
	saved, ok := s.codes[code]
	if ok {
		delete(s.codes, code)
	}
	s.mu.Unlock()
	if !ok || s.now().After(saved.expires) || saved.redirect != redirect || saved.clientID != s.clientID {
		http.Error(w, "invalid grant", http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != saved.challenge {
		http.Error(w, "invalid grant", http.StatusBadRequest)
		return
	}
	raw, err := s.sign(saved.subject)
	if err != nil {
		http.Error(w, "unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": raw,
		"token_type":   "Bearer",
		"expires_in":   int(tokenTTL.Seconds()),
	})
}

func (s *Server) sign(subject string) (string, error) {
	now := s.now()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]any{
		"iss": s.issuerURL(),
		"sub": subject,
		"aud": s.audience,
		"iat": now.Unix(),
		"exp": now.Add(tokenTTL).Unix(),
	})
	if err != nil {
		return "", err
	}
	h := base64.RawURLEncoding.EncodeToString(header)
	p := base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(h + "." + p))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (s *Server) issuerURL() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issuer
}

func validChallenge(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func loopbackRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Fragment != "" {
		return false
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" {
		return false
	}
	if u.Port() == "" {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func randomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func html(s string) string {
	replacer := strings.NewReplacer(`&`, "&amp;", `"`, "&quot;", `<`, "&lt;", `>`, "&gt;")
	return replacer.Replace(s)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
