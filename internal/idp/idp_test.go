package idp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/oidc"
)

func TestPKCEIssuesTokenAcceptedByVerifier(t *testing.T) {
	srv := startIDP(t)
	verifier := "verifier-value-with-enough-length-0123456789"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	redirect := "http://127.0.0.1:5173/callback"
	auth := srv.URL + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {"pqtrail-ui"},
		"redirect_uri":          {redirect},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st"},
		"login":                 {"ada"},
	}.Encode()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(auth)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("authorize %d %s", resp.StatusCode, body)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Query().Get("state") != "st" || loc.Query().Get("code") == "" {
		t.Fatalf("redirect %s", loc)
	}
	token := postToken(t, srv.URL, loc.Query().Get("code"), verifier, redirect)
	v, err := oidc.New(oidc.Config{Issuer: srv.URL, Audience: "pqtrail", Now: time.Now, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	p, err := v.Validate(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if p.Subject != "ada" || p.Issuer != srv.URL {
		t.Fatalf("principal %+v", p)
	}
}

func TestAuthorizeRejectsMissingPKCE(t *testing.T) {
	srv := startIDP(t)
	resp, err := http.Get(srv.URL + "/authorize?" + url.Values{
		"response_type": {"code"},
		"client_id":     {"pqtrail-ui"},
		"redirect_uri":  {"http://127.0.0.1:5173/callback"},
		"login":         {"ada"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestTokenRejectsWrongVerifier(t *testing.T) {
	srv := startIDP(t)
	sum := sha256.Sum256([]byte("right-verifier-value-with-enough-len"))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	redirect := "http://127.0.0.1:5173/callback"
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(srv.URL + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {"pqtrail-ui"},
		"redirect_uri":          {redirect},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"login":                 {"ada"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {loc.Query().Get("code")},
		"code_verifier": {"wrong-verifier-value-with-enough-len"},
		"redirect_uri":  {redirect},
		"client_id":     {"pqtrail-ui"},
	}
	tok, err := http.Post(srv.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tok.Body.Close() }()
	if tok.StatusCode == http.StatusOK {
		t.Fatal("wrong verifier issued a token")
	}
}

func TestAuthorizeFormCSPAllowsLoopbackRedirect(t *testing.T) {
	srv := startIDP(t)
	sum := sha256.Sum256([]byte("verifier-value-with-enough-length-0123456789"))
	resp, err := http.Get(srv.URL + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {"pqtrail-ui"},
		"redirect_uri":          {"http://127.0.0.1:5175/"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action") || !strings.Contains(csp, "http://127.0.0.1:*") {
		t.Fatalf("csp %q", csp)
	}
}

func TestAuthorizeRejectsForeignRedirect(t *testing.T) {
	srv := startIDP(t)
	sum := sha256.Sum256([]byte("verifier-value-with-enough-length-0123456789"))
	resp, err := http.Get(srv.URL + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {"pqtrail-ui"},
		"redirect_uri":          {"https://evil.example/callback"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
		"login":                 {"ada"},
	}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func startIDP(t *testing.T) *httptest.Server {
	t.Helper()
	s, err := New(Config{Audience: "pqtrail", ClientID: "pqtrail-ui", Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	s.SetIssuer(srv.URL)
	return srv
}

func postToken(t *testing.T, issuer, code, verifier, redirect string) string {
	t.Helper()
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {redirect},
		"client_id":     {"pqtrail-ui"},
	}
	resp, err := http.Post(issuer+"/token", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("token %d %s", resp.StatusCode, body)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" || !strings.EqualFold(out.TokenType, "Bearer") {
		t.Fatalf("token body %s %v", body, err)
	}
	return out.AccessToken
}
