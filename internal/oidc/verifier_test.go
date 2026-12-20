package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	fixedNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	rsaKey   *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
)

func TestMain(m *testing.M) {
	var err error
	rsaKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func TestNewRejectsConfig(t *testing.T) {
	now := func() time.Time { return fixedNow }
	cases := []Config{
		{Audience: "pqtrail", Now: now},
		{Issuer: "https://idp.example", Now: now},
		{Issuer: "https://idp.example", Audience: "pqtrail"},
	}
	for _, cfg := range cases {
		_, err := New(cfg)
		if err == nil {
			t.Fatalf("New(%+v) succeeded", cfg)
		}
		if errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("New error = %v, configuration is not a token failure", err)
		}
	}
}

func TestValidateRS256(t *testing.T) {
	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(evil.Close)

	env := newIssuer(t, publicJWKS())
	v := newVerifier(t, env.url, "pqtrail", env.srv.Client())
	header := map[string]any{
		"alg": "RS256",
		"kid": "rsa-1",
		"typ": "JWT",
		"jku": evil.URL + "/jwks.json",
		"jwk": map[string]string{"kty": "oct", "k": "secret"},
		"x5u": evil.URL + "/cert.pem",
		"x5c": []string{"MIIB"},
	}
	claims := map[string]any{
		"iss": env.url,
		"sub": "alice",
		"aud": "pqtrail",
		"exp": fixedNow.Add(time.Hour).Unix(),
		"nbf": fixedNow.Add(-time.Minute).Unix(),
	}
	raw := signedRS256(t, header, claims)
	p, err := v.Validate(context.Background(), raw)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if p.Issuer != env.url || p.Subject != "alice" {
		t.Fatalf("principal = %+v", p)
	}
	if evilHits.Load() != 0 {
		t.Fatalf("token URL was fetched %d times", evilHits.Load())
	}
}

func TestValidateES256(t *testing.T) {
	env := newIssuer(t, publicJWKS())
	v := newVerifier(t, env.url, "pqtrail", env.srv.Client())
	header := map[string]any{"alg": "ES256", "kid": "ec-1"}
	claims := map[string]any{
		"iss": env.url,
		"sub": "bob",
		"aud": []string{"other", "pqtrail"},
		"exp": fixedNow.Add(2 * time.Hour).Unix(),
		"nbf": fixedNow.Unix(),
	}
	raw := signedES256(t, header, claims)
	p, err := v.Validate(context.Background(), raw)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if p.Issuer != env.url || p.Subject != "bob" {
		t.Fatalf("principal = %+v", p)
	}
}

func TestValidateRejects(t *testing.T) {
	env := newIssuer(t, publicJWKS())
	v := newVerifier(t, env.url, "pqtrail", env.srv.Client())
	goodClaims := map[string]any{
		"iss": env.url,
		"sub": "alice",
		"aud": "pqtrail",
		"exp": fixedNow.Add(time.Hour).Unix(),
	}

	pemSecret := rsaPublicPEM(t)
	modSecret := rsaKey.N.Bytes()

	cases := []struct {
		name    string
		token   string
		noFetch bool
	}{
		{
			name:    "alg none",
			token:   compact(t, map[string]any{"alg": "none", "kid": "rsa-1"}, goodClaims, []byte{1, 2, 3, 4}),
			noFetch: true,
		},
		{
			name:    "HS256 pem",
			token:   hmacToken(t, "HS256", "rsa-1", goodClaims, pemSecret),
			noFetch: true,
		},
		{
			name:    "HS256 modulus",
			token:   hmacToken(t, "HS256", "rsa-1", goodClaims, modSecret),
			noFetch: true,
		},
		{
			name:    "HS384",
			token:   compact(t, map[string]any{"alg": "HS384", "kid": "rsa-1"}, goodClaims, []byte{9, 9, 9, 9}),
			noFetch: true,
		},
		{
			name:    "HS512",
			token:   compact(t, map[string]any{"alg": "HS512", "kid": "rsa-1"}, goodClaims, []byte{8, 8, 8, 8}),
			noFetch: true,
		},
		{
			name:  "wrong iss",
			token: signedRS256(t, map[string]any{"alg": "RS256", "kid": "rsa-1"}, map[string]any{"iss": "https://evil.example", "sub": "alice", "aud": "pqtrail", "exp": fixedNow.Add(time.Hour).Unix()}),
		},
		{
			name:  "wrong aud",
			token: signedRS256(t, map[string]any{"alg": "RS256", "kid": "rsa-1"}, map[string]any{"iss": env.url, "sub": "alice", "aud": "other", "exp": fixedNow.Add(time.Hour).Unix()}),
		},
		{
			name:  "expired exp",
			token: signedRS256(t, map[string]any{"alg": "RS256", "kid": "rsa-1"}, map[string]any{"iss": env.url, "sub": "alice", "aud": "pqtrail", "exp": fixedNow.Unix()}),
		},
		{
			name:  "future nbf",
			token: signedRS256(t, map[string]any{"alg": "RS256", "kid": "rsa-1"}, map[string]any{"iss": env.url, "sub": "alice", "aud": "pqtrail", "exp": fixedNow.Add(time.Hour).Unix(), "nbf": fixedNow.Add(time.Second).Unix()}),
		},
		{
			name:  "flipped signature byte",
			token: flipSig(t, signedRS256(t, map[string]any{"alg": "RS256", "kid": "rsa-1"}, goodClaims)),
		},
		{
			name:  "unknown kid",
			token: signedRS256(t, map[string]any{"alg": "RS256", "kid": "missing"}, goodClaims),
		},
		{
			name:  "missing kid",
			token: signedRS256(t, map[string]any{"alg": "RS256"}, goodClaims),
		},
		{name: "malformed token", token: "a.b"},
		{name: "malformed four segments", token: "a.b.c.d"},
		{name: "malformed empty segment", token: "a..c"},
		{name: "malformed encoding", token: "@@@.@@@.@@@"},
		{name: "empty token", token: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env.discoveryHits.Store(0)
			env.jwksHits.Store(0)
			_, err := v.Validate(context.Background(), tc.token)
			mustUnauth(t, err)
			if tokenLeaked(err, tc.token) || strings.Contains(err.Error(), "BEGIN") {
				t.Fatalf("error leaks token or key material: %v", err)
			}
			if tc.noFetch && (env.discoveryHits.Load() != 0 || env.jwksHits.Load() != 0) {
				t.Fatalf("issuer was contacted for alg %s (discovery %d jwks %d)", tc.name, env.discoveryHits.Load(), env.jwksHits.Load())
			}
		})
	}
}

func TestJWKSOtherHostNotFetched(t *testing.T) {
	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(publicJWKS()); err != nil {
			t.Errorf("encode jwks: %v", err)
		}
	}))
	t.Cleanup(evil.Close)

	var iss *httptest.Server
	iss = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		doc := map[string]string{
			"issuer":   iss.URL,
			"jwks_uri": evil.URL + "/jwks",
		}
		if err := json.NewEncoder(w).Encode(doc); err != nil {
			t.Errorf("encode discovery: %v", err)
		}
	}))
	t.Cleanup(iss.Close)

	v := newVerifier(t, iss.URL, "pqtrail", iss.Client())
	raw := signedRS256(t, map[string]any{"alg": "RS256", "kid": "rsa-1"}, map[string]any{
		"iss": iss.URL,
		"sub": "alice",
		"aud": "pqtrail",
		"exp": fixedNow.Add(time.Hour).Unix(),
	})
	_, err := v.Validate(context.Background(), raw)
	mustUnauth(t, err)
	if evilHits.Load() != 0 {
		t.Fatalf("other host received %d requests", evilHits.Load())
	}
}

func TestJWKSURIAllowed(t *testing.T) {
	const iss = "https://idp.example/realms/a"
	allowed := []string{
		"https://idp.example/realms/a/protocol/openid-connect/certs",
		"https://idp.example/realms/a",
		"https://idp.example:443/realms/a/jwks",
	}
	rejected := []string{
		"https://evil.example/realms/a/jwks",
		"https://idp.example.evil/realms/a/jwks",
		"http://idp.example/realms/a/jwks",
		"https://idp.example/realms/ab/jwks",
		"https://idp.example/realms/a/../b/jwks",
		"https://user@idp.example/realms/a/jwks",
		"https://idp.example/realms/a/jwks#frag",
		"/realms/a/jwks",
	}
	for _, raw := range allowed {
		if !jwksURIAllowed(iss, raw) {
			t.Fatalf("rejected %s", raw)
		}
	}
	for _, raw := range rejected {
		if jwksURIAllowed(iss, raw) {
			t.Fatalf("allowed %s", raw)
		}
	}
}

func mustUnauth(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("error = %v, want ErrUnauthenticated", err)
	}
}

func tokenLeaked(err error, token string) bool {
	if err == nil || len(token) < 40 {
		return false
	}
	return strings.Contains(err.Error(), token)
}

type issuerEnv struct {
	url           string
	srv           *httptest.Server
	discoveryHits atomic.Int32
	jwksHits      atomic.Int32
}

func newIssuer(t *testing.T, jwks any) *issuerEnv {
	t.Helper()
	env := &issuerEnv{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		env.discoveryHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		doc := map[string]string{
			"issuer":   env.url,
			"jwks_uri": env.url + "/jwks",
		}
		if err := json.NewEncoder(w).Encode(doc); err != nil {
			t.Errorf("encode discovery: %v", err)
		}
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		env.jwksHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(jwks); err != nil {
			t.Errorf("encode jwks: %v", err)
		}
	})
	env.srv = httptest.NewServer(mux)
	env.url = env.srv.URL
	t.Cleanup(env.srv.Close)
	return env
}

func newVerifier(t *testing.T, issuer, audience string, client *http.Client) *Verifier {
	t.Helper()
	v, err := New(Config{
		Issuer:     issuer,
		Audience:   audience,
		Now:        func() time.Time { return fixedNow },
		HTTPClient: client,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return v
}

func publicJWKS() map[string]any {
	return map[string]any{"keys": []map[string]string{rsaJWK(), ecJWK()}}
}

func rsaJWK() map[string]string {
	return map[string]string{
		"kty": "RSA",
		"kid": "rsa-1",
		"use": "sig",
		"alg": "RS256",
		"n":   b64(rsaKey.N.Bytes()),
		"e":   b64(big.NewInt(int64(rsaKey.E)).Bytes()),
	}
}

func ecJWK() map[string]string {
	x := ecKey.X.FillBytes(make([]byte, 32))
	y := ecKey.Y.FillBytes(make([]byte, 32))
	return map[string]string{
		"kty": "EC",
		"kid": "ec-1",
		"use": "sig",
		"alg": "ES256",
		"crv": "P-256",
		"x":   b64(x),
		"y":   b64(y),
	}
}

func rsaPublicPEM(t *testing.T) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func signedRS256(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	in := signingInput(t, header, claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("rsa sign: %v", err)
	}
	return in + "." + b64(sig)
}

func signedES256(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	in := signingInput(t, header, claims)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, ecKey, sum[:])
	if err != nil {
		t.Fatalf("ecdsa sign: %v", err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return in + "." + b64(raw)
}

func hmacToken(t *testing.T, alg, kid string, claims map[string]any, secret []byte) string {
	t.Helper()
	header := map[string]any{"alg": alg, "kid": kid}
	in := signingInput(t, header, claims)
	mac := hmac.New(sha256.New, secret)
	if _, err := mac.Write([]byte(in)); err != nil {
		t.Fatalf("hmac: %v", err)
	}
	return in + "." + b64(mac.Sum(nil))
}

func compact(t *testing.T, header, claims map[string]any, sig []byte) string {
	t.Helper()
	return signingInput(t, header, claims) + "." + b64(sig)
}

func signingInput(t *testing.T, header, claims map[string]any) string {
	t.Helper()
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("header: %v", err)
	}
	pb, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("claims: %v", err)
	}
	return b64(hb) + "." + b64(pb)
}

func flipSig(t *testing.T, token string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token segments = %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	sig[len(sig)-1] ^= 0xff
	parts[2] = b64(sig)
	return strings.Join(parts, ".")
}

func b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}
