// Package oidc validates bearer JWTs for an OIDC resource server.
// There is no session cookie. Keys are fetched only from the configured
// issuer; header fields such as jku, jwk, x5u, and x5c are ignored.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

const (
	algRS256 = "RS256"
	algES256 = "ES256"

	maxToken = 128 << 10
	maxBody  = 1 << 20
	maxKeys  = 16

	httpTimeout = 5 * time.Second
)

// ErrUnauthenticated is returned for every rejected bearer token.
var ErrUnauthenticated = errors.New("oidc: unauthenticated")

// Principal is the identity taken from a validated token.
type Principal struct {
	// Issuer is the iss claim.
	Issuer string
	// Subject is the sub claim.
	Subject string
}

// Config selects the issuer, audience, and clock used to check tokens.
type Config struct {
	// Issuer is the expected iss claim and the only origin used for discovery.
	Issuer string
	// Audience is the required aud value.
	Audience string
	// Now supplies the current time. It must be non-nil.
	Now func() time.Time
	// HTTPClient fetches discovery and JWKS. Nil uses a client with a 5s timeout.
	HTTPClient *http.Client
}

// Verifier checks compact JWTs signed by the configured issuer.
type Verifier struct {
	issuer   string
	audience string
	now      func() time.Time
	client   *http.Client
}

// New builds a verifier.
// It rejects an empty issuer, an empty audience, a nil clock, or an issuer that is not an absolute http(s) URL.
func New(cfg Config) (*Verifier, error) {
	if cfg.Issuer == "" {
		return nil, errors.New("oidc: empty issuer")
	}
	if cfg.Audience == "" {
		return nil, errors.New("oidc: empty audience")
	}
	if cfg.Now == nil {
		return nil, errors.New("oidc: nil clock")
	}
	if _, err := parseIssuer(cfg.Issuer); err != nil {
		return nil, err
	}
	return &Verifier{
		issuer:   cfg.Issuer,
		audience: cfg.Audience,
		now:      cfg.Now,
		client:   clientFrom(cfg.HTTPClient),
	}, nil
}

// Validate checks one compact JWT and returns its principal.
// Every failure wraps ErrUnauthenticated and the error text omits the token and key material.
func (v *Verifier) Validate(ctx context.Context, raw string) (Principal, error) {
	if ctx == nil || v == nil || v.now == nil {
		return Principal{}, unauth("context")
	}
	// Read alg before any key material or network I/O. HMAC and none never reach a public key.
	parts, err := splitParts(raw)
	if err != nil {
		return Principal{}, err
	}
	header, err := decodeSeg(parts[0])
	if err != nil {
		return Principal{}, err
	}
	alg, kid, err := readHeader(header)
	if err != nil {
		return Principal{}, err
	}
	payload, err := decodeSeg(parts[1])
	if err != nil {
		return Principal{}, err
	}
	sig, err := decodeSeg(parts[2])
	if err != nil {
		return Principal{}, err
	}
	key, err := v.key(ctx, kid)
	if err != nil {
		return Principal{}, err
	}
	if err := verify(alg, key, parts[0]+"."+parts[1], sig); err != nil {
		return Principal{}, err
	}
	return claimsPrincipal(payload, v.issuer, v.audience, v.now())
}

func clientFrom(c *http.Client) *http.Client {
	if c == nil {
		return &http.Client{Timeout: httpTimeout, CheckRedirect: refuseRedirect}
	}
	clone := *c
	clone.CheckRedirect = refuseRedirect
	return &clone
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return errors.New("oidc: redirect")
}

func unauth(reason string) error {
	return fmt.Errorf("oidc: %s: %w", reason, ErrUnauthenticated)
}

func parseIssuer(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || !absoluteHTTP(u) || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("oidc: issuer must be an absolute http or https URL")
	}
	return u, nil
}

func absoluteHTTP(u *url.URL) bool {
	if u == nil || u.Host == "" || u.User != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return true
	default:
		return false
	}
}

func splitParts(raw string) ([3]string, error) {
	var parts [3]string
	if raw == "" || len(raw) > maxToken {
		return parts, unauth("compact")
	}
	got := strings.Split(raw, ".")
	if len(got) != 3 || got[0] == "" || got[1] == "" || got[2] == "" {
		return parts, unauth("compact")
	}
	parts[0], parts[1], parts[2] = got[0], got[1], got[2]
	return parts, nil
}

func decodeSeg(seg string) ([]byte, error) {
	if seg == "" || len(seg) > maxToken {
		return nil, unauth("compact")
	}
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil || len(b) == 0 {
		return nil, unauth("compact")
	}
	return b, nil
}

type joseHeader struct {
	Alg  string   `json:"alg"`
	Kid  string   `json:"kid"`
	Crit []string `json:"crit"`
}

// readHeader returns the token alg only when it is RS256 or ES256.
// none, HMAC, and every other alg fail here, before keys are used.
func readHeader(raw []byte) (string, string, error) {
	var h joseHeader
	if err := json.Unmarshal(raw, &h); err != nil {
		return "", "", unauth("header")
	}
	if len(h.Crit) != 0 || !allowedAlg(h.Alg) {
		return "", "", unauth("alg")
	}
	if h.Kid == "" {
		return "", "", unauth("kid")
	}
	return h.Alg, h.Kid, nil
}

func allowedAlg(alg string) bool {
	return alg == algRS256 || alg == algES256
}

func claimsPrincipal(raw []byte, issuer, audience string, now time.Time) (Principal, error) {
	var c struct {
		Iss string          `json:"iss"`
		Sub string          `json:"sub"`
		Aud json.RawMessage `json:"aud"`
		Exp *int64          `json:"exp"`
		Nbf *int64          `json:"nbf"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return Principal{}, unauth("claims")
	}
	if c.Iss != issuer {
		return Principal{}, unauth("iss")
	}
	if c.Sub == "" {
		return Principal{}, unauth("sub")
	}
	if err := audienceOK(c.Aud, audience); err != nil {
		return Principal{}, err
	}
	if c.Exp == nil {
		return Principal{}, unauth("exp")
	}
	if !now.Before(time.Unix(*c.Exp, 0)) {
		return Principal{}, unauth("exp")
	}
	if c.Nbf != nil && now.Before(time.Unix(*c.Nbf, 0)) {
		return Principal{}, unauth("nbf")
	}
	return Principal{Issuer: c.Iss, Subject: c.Sub}, nil
}

func audienceOK(raw json.RawMessage, want string) error {
	if len(raw) == 0 || string(raw) == "null" {
		return unauth("aud")
	}
	switch raw[0] {
	case '"':
		var s string
		if err := json.Unmarshal(raw, &s); err != nil || s != want {
			return unauth("aud")
		}
		return nil
	case '[':
		var ss []string
		if err := json.Unmarshal(raw, &ss); err != nil {
			return unauth("aud")
		}
		for _, s := range ss {
			if s == want {
				return nil
			}
		}
		return unauth("aud")
	default:
		return unauth("aud")
	}
}

func (v *Verifier) key(ctx context.Context, kid string) (jwk, error) {
	docURL, err := discoveryURL(v.issuer)
	if err != nil {
		return jwk{}, unauth("issuer")
	}
	var meta struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := v.fetchJSON(ctx, docURL, &meta); err != nil {
		return jwk{}, err
	}
	if meta.Issuer != v.issuer || !jwksURIAllowed(v.issuer, meta.JWKSURI) {
		return jwk{}, unauth("jwks_uri")
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := v.fetchJSON(ctx, meta.JWKSURI, &doc); err != nil {
		return jwk{}, err
	}
	return selectKey(doc.Keys, kid)
}

func discoveryURL(issuer string) (string, error) {
	u, err := parseIssuer(issuer)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/.well-known/openid-configuration"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// jwksURIAllowed reports whether raw is an http(s) URL under issuer.
// The issuer contributes the scheme, the host, and a path prefix.
// A URL on another host is rejected so the caller does not fetch it.
func jwksURIAllowed(issuer, raw string) bool {
	iu, err := parseIssuer(issuer)
	if err != nil {
		return false
	}
	ju, err := url.Parse(raw)
	if err != nil || !absoluteHTTP(ju) || ju.Fragment != "" {
		return false
	}
	if !sameOrigin(iu, ju) {
		return false
	}
	return pathUnder(iu.Path, ju.Path)
}

func sameOrigin(a, b *url.URL) bool {
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return canonicalPort(a) == canonicalPort(b)
}

func canonicalPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

func pathUnder(base, target string) bool {
	b := path.Clean("/" + strings.Trim(base, "/"))
	t := path.Clean("/" + strings.Trim(target, "/"))
	if b == "/" {
		return true
	}
	return t == b || strings.HasPrefix(t, b+"/")
}

func (v *Verifier) fetchJSON(ctx context.Context, rawURL string, dest any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return unauth("fetch")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := v.client.Do(req) // #nosec G107 G704 -- discovery and jwks_uri are under the configured issuer.
	if err != nil {
		return unauth("fetch")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return unauth("fetch")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(body) > maxBody || len(body) == 0 {
		return unauth("fetch")
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return unauth("document")
	}
	return nil
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func selectKey(keys []jwk, kid string) (jwk, error) {
	if kid == "" || len(keys) == 0 || len(keys) > maxKeys {
		return jwk{}, unauth("kid")
	}
	var found *jwk
	for i := range keys {
		if keys[i].Kid != kid {
			continue
		}
		if found != nil {
			return jwk{}, unauth("kid")
		}
		copyKey := keys[i]
		found = &copyKey
	}
	if found == nil {
		return jwk{}, unauth("kid")
	}
	if found.Use != "" && found.Use != "sig" {
		return jwk{}, unauth("key")
	}
	return *found, nil
}

func verify(alg string, key jwk, signing string, sig []byte) error {
	if !allowedAlg(alg) || key.Alg != alg {
		return unauth("alg")
	}
	switch alg {
	case algRS256:
		pub, err := rsaPublic(key)
		if err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(signing))
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
			return unauth("signature")
		}
		return nil
	case algES256:
		pub, err := p256Public(key)
		if err != nil {
			return err
		}
		if len(sig) != 64 {
			return unauth("signature")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		sum := sha256.Sum256([]byte(signing))
		if !ecdsa.Verify(pub, sum[:], r, s) {
			return unauth("signature")
		}
		return nil
	default:
		return unauth("alg")
	}
}

func rsaPublic(key jwk) (*rsa.PublicKey, error) {
	if key.Kty != "RSA" {
		return nil, unauth("kty")
	}
	nb, err := decodeJWK(key.N)
	if err != nil {
		return nil, unauth("key")
	}
	eb, err := decodeJWK(key.E)
	if err != nil {
		return nil, unauth("key")
	}
	n := new(big.Int).SetBytes(nb)
	if n.Sign() <= 0 || n.Bit(0) == 0 || n.BitLen() < 2048 || n.BitLen() > 8192 {
		return nil, unauth("key")
	}
	e, err := rsaExponent(eb)
	if err != nil {
		return nil, unauth("key")
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

func rsaExponent(b []byte) (int, error) {
	if len(b) == 0 || len(b) > 4 {
		return 0, unauth("key")
	}
	var n uint64
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	if n < 3 || n%2 == 0 || n > 1<<31-1 {
		return 0, unauth("key")
	}
	return int(n), nil
}

func p256Public(key jwk) (*ecdsa.PublicKey, error) {
	if key.Kty != "EC" || key.Crv != "P-256" {
		return nil, unauth("kty")
	}
	xb, err := decodeJWK(key.X)
	if err != nil {
		return nil, unauth("key")
	}
	yb, err := decodeJWK(key.Y)
	if err != nil {
		return nil, unauth("key")
	}
	raw := make([]byte, 65)
	raw[0] = 4
	if err := p256Coord(raw[1:33], xb); err != nil {
		return nil, err
	}
	if err := p256Coord(raw[33:], yb); err != nil {
		return nil, err
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, unauth("key")
	}
	return pub, nil
}

func p256Coord(dst, b []byte) error {
	if len(b) == 0 || len(b) > len(dst) {
		return unauth("key")
	}
	copy(dst[len(dst)-len(b):], b)
	return nil
}

func decodeJWK(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, "\n\r+/=") {
		return nil, unauth("key")
	}
	return base64.RawURLEncoding.DecodeString(s)
}
