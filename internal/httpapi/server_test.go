package httpapi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pqtrail/internal/oidc"
	"pqtrail/internal/rbac"
)

func TestGate(t *testing.T) {
	h := newHarness(t)
	h.res.requests["req-1"] = "p"
	h.res.approvals["ap-1"] = "p"
	h.res.scans["sc-1"] = "p"
	body := `{"name":"n"}`
	approval := `{"projectID":"p","kind":"action","reason":"because"}`

	cases := []struct {
		name       string
		method     string
		path       string
		sub        string
		key        string
		body       string
		bindings   []rbac.Binding
		want       int
		wantSubstr string
	}{
		{name: "health", method: "GET", path: "/healthz", want: 200, wantSubstr: `"status":"ok"`},
		{name: "ready", method: "GET", path: "/readyz", want: 200, wantSubstr: `"status":"ok"`},
		{name: "anon trust", method: "GET", path: "/v1/trust", want: 401},
		{name: "viewer trust", method: "GET", path: "/v1/trust", sub: "ada", bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}}, want: 501},
		{name: "scanner trust", method: "GET", path: "/v1/trust", sub: "ada", bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleScanner}}, want: 403},
		{name: "admin project", method: "POST", path: "/v1/projects", sub: "ada", key: "k", body: body, bindings: []rbac.Binding{{ProjectID: "other", Role: rbac.RoleAdmin}}, want: 501},
		{name: "viewer project", method: "POST", path: "/v1/projects", sub: "ada", key: "k", body: body, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}}, want: 403},
		{name: "scanner scan", method: "POST", path: "/v1/projects/p/scans", sub: "ada", key: "k", body: body, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleScanner}}, want: 501},
		{name: "scanner other project", method: "POST", path: "/v1/projects/p/scans", sub: "ada", key: "k", body: body, bindings: []rbac.Binding{{ProjectID: "q", Role: rbac.RoleScanner}}, want: 403},
		{name: "viewer cannot scan", method: "POST", path: "/v1/projects/p/scans", sub: "ada", key: "k", body: body, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}}, want: 403},
		{name: "viewer list", method: "GET", path: "/v1/projects/p/findings", sub: "ada", bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}}, want: 501},
		{name: "viewer other list", method: "GET", path: "/v1/projects/p/findings", sub: "ada", bindings: []rbac.Binding{{ProjectID: "q", Role: rbac.RoleViewer}}, want: 403},
		{name: "requester", method: "POST", path: "/v1/approval-requests", sub: "ada", key: "k", body: approval, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}}, want: 501},
		{name: "admin is not requester", method: "POST", path: "/v1/approval-requests", sub: "ada", key: "k", body: approval, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAdmin}}, want: 403},
		{name: "bad approval body", method: "POST", path: "/v1/approval-requests", sub: "ada", key: "k", body: `{`, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}}, want: 400},
		{name: "approver", method: "POST", path: "/v1/approval-requests/req-1/approvals", sub: "ada", key: "k", body: `{"envelope":"e"}`, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleApprover}}, want: 501},
		{name: "admin cannot approve", method: "POST", path: "/v1/approval-requests/req-1/approvals", sub: "ada", key: "k", body: `{"envelope":"e"}`, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAdmin}}, want: 403},
		{name: "approver other project", method: "POST", path: "/v1/approval-requests/req-1/approvals", sub: "ada", key: "k", body: `{"envelope":"e"}`, bindings: []rbac.Binding{{ProjectID: "q", Role: rbac.RoleApprover}}, want: 403},
		{name: "unknown request", method: "POST", path: "/v1/approval-requests/missing/approvals", sub: "ada", key: "k", body: `{"envelope":"e"}`, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleApprover}}, want: 404},
		{name: "executor", method: "POST", path: "/v1/approvals/ap-1/consume", sub: "ada", key: "k", body: `{"parametersDigest":"d"}`, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleExecutor}}, want: 501},
		{name: "executor other", method: "POST", path: "/v1/approvals/ap-1/consume", sub: "ada", key: "k", body: `{"parametersDigest":"d"}`, bindings: []rbac.Binding{{ProjectID: "q", Role: rbac.RoleExecutor}}, want: 403},
		{name: "unknown approval", method: "POST", path: "/v1/approvals/missing/consume", sub: "ada", key: "k", body: `{"parametersDigest":"d"}`, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleExecutor}}, want: 404},
		{name: "revocation", method: "POST", path: "/v1/approvals/ap-1/revocations", sub: "ada", key: "k", body: `{"envelope":"e"}`, bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleApprover}}, want: 501},
		{name: "viewer package", method: "GET", path: "/v1/scans/sc-1/evidence-package", sub: "ada", bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}}, want: 501},
		{name: "auditor package", method: "GET", path: "/v1/scans/sc-1/evidence-package", sub: "ada", bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAuditor}}, want: 501},
		{name: "viewer other package", method: "GET", path: "/v1/scans/sc-1/evidence-package", sub: "ada", bindings: []rbac.Binding{{ProjectID: "q", Role: rbac.RoleViewer}}, want: 403},
		{name: "unknown scan", method: "GET", path: "/v1/scans/missing/evidence-package", sub: "ada", bindings: []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}}, want: 404},
		{name: "auditor log", method: "GET", path: "/v1/log/tile/000", sub: "ada", bindings: []rbac.Binding{{ProjectID: "q", Role: rbac.RoleAuditor}}, want: 501},
		{name: "viewer log", method: "GET", path: "/v1/log/tile/000", sub: "ada", bindings: []rbac.Binding{{ProjectID: "q", Role: rbac.RoleViewer}}, want: 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.dir.set(tc.sub, tc.bindings)
			status, ctype, resp := h.do(tc.method, tc.path, tc.sub, tc.key, []byte(tc.body))
			if status != tc.want {
				t.Fatalf("status %d, want %d, body %s", status, tc.want, resp)
			}
			if tc.want == 200 && !strings.Contains(ctype, "application/json") {
				t.Fatalf("content-type %s", ctype)
			}
			if tc.want >= 400 && !strings.Contains(ctype, "application/problem+json") {
				t.Fatalf("content-type %s", ctype)
			}
			if tc.wantSubstr != "" && !strings.Contains(string(resp), tc.wantSubstr) {
				t.Fatalf("body %s", resp)
			}
			if tc.sub != "" && bytes.Contains(resp, []byte(h.token(tc.sub))) {
				t.Fatal("response contains the bearer token")
			}
		})
	}
}

func TestMissingIdempotencyKeyFollowsAuth(t *testing.T) {
	h := newHarness(t)
	body := []byte(`{"name":"n"}`)

	status, ctype, resp := h.do("POST", "/v1/projects", "", "", body)
	if status != http.StatusUnauthorized {
		t.Fatalf("anonymous status %d body %s", status, resp)
	}
	if !strings.Contains(ctype, "application/problem+json") || !bytes.Contains(resp, []byte("bearer token required")) {
		t.Fatalf("anonymous body %s type %s", resp, ctype)
	}
	if bytes.Contains(resp, []byte("Idempotency-Key")) {
		t.Fatalf("raw parameter echoed: %s", resp)
	}

	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}})
	status, _, resp = h.do("POST", "/v1/projects", "ada", "", body)
	if status != http.StatusForbidden {
		t.Fatalf("forbidden status %d body %s", status, resp)
	}
	if bytes.Contains(resp, []byte("Idempotency-Key")) {
		t.Fatalf("raw parameter echoed: %s", resp)
	}

	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAdmin}})
	status, _, resp = h.do("POST", "/v1/projects", "ada", "", body)
	if status != http.StatusBadRequest || !bytes.Contains(resp, []byte("invalid idempotency key")) {
		t.Fatalf("authorized status %d body %s", status, resp)
	}
	if bytes.Contains(resp, []byte("Idempotency-Key")) {
		t.Fatalf("raw parameter echoed: %s", resp)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/projects", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+h.token("ada"))
	req.Header.Set("Idempotency-Key", "")
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || bytes.Contains(rec.Body.Bytes(), []byte("Idempotency-Key")) {
		t.Fatalf("empty key %d %s", rec.Code, rec.Body.Bytes())
	}
}

func TestDuplicateIdempotencyKeyDoesNotEcho(t *testing.T) {
	h := newHarness(t)
	req, err := http.NewRequest(http.MethodPost, h.api.URL+"/v1/projects", strings.NewReader(`{"name":"n"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Add("Idempotency-Key", "CANARY-ONE")
	req.Header.Add("Idempotency-Key", "CANARY-TWO")
	resp, err := h.api.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if bytes.Contains(body, []byte("CANARY")) {
		t.Fatalf("echoed header: %s", body)
	}
}

func TestLongIdempotencyKeyDoesNotEcho(t *testing.T) {
	h := newHarness(t)
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAdmin}})
	key := strings.Repeat("A", 190) + "CANARY-KEY" + strings.Repeat("B", 20)
	status, _, resp := h.do("POST", "/v1/projects", "ada", key, []byte(`{"name":"n"}`))
	if status != http.StatusBadRequest {
		t.Fatalf("status %d", status)
	}
	if bytes.Contains(resp, []byte("CANARY")) {
		t.Fatalf("echoed key: %s", resp)
	}
}

func TestRejectedTokenIsNotEchoed(t *testing.T) {
	h := newHarness(t)
	req, err := http.NewRequest(http.MethodGet, h.api.URL+"/v1/trust", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer CANARY-TOKEN")
	resp, err := h.api.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if bytes.Contains(body, []byte("CANARY")) {
		t.Fatalf("echoed token: %s", body)
	}
}

func TestNoneAlgorithmRejected(t *testing.T) {
	h := newHarness(t)
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"` + h.issuer.URL + `","sub":"ada","aud":"pqtrail","exp":` + "4102444800" + `}`))
	req, err := http.NewRequest(http.MethodGet, h.api.URL+"/v1/trust", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+header+"."+payload+".")
	resp, err := h.api.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestIdempotency(t *testing.T) {
	h := newHarness(t)
	sub := "ada"
	path := "/v1/approval-requests"
	key := "same"
	body := []byte(`{"projectID":"p","kind":"action","reason":"because"}`)
	other := []byte(`{"projectID":"p","kind":"action","reason":"DIFFERENT-BODY-CANARY"}`)
	h.dir.set(sub, []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})

	status, _, first := h.do("POST", path, sub, key, body)
	if status != http.StatusNotImplemented {
		t.Fatalf("first %d %s", status, first)
	}
	status, _, again := h.do("POST", path, sub, key, body)
	if status != http.StatusNotImplemented || !bytes.Equal(first, again) {
		t.Fatalf("replay %d %s", status, again)
	}

	h.dir.set(sub, nil)
	status, _, lost := h.do("POST", path, sub, key, body)
	if status != http.StatusForbidden {
		t.Fatalf("lost role %d %s", status, lost)
	}

	h.dir.set(sub, []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
	status, _, restored := h.do("POST", path, sub, key, body)
	if status != http.StatusNotImplemented || !bytes.Equal(first, restored) {
		t.Fatalf("restored %d %s", status, restored)
	}
	status, _, conflict := h.do("POST", path, sub, key, other)
	if status != http.StatusConflict {
		t.Fatalf("conflict %d %s", status, conflict)
	}
	if bytes.Contains(conflict, []byte("DIFFERENT-BODY-CANARY")) {
		t.Fatalf("echoed body: %s", conflict)
	}
	status, _, still := h.do("POST", path, sub, key, body)
	if status != http.StatusNotImplemented || !bytes.Equal(first, still) {
		t.Fatalf("original still replays %d %s", status, still)
	}
}

func TestUnregisteredRoutesAreProblems(t *testing.T) {
	h := newHarness(t)
	cases := []struct {
		method string
		target string
		want   int
		loc    string
	}{
		{method: http.MethodGet, target: "/v1/nope", want: http.StatusNotFound},
		{method: http.MethodPut, target: "/v1/projects", want: http.StatusMethodNotAllowed},
		{method: http.MethodGet, target: "/v1/projects", want: http.StatusUnauthorized},
		{method: http.MethodPost, target: "/healthz", want: http.StatusMethodNotAllowed},
		{method: http.MethodGet, target: "/v1/./trust", want: http.StatusTemporaryRedirect, loc: "/v1/trust"},
		{method: http.MethodGet, target: "/v1/trust/../trust", want: http.StatusTemporaryRedirect, loc: "/v1/trust"},
		{method: http.MethodGet, target: "/v1/trust", want: http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.target, func(t *testing.T) {
			rec := h.raw(tc.method, tc.target)
			if rec.Code != tc.want {
				t.Fatalf("status %d body %s", rec.Code, rec.Body.Bytes())
			}
			ctype := rec.Header().Get("Content-Type")
			if !strings.Contains(ctype, "application/problem+json") {
				t.Fatalf("content-type %s body %s", ctype, rec.Body.Bytes())
			}
			if bytes.Contains(rec.Body.Bytes(), []byte("page not found")) || bytes.Contains(rec.Body.Bytes(), []byte("<a href")) {
				t.Fatalf("default mux body %s", rec.Body.Bytes())
			}
			if rec.Header().Get("Location") != tc.loc {
				t.Fatalf("location %q", rec.Header().Get("Location"))
			}
		})
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/trust", nil)
	req.URL.Path = "//evil.example/v1/trust"
	req.URL.RawPath = "//evil.example/v1/trust"
	req.RequestURI = "//evil.example/v1/trust"
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if !strings.Contains(rec.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("content-type %s body %s", rec.Header().Get("Content-Type"), rec.Body.Bytes())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("<a href")) || bytes.Contains(rec.Body.Bytes(), []byte("text/html")) {
		t.Fatalf("html body %s", rec.Body.Bytes())
	}
	loc := rec.Header().Get("Location")
	if loc != "" {
		u, err := url.Parse(loc)
		if err != nil || u.Host != "" || u.IsAbs() || strings.HasPrefix(loc, "//") || strings.Contains(loc, "evil.example") {
			t.Fatalf("off-host location %q", loc)
		}
	}
}

func TestIdempotencyPerIdentityCap(t *testing.T) {
	h := newHarness(t)
	admin := []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAdmin}}
	h.dir.set("ada", admin)
	h.dir.set("bob", admin)
	body := []byte(`{"name":"n"}`)
	for i := 0; i < idemPerIdentity; i++ {
		status, _, resp := h.do("POST", "/v1/projects", "ada", fmt.Sprintf("k-%d", i), body)
		if status != http.StatusNotImplemented {
			t.Fatalf("key %d: %d %s", i, status, resp)
		}
	}
	status, ctype, resp := h.do("POST", "/v1/projects", "ada", "overflow-CANARY", body)
	if status != http.StatusTooManyRequests || !strings.Contains(ctype, "application/problem+json") {
		t.Fatalf("overflow %d %s type %s", status, resp, ctype)
	}
	if !bytes.Contains(resp, []byte(idemTooManyDetail)) || bytes.Contains(resp, []byte("CANARY")) || bytes.Contains(resp, []byte(`{"name"`)) {
		t.Fatalf("overflow body %s", resp)
	}
	status, _, resp = h.do("POST", "/v1/projects", "ada", "k-0", body)
	if status != http.StatusNotImplemented {
		t.Fatalf("replay while full %d %s", status, resp)
	}
	status, _, resp = h.do("POST", "/v1/projects", "ada", "k-0", []byte(`{"name":"DIFFERENT-CANARY"}`))
	if status != http.StatusConflict || bytes.Contains(resp, []byte("DIFFERENT-CANARY")) {
		t.Fatalf("conflict %d %s", status, resp)
	}
	status, _, resp = h.do("POST", "/v1/projects", "ada", "overflow-CANARY", []byte(`{"name":"OTHER-CANARY"}`))
	if status != http.StatusTooManyRequests || bytes.Contains(resp, []byte("OTHER-CANARY")) {
		t.Fatalf("unstored overflow %d %s", status, resp)
	}
	status, _, resp = h.do("POST", "/v1/projects", "bob", "bob-key", body)
	if status != http.StatusNotImplemented {
		t.Fatalf("other identity %d %s", status, resp)
	}
	status, _, _ = h.do("POST", "/v1/projects", "ada", "still-full", body)
	if status != http.StatusTooManyRequests {
		t.Fatalf("ada still full %d", status)
	}
}

func TestIdempotencyDoesNotStoreServiceUnavailable(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	srv := &Server{idem: newIdemStore(func() time.Time { return now })}
	var calls atomic.Int32
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "statement pending")
	})
	body := []byte(`{"n":1}`)
	principal := oidc.Principal{Issuer: "https://idp.example", Subject: "ada"}
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/approvals/a/revocations", bytes.NewReader(body))
		req.Header.Set("Idempotency-Key", "same")
		srv.servePost(rec, req, principal, body, next)
		if rec.Code != http.StatusServiceUnavailable || !bytes.Contains(rec.Body.Bytes(), []byte("statement pending")) {
			t.Fatalf("try %d %d %s", i, rec.Code, rec.Body.Bytes())
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("calls %d", calls.Load())
	}
}

func TestIdempotencyDoesNotStoreInternalServerError(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	srv := &Server{idem: newIdemStore(func() time.Time { return now })}
	body := []byte(`{"n":1}`)
	principal := oidc.Principal{Issuer: "https://idp.example", Subject: "ada"}
	post := func(status int, detail, key string, calls *atomic.Int32) {
		t.Helper()
		next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			writeProblem(w, status, http.StatusText(status), detail)
		})
		for i := 0; i < 2; i++ {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/v1/approvals/a/revocations", bytes.NewReader(body))
			req.Header.Set("Idempotency-Key", key)
			srv.servePost(rec, req, principal, body, next)
			if rec.Code != status || !bytes.Contains(rec.Body.Bytes(), []byte(detail)) {
				t.Fatalf("status %d try %d %d %s", status, i, rec.Code, rec.Body.Bytes())
			}
		}
		if calls.Load() != 2 {
			t.Fatalf("status %d calls %d", status, calls.Load())
		}
	}
	var internal atomic.Int32
	post(http.StatusInternalServerError, "handler failed", "same", &internal)
	var gateway atomic.Int32
	post(http.StatusBadGateway, "upstream failed", "gw", &gateway)
}

func TestIdempotencySameKeyRunsOnce(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	srv := &Server{idem: newIdemStore(func() time.Time { return now })}
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	var once sync.Once
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		once.Do(func() { close(started) })
		<-release
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"id":"1"}`))
	})
	body := []byte(`{"n":1}`)
	principal := oidc.Principal{Issuer: "https://idp.example", Subject: "ada"}
	post := func() (int, string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/approvals/a/consume", bytes.NewReader(body))
		req.Header.Set("Idempotency-Key", "same")
		srv.servePost(rec, req, principal, body, next)
		return rec.Code, rec.Body.String()
	}
	var wg sync.WaitGroup
	codes := make([]int, 2)
	bodies := make([]string, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		codes[0], bodies[0] = post()
	}()
	<-started
	go func() {
		defer wg.Done()
		codes[1], bodies[1] = post()
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("handler calls %d", calls.Load())
	}
	for i := range codes {
		if codes[i] != http.StatusAccepted || bodies[i] != `{"id":"1"}` {
			t.Fatalf("call %d: %d %s", i, codes[i], bodies[i])
		}
	}
	code, got := post()
	if calls.Load() != 1 || code != http.StatusAccepted || got != `{"id":"1"}` {
		t.Fatalf("replay calls %d %d %s", calls.Load(), code, got)
	}
}

func TestIdempotencyTotalCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	srv := &Server{idem: newIdemStore(func() time.Time { return now })}
	body := []byte(`{"name":"n"}`)
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeProblem(w, http.StatusNotImplemented, "Not Implemented", "not implemented")
	})
	for i := 0; i < idemTotal; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/projects", bytes.NewReader(body))
		req.Header.Set("Idempotency-Key", fmt.Sprintf("k-%d", i))
		principal := oidc.Principal{Issuer: fmt.Sprintf("iss-%d", i/idemPerIdentity), Subject: "user"}
		srv.servePost(rec, req, principal, body, next)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("i %d status %d body %s", i, rec.Code, rec.Body.Bytes())
		}
	}
	extra := func(key string, payload []byte) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/projects", bytes.NewReader(payload))
		req.Header.Set("Idempotency-Key", key)
		srv.servePost(rec, req, oidc.Principal{Issuer: "new", Subject: "user"}, payload, next)
		return rec
	}
	rec := extra("extra-CANARY", body)
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("total %d %s", rec.Code, rec.Body.Bytes())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("CANARY")) || !bytes.Contains(rec.Body.Bytes(), []byte(idemTooManyDetail)) {
		t.Fatalf("total body %s", rec.Body.Bytes())
	}
	replay := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/projects", bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "k-0")
	srv.servePost(replay, req, oidc.Principal{Issuer: "iss-0", Subject: "user"}, body, next)
	if replay.Code != http.StatusNotImplemented {
		t.Fatalf("replay at total cap %d", replay.Code)
	}
	rec = extra("extra-CANARY", []byte(`{"name":"OTHER-CANARY"}`))
	if rec.Code != http.StatusTooManyRequests || bytes.Contains(rec.Body.Bytes(), []byte("OTHER-CANARY")) {
		t.Fatalf("unstored total %d %s", rec.Code, rec.Body.Bytes())
	}
}

func TestIdempotencyExpiry(t *testing.T) {
	h := newHarness(t)
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
	path := "/v1/approval-requests"
	body := []byte(`{"projectID":"p","kind":"action","reason":"because"}`)
	other := []byte(`{"projectID":"p","kind":"action","reason":"NEXT-CANARY"}`)
	start := h.now

	status, _, resp := h.do("POST", path, "ada", "k", body)
	if status != http.StatusNotImplemented {
		t.Fatalf("store %d %s", status, resp)
	}
	h.now = start.Add(23 * time.Hour)
	status, _, resp = h.do("POST", path, "ada", "k", body)
	if status != http.StatusNotImplemented {
		t.Fatalf("replay before expiry %d %s", status, resp)
	}
	h.now = start.Add(idemTTL)
	status, _, resp = h.do("POST", path, "ada", "k", other)
	if status != http.StatusNotImplemented || bytes.Contains(resp, []byte("NEXT-CANARY")) {
		t.Fatalf("expired request %d %s", status, resp)
	}
	status, _, resp = h.do("POST", path, "ada", "k", body)
	if status != http.StatusConflict || bytes.Contains(resp, []byte("because")) {
		t.Fatalf("old body after new store %d %s", status, resp)
	}
	status, _, resp = h.do("POST", path, "ada", "k", other)
	if status != http.StatusNotImplemented {
		t.Fatalf("new entry replay %d %s", status, resp)
	}
}

func TestBodyLimit(t *testing.T) {
	h := newHarness(t)
	h.dir.set("ada", []rbac.Binding{
		{ProjectID: "p", Role: rbac.RoleAdmin},
		{ProjectID: "p", Role: rbac.RoleScanner},
	})
	big := bytes.Repeat([]byte("a"), int(DefaultBodyLimit)+1)
	status, _, _ := h.do("POST", "/v1/projects", "ada", "k", big)
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("default limit %d", status)
	}

	scanBody := []byte(`{"evidencePackage":"e"}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/projects/p/scans", bytes.NewReader(scanBody))
	req.ContentLength = ScanBodyLimit + 1
	req.Header.Set("Authorization", "Bearer "+h.token("ada"))
	req.Header.Set("Idempotency-Key", "scan")
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("scan content-length %d", rec.Code)
	}

	overDefault := bytes.Repeat([]byte("b"), int(DefaultBodyLimit)+1)
	wrapped, err := json.Marshal(map[string]string{"evidencePackage": string(overDefault)})
	if err != nil {
		t.Fatal(err)
	}
	status, _, _ = h.do("POST", "/v1/projects/p/scans", "ada", "scan-2", wrapped)
	if status != http.StatusNotImplemented {
		t.Fatalf("scan under 32MiB got %d", status)
	}
}

func TestDirectoryErrorIsGeneric(t *testing.T) {
	h := newHarness(t)
	h.dir.fail(errSecret)
	status, _, resp := h.do("GET", "/v1/trust", "ada", "", nil)
	if status != http.StatusInternalServerError {
		t.Fatalf("status %d", status)
	}
	if bytes.Contains(resp, []byte("SECRET-DSN")) {
		t.Fatalf("echoed directory error: %s", resp)
	}
}

func TestEveryRouteResolves(t *testing.T) {
	s := &Server{resources: mapRes{
		requests:  map[string]string{"r": "p"},
		approvals: map[string]string{"a": "p"},
		scans:     map[string]string{"s": "p"},
	}}
	body := []byte(`{"projectID":"p"}`)
	for _, route := range rbac.Routes() {
		r := httptest.NewRequest(route.Method, "/", bytes.NewReader(body))
		r.SetPathValue("projectID", "p")
		r.SetPathValue("requestID", "r")
		r.SetPathValue("approvalID", "a")
		r.SetPathValue("scanID", "s")
		if _, code := s.resolveProject(r, route.Pattern, body); code == http.StatusForbidden {
			t.Fatalf("unclassified %s %s", route.Method, route.Pattern)
		}
	}
}

var errSecret = errString("SECRET-DSN")

type errString string

func (e errString) Error() string { return string(e) }

type harness struct {
	t       *testing.T
	issuer  *httptest.Server
	api     *httptest.Server
	handler http.Handler
	key     *rsa.PrivateKey
	now     time.Time
	dir     *swapDir
	res     *mapRes
	tokens  map[string]string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		t:      t,
		key:    key,
		now:    time.Unix(1_700_000_000, 0),
		dir:    &swapDir{bySubject: map[string][]rbac.Binding{}},
		tokens: map[string]string{},
		res: &mapRes{
			requests:  map[string]string{},
			approvals: map[string]string{},
			scans:     map[string]string{},
		},
	}
	var issuer *httptest.Server
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   issuer.URL,
				"jwks_uri": issuer.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{jwkRSA(&key.PublicKey)},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(issuer.Close)
	h.issuer = issuer
	srv, err := New(Config{
		Issuer:    issuer.URL,
		Audience:  "pqtrail",
		Now:       func() time.Time { return h.now },
		Directory: h.dir,
		Resources: h.res,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.handler = srv.Handler()
	api := httptest.NewServer(h.handler)
	t.Cleanup(api.Close)
	h.api = api
	return h
}

func (h *harness) token(sub string) string {
	h.t.Helper()
	if sub == "" {
		return ""
	}
	if tok, ok := h.tokens[sub]; ok {
		return tok
	}
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(
		`{"iss":"` + h.issuer.URL + `","sub":"` + sub + `","aud":"pqtrail","exp":` + "4102444800" + `}`,
	))
	sum := sha256.Sum256([]byte(header + "." + payload))
	sig, err := rsa.SignPKCS1v15(rand.Reader, h.key, crypto.SHA256, sum[:])
	if err != nil {
		h.t.Fatal(err)
	}
	tok := header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(sig)
	h.tokens[sub] = tok
	return tok
}

func (h *harness) raw(method, target string) *httptest.ResponseRecorder {
	h.t.Helper()
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec
}

func (h *harness) do(method, path, sub, key string, body []byte) (int, string, []byte) {
	h.t.Helper()
	req, err := http.NewRequest(method, h.api.URL+path, bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	if sub != "" {
		req.Header.Set("Authorization", "Bearer "+h.token(sub))
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	resp, err := h.api.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		h.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), got
}

func jwkRSA(pub *rsa.PublicKey) map[string]string {
	return map[string]string{
		"kty": "RSA",
		"kid": "k",
		"alg": "RS256",
		"use": "sig",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(bigBytes(pub.E)),
	}
}

func bigBytes(e int) []byte {
	if e == 0 {
		return []byte{0}
	}
	var b []byte
	for e > 0 {
		b = append([]byte{byte(e)}, b...)
		e >>= 8
	}
	return b
}

type swapDir struct {
	mu        sync.Mutex
	bySubject map[string][]rbac.Binding
	err       error
}

func (d *swapDir) set(subject string, bindings []rbac.Binding) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.err = nil
	d.bySubject[subject] = bindings
}

func (d *swapDir) fail(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.err = err
}

func (d *swapDir) Bindings(_ context.Context, _, subject string) ([]rbac.Binding, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err != nil {
		return nil, d.err
	}
	return append([]rbac.Binding(nil), d.bySubject[subject]...), nil
}

type mapRes struct {
	requests  map[string]string
	approvals map[string]string
	scans     map[string]string
}

func (m mapRes) ProjectForApprovalRequest(_ context.Context, id string) (string, bool) {
	projectID, ok := m.requests[id]
	return projectID, ok
}

func (m mapRes) ProjectForApproval(_ context.Context, id string) (string, bool) {
	projectID, ok := m.approvals[id]
	return projectID, ok
}

func (m mapRes) ProjectForScan(_ context.Context, id string) (string, bool) {
	projectID, ok := m.scans[id]
	return projectID, ok
}
