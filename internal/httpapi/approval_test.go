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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/oidc"
	"pqtrail/internal/rbac"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
)

func TestApproval(t *testing.T) {
	fix := newTrustFix(t)
	h := newApprovalHarness(t, fix)
	h.useTrust(fix)

	t.Run("request", func(t *testing.T) {
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
		env := fix.requestEnvelope(t, "")
		body := approvalBody(t, map[string]string{
			"projectID": "p",
			"kind":      "ignored",
			"reason":    "also-ignored",
			"envelope":  string(env),
		})
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "req-1", body)
		if status != http.StatusAccepted {
			t.Fatalf("status %d body %s", status, resp)
		}
		if got := acceptedID(t, resp); got != "stored-req" {
			t.Fatalf("id %q", got)
		}
		if h.store.projectID != "p" || !bytes.Equal(h.store.reqEnv, env) {
			t.Fatalf("stored project %q env mismatch", h.store.projectID)
		}
		if h.store.putReqN != 1 || len(h.appended) != 1 || !bytes.Equal(h.appended[0], env) {
			t.Fatalf("appends %d calls %d", len(h.appended), h.store.putReqN)
		}
	})

	t.Run("issued day", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.appended = nil
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
		body := approvalBody(t, map[string]string{
			"projectID": "p", "kind": "action", "reason": "because",
			"envelope": string(fix.actionOn(t, "2026-01-02", "2026-03-01")),
		})
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "req-issued", body)
		if status != http.StatusBadRequest || !strings.Contains(problemDetail(t, resp), "issued") || h.store.putReqN != 0 || len(h.appended) != 0 {
			t.Fatalf("status %d calls %d appends %d body %s", status, h.store.putReqN, len(h.appended), resp)
		}
	})

	t.Run("witness day is UTC", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.appended = nil
		h.witness = func(context.Context) (time.Time, error) {
			return time.Date(2026, 1, 2, 0, 30, 0, 0, time.FixedZone("CET", 3600)), nil
		}
		h.rebuild()
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
		env := fix.requestEnvelope(t, "")
		body := approvalBody(t, map[string]string{
			"projectID": "p", "kind": "action", "reason": "because", "envelope": string(env),
		})
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "req-utc", body)
		if status != http.StatusAccepted || h.store.putReqN != 1 || len(h.appended) != 1 {
			t.Fatalf("status %d calls %d appends %d body %s", status, h.store.putReqN, len(h.appended), resp)
		}
		h.witness = func(context.Context) (time.Time, error) { return h.now, nil }
		h.rebuild()
	})

	t.Run("witness down", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.appended = nil
		h.witness = failingWitness
		h.rebuild()
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
		body := approvalBody(t, map[string]string{
			"projectID": "p", "kind": "action", "reason": "because",
			"envelope": string(fix.requestEnvelope(t, "")),
		})
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "req-witness", body)
		if status != http.StatusServiceUnavailable || problemDetail(t, resp) != "witness unreachable" || h.store.putReqN != 0 || len(h.appended) != 0 {
			t.Fatalf("status %d calls %d body %s", status, h.store.putReqN, resp)
		}
		h.witness = func(context.Context) (time.Time, error) { return h.now, nil }
		h.rebuild()
	})

	t.Run("no append", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.blockAppend = true
		h.rebuild()
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
		body := approvalBody(t, map[string]string{
			"projectID": "p", "kind": "action", "reason": "because",
			"envelope": string(fix.requestEnvelope(t, "")),
		})
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "req-noappend", body)
		if status != http.StatusInternalServerError || problemDetail(t, resp) != "store unavailable" || h.store.putReqN != 0 {
			t.Fatalf("status %d calls %d body %s", status, h.store.putReqN, resp)
		}
		h.blockAppend = false
		h.rebuild()
	})

	t.Run("missing envelope", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
		body := approvalBody(t, map[string]string{"projectID": "p", "kind": "action", "reason": "because"})
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "req-missing", body)
		if status != http.StatusBadRequest || h.store.putReqN != 0 {
			t.Fatalf("status %d calls %d body %s", status, h.store.putReqN, resp)
		}
	})

	t.Run("bad envelope", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
		body := approvalBody(t, map[string]string{
			"projectID": "p", "kind": "action", "reason": "because", "envelope": "nope",
		})
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "req-bad", body)
		if status != http.StatusBadRequest || h.store.putReqN != 0 {
			t.Fatalf("status %d calls %d body %s", status, h.store.putReqN, resp)
		}
	})

	t.Run("no trust", func(t *testing.T) {
		h.store.reset()
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
		body := approvalBody(t, map[string]string{
			"projectID": "p", "kind": "action", "reason": "because",
			"envelope": string(fix.requestEnvelope(t, "")),
		})
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "req-notrust", body)
		if status != http.StatusBadRequest || problemDetail(t, resp) != "no current trust" || h.store.putReqN != 0 {
			t.Fatalf("status %d calls %d body %s", status, h.store.putReqN, resp)
		}
	})

	t.Run("trust digest mismatch", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
		other := "sha256:" + strings.Repeat("ab", 32)
		body := approvalBody(t, map[string]string{
			"projectID": "p", "kind": "action", "reason": "because",
			"envelope": string(fix.requestEnvelope(t, other)),
		})
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "req-digest", body)
		if status != http.StatusBadRequest || h.store.putReqN != 0 {
			t.Fatalf("status %d calls %d body %s", status, h.store.putReqN, resp)
		}
	})

	t.Run("identity mismatch", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.res.requests["req-1"] = "p"
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleApprover}})
		raw := fix.humanEnvelope(t, false)
		body := approvalBody(t, map[string]string{"envelope": string(raw)})
		tok := h.token("ada")
		status, resp := h.do(http.MethodPost, "/v1/approval-requests/req-1/approvals", "ada", "ap-mismatch", body)
		if status != http.StatusForbidden || problemDetail(t, resp) != "approver identity mismatch" {
			t.Fatalf("status %d body %s", status, resp)
		}
		if h.store.putApprN != 0 {
			t.Fatalf("approval stored on mismatch")
		}
		if bytes.Contains(resp, []byte(tok)) {
			t.Fatal("response contains the bearer token")
		}
	})

	t.Run("identity match", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.appended = nil
		raw := fix.humanEnvelope(t, false)
		body := approvalBody(t, map[string]string{"envelope": string(raw)})
		req := httptest.NewRequest(http.MethodPost, "/v1/approval-requests/req-1/approvals", bytes.NewReader(body))
		req = req.WithContext(withPrincipal(req.Context(), oidc.Principal{Issuer: fix.id.Issuer, Subject: fix.id.Subject}))
		rec := httptest.NewRecorder()
		h.srv.postApproval(rec, req, "req-1")
		if rec.Code != http.StatusAccepted || acceptedID(t, rec.Body.Bytes()) != "stored-ap" {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.Bytes())
		}
		if h.store.putApprN != 1 || !bytes.Equal(h.store.apprEnv, raw) || len(h.appended) != 1 || !bytes.Equal(h.appended[0], raw) {
			t.Fatalf("stored %d appends %d", h.store.putApprN, len(h.appended))
		}
	})

	t.Run("approval without append", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.blockAppend = true
		h.rebuild()
		raw := fix.humanEnvelope(t, false)
		body := approvalBody(t, map[string]string{"envelope": string(raw)})
		req := httptest.NewRequest(http.MethodPost, "/v1/approval-requests/req-1/approvals", bytes.NewReader(body))
		req = req.WithContext(withPrincipal(req.Context(), oidc.Principal{Issuer: fix.id.Issuer, Subject: fix.id.Subject}))
		rec := httptest.NewRecorder()
		h.srv.postApproval(rec, req, "req-1")
		if rec.Code != http.StatusInternalServerError || problemDetail(t, rec.Body.Bytes()) != "store unavailable" || h.store.putApprN != 0 {
			t.Fatalf("status %d calls %d body %s", rec.Code, h.store.putApprN, rec.Body.Bytes())
		}
		h.blockAppend = false
		h.rebuild()
	})

	t.Run("revocation mismatch", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.res.approvals["ap-1"] = "p"
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleApprover}})
		body := approvalBody(t, map[string]string{"envelope": string(fix.humanEnvelope(t, true))})
		tok := h.token("ada")
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/revocations", "ada", "rev-mismatch", body)
		if status != http.StatusForbidden || problemDetail(t, resp) != "approver identity mismatch" {
			t.Fatalf("status %d body %s", status, resp)
		}
		if h.store.putRevN != 0 || bytes.Contains(resp, []byte(tok)) {
			t.Fatalf("calls %d body %s", h.store.putRevN, resp)
		}
	})

	t.Run("revocation", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		h.appended = nil
		raw := fix.humanEnvelope(t, true)
		body := approvalBody(t, map[string]string{"envelope": string(raw)})
		req := httptest.NewRequest(http.MethodPost, "/v1/approvals/ap-9/revocations", bytes.NewReader(body))
		req = req.WithContext(withPrincipal(req.Context(), oidc.Principal{Issuer: fix.id.Issuer, Subject: fix.id.Subject}))
		rec := httptest.NewRecorder()
		h.srv.postRevocation(rec, req, "ap-9")
		if rec.Code != http.StatusAccepted || acceptedID(t, rec.Body.Bytes()) != "ap-9" {
			t.Fatalf("status %d body %s", rec.Code, rec.Body.Bytes())
		}
		if h.store.putRevN != 1 || len(h.appended) != 1 || !bytes.Equal(h.appended[0], raw) {
			t.Fatalf("revocation calls %d appends %d", h.store.putRevN, len(h.appended))
		}
	})
}

// The consumption is logged, so the witness has to see it even if the client is
// gone.
// A refused one is not in the log.
func TestConsumedHook(t *testing.T) {
	fix := newTrustFix(t)
	h := newApprovalHarness(t, fix)
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleExecutor}})
	h.res.approvals["ap-1"] = "p"
	body := approvalBody(t, map[string]string{"parametersDigest": fix.params})
	calls := 0
	var hookErr error
	ctx, hangUp := context.WithCancel(t.Context())
	h.logged = func(ctx context.Context) {
		calls++
		hangUp()
		hookErr = ctx.Err()
	}
	h.rebuild()
	h.armConsume(fix)
	h.ctx = ctx
	if status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "hook-1", body); status != http.StatusAccepted || calls != 1 || hookErr != nil {
		t.Fatalf("status %d, %d calls, context %v: %s", status, calls, hookErr, resp)
	}
	h.ctx = nil
	h.store.reset()
	if status, _ := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "hook-2", body); status == http.StatusAccepted || calls != 1 {
		t.Fatalf("refused consumption: status %d, %d calls", status, calls)
	}
}

// The witness must learn of every entry that is in the log, or it would cosign
// an older copy of the log without it. This holds for each route that appends.
func TestLoggedHook(t *testing.T) {
	fix := newTrustFix(t)
	h := newApprovalHarness(t, fix)
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}, {ProjectID: "p", Role: rbac.RoleExecutor}})
	h.res.approvals["ap-1"] = "p"

	keys := 0
	viaGate := func(ctx context.Context, path string, fields map[string]string) int {
		keys++
		h.ctx = ctx
		defer func() { h.ctx = nil }()
		status, _ := h.do(http.MethodPost, path, "ada", fmt.Sprintf("logged-%d", keys), approvalBody(t, fields))
		return status
	}
	// The approver's issuer in the trust document is not the test issuer.
	asApprover := func(ctx context.Context, revoke bool, handle func(http.ResponseWriter, *http.Request)) int {
		body := approvalBody(t, map[string]string{"envelope": string(fix.humanEnvelope(t, revoke))})
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		handle(rec, req.WithContext(withPrincipal(ctx, oidc.Principal{Issuer: fix.id.Issuer, Subject: fix.id.Subject})))
		return rec.Code
	}
	routes := map[string]func(ctx context.Context) int{
		"request": func(ctx context.Context) int {
			return viaGate(ctx, "/v1/approval-requests", map[string]string{
				"projectID": "p", "kind": "action", "reason": "because", "envelope": string(fix.requestEnvelope(t, "")),
			})
		},
		"approval": func(ctx context.Context) int {
			return asApprover(ctx, false, func(w http.ResponseWriter, r *http.Request) { h.srv.postApproval(w, r, "req-1") })
		},
		"consumption": func(ctx context.Context) int {
			return viaGate(ctx, "/v1/approvals/ap-1/consume", map[string]string{"parametersDigest": fix.params})
		},
		"revocation": func(ctx context.Context) int {
			return asApprover(ctx, true, func(w http.ResponseWriter, r *http.Request) { h.srv.postRevocation(w, r, "ap-1") })
		},
	}
	for name, post := range routes {
		t.Run(name, func(t *testing.T) {
			var calls, appendsAtCall, unknown int
			h.logUnknown = func(context.Context) { unknown++ }
			start := func() {
				h.appendErr, h.onAppend = nil, nil
				h.logged = func(context.Context) { calls++; appendsAtCall = len(h.appended) }
				h.rebuild()
				h.armConsume(fix)
				calls, appendsAtCall, unknown = 0, 0, 0
			}

			start()
			if status := post(t.Context()); status != http.StatusAccepted || calls != 1 || appendsAtCall != 1 {
				t.Errorf("logged: status %d, %d calls after %d appends, want 202 and one after one", status, calls, appendsAtCall)
			}

			start()
			h.store.commitErr = errors.New("commit failed")
			if status := post(t.Context()); status != http.StatusInternalServerError || calls != 1 || appendsAtCall != 1 {
				t.Errorf("commit failed after the append: status %d, %d calls after %d appends, want 500 and one after one", status, calls, appendsAtCall)
			}

			start()
			h.store.inLog = true
			if status := post(t.Context()); status != http.StatusAccepted || calls != 1 || len(h.appended) != 0 {
				t.Errorf("in the log already: status %d, %d calls, %d appends, want 202, one and none", status, calls, len(h.appended))
			}

			start()
			h.store.pending = []byte("earlier-envelope")
			if status := post(t.Context()); status != http.StatusAccepted || calls != 1 || len(h.appended) != 1 || !bytes.Equal(h.appended[0], h.store.pending) {
				t.Errorf("pending from an earlier attempt: status %d, %d calls, appended %q, want 202, one and the pending envelope", status, calls, h.appended)
			}
			if unknown != 0 {
				t.Errorf("%d reports of an unknown outcome, want none", unknown)
			}

			start()
			h.appendErr = errors.New("log closed")
			if status := post(t.Context()); status != http.StatusInternalServerError || calls != 0 || unknown != 1 {
				t.Errorf("append failed: status %d, %d calls, %d reports of an unknown outcome, want 500, none and one", status, calls, unknown)
			}

			start()
			h.srv.logged = nil
			if status := post(t.Context()); status != http.StatusAccepted {
				t.Errorf("no hook: status %d", status)
			}

			// The client is gone while the entry is appended: the append is not
			// cut off, and the witness still learns of the entry.
			start()
			ctx, hangUp := context.WithCancel(t.Context())
			defer hangUp()
			appendErr, hookErr := errors.New("not called"), errors.New("not called")
			h.onAppend = func(ctx context.Context) { hangUp(); appendErr = ctx.Err() }
			h.srv.logged = func(ctx context.Context) { hookErr = ctx.Err() }
			post(ctx)
			if appendErr != nil || hookErr != nil {
				t.Errorf("client gone: append %v, hook %v, want both to go on", appendErr, hookErr)
			}
		})
	}
}

func TestConsume(t *testing.T) {
	fix := newTrustFix(t)
	h := newApprovalHarness(t, fix)
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleExecutor}})
	h.res.approvals["ap-1"] = "p"
	body := approvalBody(t, map[string]string{"parametersDigest": fix.params})

	t.Run("unknown to the gate", func(t *testing.T) {
		status, resp := h.do(http.MethodPost, "/v1/approvals/missing/consume", "ada", "c-missing", body)
		if status != http.StatusNotFound || h.store.loadN != 0 {
			t.Fatalf("status %d loads %d body %s", status, h.store.loadN, resp)
		}
	})

	t.Run("unknown to the store", func(t *testing.T) {
		h.store.reset()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-unknown", body)
		if status != http.StatusNotFound || h.store.loadN != 1 {
			t.Fatalf("status %d loads %d body %s", status, h.store.loadN, resp)
		}
	})

	t.Run("kind", func(t *testing.T) {
		h.store.reset()
		h.store.loadOK = true
		h.store.loadID = "request-1"
		h.store.loadKind = approval.KindRiskAcceptance
		h.store.loadDigest = fix.params
		h.witness = failingWitness
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-kind", body)
		if status != http.StatusBadRequest || len(h.signed) != 0 {
			t.Fatalf("status %d signs %d body %s", status, len(h.signed), resp)
		}
	})

	t.Run("parameters", func(t *testing.T) {
		h.store.reset()
		h.store.loadOK = true
		h.store.loadID = "request-1"
		h.store.loadKind = approval.KindAction
		h.store.loadDigest = evidence.DigestOf([]byte("other"))
		h.witness = failingWitness
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-params", body)
		if status != http.StatusBadRequest || len(h.signed) != 0 {
			t.Fatalf("status %d signs %d body %s", status, len(h.signed), resp)
		}
	})

	t.Run("witness", func(t *testing.T) {
		h.armConsume(fix)
		h.witness = failingWitness
		h.rebuild()
		tok := h.token("ada")
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-witness", body)
		if status != http.StatusServiceUnavailable || problemDetail(t, resp) != "witness unreachable" {
			t.Fatalf("status %d body %s", status, resp)
		}
		if len(h.signed) != 0 || h.store.consumeN != 0 || bytes.Contains(resp, []byte(tok)) {
			t.Fatalf("signs %d consumes %d body %s", len(h.signed), h.store.consumeN, resp)
		}
	})

	t.Run("witness nil", func(t *testing.T) {
		h.armConsume(fix)
		h.witness = nil
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-nil", body)
		if status != http.StatusServiceUnavailable || problemDetail(t, resp) != "witness unreachable" {
			t.Fatalf("status %d body %s", status, resp)
		}
	})

	t.Run("witness zero", func(t *testing.T) {
		h.armConsume(fix)
		h.witness = func(context.Context) (time.Time, error) { return time.Time{}, nil }
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-zero", body)
		if status != http.StatusServiceUnavailable || problemDetail(t, resp) != "witness unreachable" {
			t.Fatalf("status %d body %s", status, resp)
		}
	})

	t.Run("witness old", func(t *testing.T) {
		h.armConsume(fix)
		h.witness = func(context.Context) (time.Time, error) {
			return h.now.Add(-h.age - time.Nanosecond), nil
		}
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-old", body)
		if status != http.StatusServiceUnavailable || problemDetail(t, resp) != "witness unreachable" {
			t.Fatalf("status %d body %s", status, resp)
		}
	})

	t.Run("witness at the age limit", func(t *testing.T) {
		h.armConsume(fix)
		h.witness = func(context.Context) (time.Time, error) { return h.now.Add(-h.age), nil }
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-limit", body)
		if status != http.StatusAccepted || acceptedID(t, resp) != "ap-1" {
			t.Fatalf("status %d body %s", status, resp)
		}
	})

	t.Run("consumed", func(t *testing.T) {
		h.armConsume(fix)
		h.store.consumeErr = store.ErrConsumed
		h.witness = func(context.Context) (time.Time, error) { return h.now, nil }
		h.rebuild()
		tok := h.token("ada")
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-consumed", body)
		if status != http.StatusConflict || problemDetail(t, resp) != "approval already consumed" {
			t.Fatalf("status %d body %s", status, resp)
		}
		if len(h.signed) != 1 || h.signed[0].request != h.store.loadReqDigest || h.signed[0].request == "request-1" || h.signed[0].params != fix.params || h.signed[0].trust != fix.digest {
			t.Fatalf("sign %#v", h.signed)
		}
		if bytes.Contains(resp, []byte(tok)) {
			t.Fatal("response contains the bearer token")
		}
	})

	t.Run("ok", func(t *testing.T) {
		h.armConsume(fix)
		h.witness = func(context.Context) (time.Time, error) { return h.now, nil }
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-ok", body)
		if status != http.StatusAccepted || acceptedID(t, resp) != "ap-1" {
			t.Fatalf("status %d body %s", status, resp)
		}
		if h.store.consumeN != 1 || h.store.consumedID != "request-1" || !bytes.Equal(h.store.leaf, []byte("signed-leaf")) {
			t.Fatalf("consume id %q leaf %q", h.store.consumedID, h.store.leaf)
		}
		if len(h.appended) != 1 || !bytes.Equal(h.appended[0], []byte("signed-leaf")) {
			t.Fatalf("appended %#v", h.appended)
		}
	})

	t.Run("not accepted", func(t *testing.T) {
		h.armConsume(fix)
		h.store.decisionAppr = nil
		h.witness = func(context.Context) (time.Time, error) { return h.now, nil }
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-none", body)
		if status != http.StatusForbidden || problemDetail(t, resp) != "approval not accepted" || h.store.consumeN != 0 || len(h.signed) != 0 {
			t.Fatalf("status %d consumes %d signs %d body %s", status, h.store.consumeN, len(h.signed), resp)
		}
	})

	// The decision saw no revocation; the store finds a committed one under
	// its lock. TestConsumeRevocationRace covers that interleaving on Postgres.
	t.Run("revoked after the decision", func(t *testing.T) {
		h.armConsume(fix)
		h.store.consumeErr = fmt.Errorf("wrapped: %w", store.ErrRevoked)
		h.witness = func(context.Context) (time.Time, error) { return h.now, nil }
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-late-revoked", body)
		if status != http.StatusConflict || problemDetail(t, resp) != "approval revoked" {
			t.Fatalf("status %d body %s", status, resp)
		}
		if h.store.consumeN != 1 || len(h.appended) != 0 {
			t.Fatalf("consumes %d appends %d", h.store.consumeN, len(h.appended))
		}
	})

	t.Run("revoked", func(t *testing.T) {
		h.armConsume(fix)
		h.store.decisionRev = fix.revokeOf(t, h.store.decisionReq)
		h.witness = func(context.Context) (time.Time, error) { return h.now, nil }
		h.rebuild()
		status, resp := h.do(http.MethodPost, "/v1/approvals/ap-1/consume", "ada", "c-revoked", body)
		if status != http.StatusConflict || problemDetail(t, resp) != "approval revoked" || h.store.consumeN != 0 || len(h.signed) != 0 {
			t.Fatalf("status %d consumes %d signs %d body %s", status, h.store.consumeN, len(h.signed), resp)
		}
	})
}

func TestTrust(t *testing.T) {
	fix := newTrustFix(t)
	h := newApprovalHarness(t, fix)

	t.Run("get", func(t *testing.T) {
		h.useTrust(fix)
		h.store.trustVer = 3
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}})
		status, resp := h.do(http.MethodGet, "/v1/trust", "ada", "", nil)
		if status != http.StatusOK {
			t.Fatalf("status %d body %s", status, resp)
		}
		var doc TrustDocument
		if err := json.Unmarshal(resp, &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Version != 3 || doc.Payload != string(fix.envelope) {
			t.Fatalf("version %d payload mismatch", doc.Version)
		}
	})

	t.Run("missing", func(t *testing.T) {
		h.store.reset()
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}})
		status, resp := h.do(http.MethodGet, "/v1/trust", "ada", "", nil)
		if status != http.StatusNotFound {
			t.Fatalf("status %d body %s", status, resp)
		}
	})

	t.Run("post", func(t *testing.T) {
		h.store.reset()
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleApprover}})
		body := approvalBody(t, map[string]string{"envelope": string(fix.envelope)})
		status, resp := h.do(http.MethodPost, "/v1/trust", "ada", "trust-1", body)
		if status != http.StatusAccepted {
			t.Fatalf("status %d body %s", status, resp)
		}
		var got TrustAccepted
		if err := json.Unmarshal(resp, &got); err != nil {
			t.Fatal(err)
		}
		if got.Version != 4 || h.store.root != fix.digest || !bytes.Equal(h.store.trustPut, fix.envelope) {
			t.Fatalf("version %d root %q", got.Version, h.store.root)
		}
	})

	t.Run("empty root", func(t *testing.T) {
		h.store.reset()
		h.trustRoot = ""
		h.rebuild()
		h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleApprover}})
		body := approvalBody(t, map[string]string{"envelope": string(fix.envelope)})
		status, resp := h.do(http.MethodPost, "/v1/trust", "ada", "trust-empty", body)
		if status != http.StatusBadRequest || problemDetail(t, resp) != "invalid trust root" || h.store.putTrustN != 0 {
			t.Fatalf("status %d calls %d body %s", status, h.store.putTrustN, resp)
		}
	})
}

func failingWitness(context.Context) (time.Time, error) {
	return time.Time{}, errors.New("witness down")
}

type trustFix struct {
	envelope   []byte
	digest     string
	signer     *trust.Signer
	id         approval.Identity
	approver   *trust.Signer
	approverID approval.Identity
	params     string
}

func newTrustFix(t *testing.T) trustFix {
	t.Helper()
	sevs := []string{"critical", "critical", "high"}
	approvers := make([]trust.Approver, len(sevs))
	var signer, approver *trust.Signer
	for i, sev := range sevs {
		s := newTestApprover(t)
		id := fmt.Sprintf("a%d", i)
		issuer := "https://idp.example/" + id
		subject := "sub-" + id
		if i == 0 {
			signer = s
			subject = "ada"
		}
		if i == 1 {
			approver = s
		}
		approvers[i] = s.Approver(id, issuer, subject, sev)
	}
	payload, err := trust.Init(trust.Document{
		Log:         trust.Log{Origin: "pqtrail.example/log", VKeys: []string{"log+vkey"}},
		TimeSources: []trust.TimeSource{{Type: "cosignature/v1", VKey: "witness+vkey"}},
		Approvers:   approvers,
		Policy:      trust.Policy{CriticalApprovers: 2, MaxDays: 90},
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := trust.Sign(payload, signer)
	if err != nil {
		t.Fatal(err)
	}
	return trustFix{
		envelope:   signed,
		digest:     trust.Digest(payload),
		signer:     signer,
		id:         approval.Identity{ID: "a0", Issuer: "https://idp.example/a0", Subject: "ada"},
		approver:   approver,
		approverID: approval.Identity{ID: "a1", Issuer: "https://idp.example/a1", Subject: "sub-a1"},
		params:     evidence.DigestOf([]byte("params-v1")),
	}
}

func newTestApprover(t *testing.T) *trust.Signer {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	if err := trust.GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	s, err := trust.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (f trustFix) requestEnvelope(t *testing.T, digest string) []byte {
	t.Helper()
	if digest == "" {
		digest = f.digest
	}
	st, err := approval.NewRequest(approval.Request{
		Kind:        approval.KindAction,
		Severity:    "low",
		Requester:   f.id,
		Action:      &approval.Action{Type: "rotate-tls", ParametersDigest: f.params, Target: "edge-1"},
		TrustDigest: digest,
		Issued:      "2026-01-01",
		Expires:     "2026-03-01",
		Reason:      "because",
	})
	if err != nil {
		t.Fatal(err)
	}
	return f.sign(t, st)
}

func (f trustFix) humanEnvelope(t *testing.T, revoke bool) []byte {
	t.Helper()
	digest := evidence.DigestOf([]byte("request-payload"))
	if revoke {
		st, err := approval.NewRevocation(approval.Revocation{
			RequestDigest: digest, TrustDigest: f.digest, Approver: f.id,
		})
		if err != nil {
			t.Fatal(err)
		}
		return f.sign(t, st)
	}
	st, err := approval.NewApproval(approval.Approval{
		RequestDigest: digest, TrustDigest: f.digest, Approver: f.id,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f.sign(t, st)
}

func (f trustFix) actionOn(t *testing.T, issued, expires string) []byte {
	t.Helper()
	st, err := approval.NewRequest(approval.Request{
		Kind:        approval.KindAction,
		Severity:    "low",
		Requester:   f.id,
		Action:      &approval.Action{Type: "rotate-tls", ParametersDigest: f.params, Target: "edge-1"},
		TrustDigest: f.digest,
		Issued:      issued,
		Expires:     expires,
		Reason:      "because",
	})
	if err != nil {
		t.Fatal(err)
	}
	return f.sign(t, st)
}

func (f trustFix) approveOf(t *testing.T, requestRaw []byte) []byte {
	t.Helper()
	env, err := evidence.ParseEnvelope(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	st, err := approval.NewApproval(approval.Approval{
		RequestDigest: evidence.DigestOf(env.Payload),
		TrustDigest:   f.digest,
		Approver:      f.approverID,
	})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := approval.SignStatement(f.approver, st)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f trustFix) revokeOf(t *testing.T, requestRaw []byte) []byte {
	t.Helper()
	env, err := evidence.ParseEnvelope(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	st, err := approval.NewRevocation(approval.Revocation{
		RequestDigest: evidence.DigestOf(env.Payload),
		TrustDigest:   f.digest,
		Approver:      f.id,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f.sign(t, st)
}

func (f trustFix) sign(t *testing.T, st *evidence.Statement) []byte {
	t.Helper()
	env, err := approval.SignStatement(f.signer, st)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type signArgs struct {
	request, params, trust string
}

type approvalHarness struct {
	t           *testing.T
	srv         *Server
	issuer      *httptest.Server
	key         *rsa.PrivateKey
	now         time.Time
	age         time.Duration
	dir         *swapDir
	res         *mapRes
	store       *fakeApprovals
	tokens      map[string]string
	witness     func(context.Context) (time.Time, error)
	logged      func(context.Context)
	logUnknown  func(context.Context)
	ctx         context.Context // of the requests, or nil
	blockAppend bool
	appendErr   error
	onAppend    func(context.Context) // after a successful append, or nil
	signed      []signArgs
	appended    [][]byte
	trustRoot   string
}

func newApprovalHarness(t *testing.T, fix trustFix) *approvalHarness {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	h := &approvalHarness{
		t:   t,
		key: key,
		now: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
		age: 5 * time.Minute,
		dir: &swapDir{bySubject: map[string][]rbac.Binding{}},
		res: &mapRes{
			requests:  map[string]string{},
			approvals: map[string]string{},
			scans:     map[string]string{},
		},
		store:     &fakeApprovals{},
		tokens:    map[string]string{},
		trustRoot: fix.digest,
	}
	h.witness = func(context.Context) (time.Time, error) { return h.now, nil }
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
	h.rebuild()
	return h
}

func (h *approvalHarness) rebuild() {
	h.t.Helper()
	h.signed = nil
	h.appended = nil
	appendFn := h.append
	if h.blockAppend {
		appendFn = nil
	}
	srv, err := New(Config{
		Issuer:          h.issuer.URL,
		Audience:        "pqtrail",
		Now:             func() time.Time { return h.now },
		Directory:       h.dir,
		Resources:       h.res,
		Approvals:       h.store,
		Keys:            ScanKeys{TrustRoot: h.trustRoot},
		SignConsumption: h.sign,
		AppendSigned:    appendFn,
		WitnessTime:     h.witness,
		MaxWitnessAge:   h.age,
		Logged:          h.logged,
		LogUnknown:      h.logUnknown,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.srv = srv
}

func (h *approvalHarness) sign(requestDigest, parametersDigest, trustDigest string) ([]byte, error) {
	h.signed = append(h.signed, signArgs{request: requestDigest, params: parametersDigest, trust: trustDigest})
	return []byte("signed-leaf"), nil
}

func (h *approvalHarness) append(ctx context.Context, envelope []byte) (uint64, error) {
	if h.appendErr != nil {
		return 0, h.appendErr
	}
	h.appended = append(h.appended, bytes.Clone(envelope))
	if h.onAppend != nil {
		h.onAppend(ctx)
	}
	return 7, nil
}

func (h *approvalHarness) useTrust(fix trustFix) {
	h.store.trustOK = true
	h.store.trustVer = 2
	h.store.trustEnv = bytes.Clone(fix.envelope)
}

func (h *approvalHarness) armConsume(fix trustFix) {
	h.store.reset()
	h.useTrust(fix)
	issued := h.now.UTC().Format("2006-01-02")
	expires := h.now.UTC().AddDate(0, 0, 30).Format("2006-01-02")
	req := fix.actionOn(h.t, issued, expires)
	ap := fix.approveOf(h.t, req)
	env, err := evidence.ParseEnvelope(req)
	if err != nil {
		h.t.Fatal(err)
	}
	h.store.loadOK = true
	h.store.loadID = "request-1"
	h.store.loadReqDigest = evidence.DigestOf(env.Payload)
	h.store.loadKind = approval.KindAction
	h.store.loadDigest = fix.params
	h.store.decisionOK = true
	h.store.decisionReq = req
	h.store.decisionAppr = [][]byte{ap}
	h.signed = nil
	h.appended = nil
}

func (h *approvalHarness) token(sub string) string {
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

func (h *approvalHarness) do(method, path, sub, key string, body []byte) (int, []byte) {
	h.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if h.ctx != nil {
		req = req.WithContext(h.ctx)
	}
	if sub != "" {
		req.Header.Set("Authorization", "Bearer "+h.token(sub))
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	rec := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func approvalBody(t *testing.T, fields map[string]string) []byte {
	t.Helper()
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func acceptedID(t *testing.T, body []byte) string {
	t.Helper()
	var got Accepted
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	return got.Id
}

func problemDetail(t *testing.T, body []byte) string {
	t.Helper()
	var p Problem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("problem %s: %v", body, err)
	}
	if p.Detail == nil {
		t.Fatalf("no detail in %s", body)
	}
	return *p.Detail
}

type fakeApprovals struct {
	trustVer      int
	trustEnv      []byte
	trustOK       bool
	trustErr      error
	projectID     string
	reqEnv        []byte
	reqID         string
	putReqN       int
	apprEnv       []byte
	putApprN      int
	loadID        string
	loadReqDigest string
	loadKind      string
	loadDigest    string
	loadOK        bool
	loadErr       error
	loadN         int
	decisionOK    bool
	decisionReq   []byte
	decisionAppr  [][]byte
	decisionRev   []byte
	decisionErr   error
	consumeErr    error
	consumedID    string
	leaf          []byte
	consumeN      int
	revEnv        []byte
	putRevN       int
	root          string
	trustPut      []byte
	putTrustN     int
	pending       []byte // of an earlier attempt: any other envelope is refused with it
	inLog         bool   // the entry is in the log already: succeed without append
	commitErr     error  // of the write that follows the append
}

// log is what every store write does after its checks: append, then commit.
func (f *fakeApprovals) log(ctx context.Context, envelope []byte, appendFn func(context.Context) (uint64, error)) error {
	if f.pending != nil && !bytes.Equal(f.pending, envelope) {
		return fmt.Errorf("wrapped: %w", &store.PendingEnvelope{Envelope: f.pending})
	}
	if f.inLog {
		return nil
	}
	if appendFn == nil {
		return errors.New("nil append")
	}
	if _, err := appendFn(ctx); err != nil {
		return err
	}
	return f.commitErr
}

func (f *fakeApprovals) reset() {
	*f = fakeApprovals{}
}

func (f *fakeApprovals) PutRequest(ctx context.Context, projectID string, envelope []byte, appendFn func(context.Context) (uint64, error)) (string, error) {
	f.putReqN++
	f.projectID = projectID
	f.reqEnv = bytes.Clone(envelope)
	if err := f.log(ctx, envelope, appendFn); err != nil {
		return "", err
	}
	if f.reqID == "" {
		f.reqID = "stored-req"
	}
	return f.reqID, nil
}

func (f *fakeApprovals) PutApproval(ctx context.Context, _ string, envelope []byte, appendFn func(context.Context) (uint64, error)) (string, error) {
	f.putApprN++
	f.apprEnv = bytes.Clone(envelope)
	if err := f.log(ctx, envelope, appendFn); err != nil {
		return "", err
	}
	return "stored-ap", nil
}

func (f *fakeApprovals) PutRevocation(ctx context.Context, _ string, envelope []byte, appendFn func(context.Context) (uint64, error)) error {
	f.putRevN++
	f.revEnv = bytes.Clone(envelope)
	return f.log(ctx, envelope, appendFn)
}

func (f *fakeApprovals) DecisionInputs(context.Context, string) ([]byte, [][]byte, []byte, bool, error) {
	if f.decisionErr != nil {
		return nil, nil, nil, false, f.decisionErr
	}
	if !f.decisionOK {
		return nil, nil, nil, false, nil
	}
	appr := make([][]byte, len(f.decisionAppr))
	for i, raw := range f.decisionAppr {
		appr[i] = bytes.Clone(raw)
	}
	return bytes.Clone(f.decisionReq), appr, bytes.Clone(f.decisionRev), true, nil
}

func (f *fakeApprovals) PutTrust(_ context.Context, root string, envelope []byte) (int, error) {
	f.putTrustN++
	f.root = root
	f.trustPut = bytes.Clone(envelope)
	return 4, nil
}

func (f *fakeApprovals) CurrentTrust(context.Context) (int, []byte, bool, error) {
	if f.trustErr != nil {
		return 0, nil, false, f.trustErr
	}
	if !f.trustOK {
		return 0, nil, false, nil
	}
	return f.trustVer, bytes.Clone(f.trustEnv), true, nil
}

func (f *fakeApprovals) LoadApproval(context.Context, string) (string, string, string, string, bool, error) {
	f.loadN++
	if f.loadErr != nil {
		return "", "", "", "", false, f.loadErr
	}
	if !f.loadOK {
		return "", "", "", "", false, nil
	}
	return f.loadID, f.loadReqDigest, f.loadKind, f.loadDigest, true, nil
}

func (f *fakeApprovals) Consume(ctx context.Context, requestID string, leaf []byte, appendFn func(context.Context) (uint64, error)) error {
	f.consumeN++
	f.consumedID = requestID
	f.leaf = bytes.Clone(leaf)
	if f.consumeErr != nil {
		return f.consumeErr
	}
	return f.log(ctx, leaf, appendFn)
}

func (f *fakeApprovals) ProjectForApprovalRequest(context.Context, string) (string, bool, error) {
	return "", false, nil
}

func (f *fakeApprovals) ProjectForApproval(context.Context, string) (string, bool, error) {
	return "", false, nil
}

func TestPendingStatementIsNotAStored500(t *testing.T) {
	rec := httptest.NewRecorder()
	writeApprovalErr(rec, store.ErrStatementPending)
	if rec.Code != http.StatusServiceUnavailable || !bytes.Contains(rec.Body.Bytes(), []byte("statement pending")) {
		t.Fatalf("statement %d %s", rec.Code, rec.Body.Bytes())
	}
	rec = httptest.NewRecorder()
	writeApprovalErr(rec, store.ErrRevocationPending)
	if rec.Code != http.StatusConflict || !bytes.Contains(rec.Body.Bytes(), []byte("revocation pending")) {
		t.Fatalf("revocation %d %s", rec.Code, rec.Body.Bytes())
	}
}
