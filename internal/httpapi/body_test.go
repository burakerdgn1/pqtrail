package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"pqtrail/internal/rbac"
)

// rawObject writes members in order. Keys are JSON string bodies and values
// are raw JSON, so a test can repeat a key or spell it with escapes.
func rawObject(members ...[2]string) []byte {
	parts := make([]string, len(members))
	for i, m := range members {
		parts[i] = `"` + m[0] + `":` + m[1]
	}
	return []byte("{" + strings.Join(parts, ",") + "}")
}

func quote(t *testing.T, s string) string {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// ada is a requester in project p only. No spelling of the body may store a
// request in q, or store one at all when the project is ambiguous.
func TestApprovalRequestBodyIsUnambiguous(t *testing.T) {
	fix := newTrustFix(t)
	h := newApprovalHarness(t, fix)
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
	env := quote(t, string(fix.requestEnvelope(t, "")))
	rest := [][2]string{{"kind", `"action"`}, {"reason", `"because"`}, {"envelope", env}}

	cases := []struct {
		name    string
		members [][2]string
	}{
		{"other case after", [][2]string{{"projectID", `"p"`}, {"projectid", `"q"`}}},
		{"other case before", [][2]string{{"projectid", `"q"`}, {"projectID", `"p"`}}},
		{"other case, same value", [][2]string{{"projectID", `"p"`}, {"PROJECTID", `"p"`}}},
		{"only other case", [][2]string{{"projectId", `"p"`}}},
		{"same key twice, denied last", [][2]string{{"projectID", `"p"`}, {"projectID", `"q"`}}},
		{"same key twice, allowed last", [][2]string{{"projectID", `"q"`}, {"projectID", `"p"`}}},
		{"same key twice, same value", [][2]string{{"projectID", `"p"`}, {"projectID", `"p"`}}},
		{"escaped duplicate", [][2]string{{"projectID", `"q"`}, {`project\u0049D`, `"p"`}}},
		{"escaped duplicate first", [][2]string{{`project\u0049D`, `"q"`}, {"projectID", `"p"`}}},
		{"escaped other case", [][2]string{{"projectID", `"p"`}, {`project\u0069d`, `"q"`}}},
		{"null duplicate", [][2]string{{"projectID", `"p"`}, {"projectID", `null`}}},
		{"value is an object", [][2]string{{"projectID", `{"projectID":"p"}`}}},
		{"value is an array", [][2]string{{"projectID", `["p"]`}}},
		{"value is null", [][2]string{{"projectID", `null`}}},
		{"only nested", [][2]string{{"meta", `{"projectID":"p"}`}}},
		{"nested beside the real one", [][2]string{{"projectID", `"p"`}, {"meta", `{"projectID":"q"}`}}},
		{"duplicate of another member", [][2]string{{"projectID", `"p"`}, {"reason", `"other"`}}},
		// encoding/json v1 also folds U+212A to k and U+017F to s.
		{"kelvin sign", [][2]string{{"projectID", `"p"`}, {"\u212Aind", `"action"`}}},
		{"escaped long s", [][2]string{{"projectID", `"p"`}, {`rea\u017Fon`, `"other"`}}},
		{"invalid utf-8 value", [][2]string{{"projectID", "\"p\xff\""}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.store.reset()
			h.useTrust(fix)
			h.appended = nil
			body := rawObject(append(append([][2]string{}, tc.members...), rest...)...)
			status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "k-"+tc.name, body)
			if status != http.StatusBadRequest {
				t.Errorf("status %d body %s", status, resp)
			}
			if h.store.putReqN != 0 || len(h.appended) != 0 {
				t.Errorf("stored in project %q, appends %d", h.store.projectID, len(h.appended))
			}
		})
	}

	t.Run("trailing value", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		good := rawObject(append([][2]string{{"projectID", `"p"`}}, rest...)...)
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "k-trailing", append(good, `{"projectID":"q"}`...))
		if status != http.StatusBadRequest || h.store.putReqN != 0 {
			t.Errorf("status %d calls %d body %s", status, h.store.putReqN, resp)
		}
	})

	// One escaped spelling is the same JSON name, so it is not ambiguous.
	t.Run("escaped key alone", func(t *testing.T) {
		h.store.reset()
		h.useTrust(fix)
		body := rawObject(append([][2]string{{`project\u0049D`, `"p"`}}, rest...)...)
		status, resp := h.do(http.MethodPost, "/v1/approval-requests", "ada", "k-escaped-alone", body)
		if status != http.StatusAccepted || h.store.projectID != "p" {
			t.Errorf("status %d project %q body %s", status, h.store.projectID, resp)
		}
	})
}

// A refused body does not take the idempotency key, and the key still binds
// the exact bytes of the accepted body.
func TestAmbiguousBodyLeavesIdempotencyKey(t *testing.T) {
	fix := newTrustFix(t)
	h := newApprovalHarness(t, fix)
	h.useTrust(fix)
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleRequester}})
	rest := [][2]string{{"kind", `"action"`}, {"reason", `"because"`}, {"envelope", quote(t, string(fix.requestEnvelope(t, "")))}}
	bad := rawObject(append([][2]string{{"projectID", `"p"`}, {"projectid", `"q"`}}, rest...)...)
	good := rawObject(append([][2]string{{"projectID", `"p"`}}, rest...)...)
	respelled := rawObject(append([][2]string{{`project\u0049D`, `"p"`}}, rest...)...)
	const path = "/v1/approval-requests"

	if status, resp := h.do(http.MethodPost, path, "ada", "same", bad); status != http.StatusBadRequest {
		t.Fatalf("ambiguous %d %s", status, resp)
	}
	status, first := h.do(http.MethodPost, path, "ada", "same", good)
	if status != http.StatusAccepted || h.store.putReqN != 1 {
		t.Fatalf("corrected body %d %s", status, first)
	}
	if status, again := h.do(http.MethodPost, path, "ada", "same", good); status != http.StatusAccepted || string(again) != string(first) || h.store.putReqN != 1 {
		t.Fatalf("replay %d %s calls %d", status, again, h.store.putReqN)
	}
	if status, resp := h.do(http.MethodPost, path, "ada", "same", respelled); status != http.StatusConflict || h.store.putReqN != 1 {
		t.Fatalf("other bytes under the key %d %s", status, resp)
	}
	if status, resp := h.do(http.MethodPost, path, "ada", "same", bad); status != http.StatusBadRequest || h.store.putReqN != 1 {
		t.Fatalf("ambiguous body under a used key %d %s", status, resp)
	}
}

// Every other route that reads a JSON body uses the same decoder.
func TestOtherBodiesAreUnambiguous(t *testing.T) {
	fix := newTrustFix(t)
	h := newApprovalHarness(t, fix)
	h.res.requests["req-1"] = "p"
	h.res.approvals["ap-1"] = "p"
	inv := newHarness(t)
	fake := &fakeInventory{}
	inv.useInventory(fake)
	inv.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAdmin}, {ProjectID: "p", Role: rbac.RoleScanner}})

	routes := []struct {
		name, path, key, folded string
		role                    rbac.Role
		value                   string
		inventory               bool
	}{
		{name: "approval", path: "/v1/approval-requests/req-1/approvals", key: "envelope", folded: "Envelope", role: rbac.RoleApprover, value: string(fix.humanEnvelope(t, false))},
		{name: "revocation", path: "/v1/approvals/ap-1/revocations", key: "envelope", folded: "ENVELOPE", role: rbac.RoleApprover, value: string(fix.humanEnvelope(t, true))},
		{name: "trust", path: "/v1/trust", key: "envelope", folded: "envelopE", role: rbac.RoleApprover, value: string(fix.envelope)},
		{name: "consume", path: "/v1/approvals/ap-1/consume", key: "parametersDigest", folded: `parameter\u017FDigest`, role: rbac.RoleExecutor, value: fix.params},
		{name: "project", path: "/v1/projects", key: "name", folded: "Name", value: "demo", inventory: true},
		{name: "scan", path: "/v1/projects/p/scans", key: "evidencePackage", folded: "evidencePac\u212Aage", value: "{}", inventory: true},
	}
	for _, r := range routes {
		value := quote(t, r.value)
		bodies := map[string][]byte{
			"same key twice":   rawObject([2]string{r.key, `"x"`}, [2]string{r.key, value}),
			"other case after": rawObject([2]string{r.key, `"x"`}, [2]string{r.folded, value}),
			"only other case":  rawObject([2]string{r.folded, value}),
			"escaped twice":    rawObject([2]string{r.key, `"x"`}, [2]string{`\u00` + hexByte(r.key[0]) + r.key[1:], value}),
			"value is nested":  rawObject([2]string{r.key, `{"` + r.key + `":` + value + `}`}),
		}
		for name, body := range bodies {
			t.Run(r.name+"/"+name, func(t *testing.T) {
				key := r.name + "-" + name
				if r.inventory {
					fake.names, fake.scans = nil, nil
					status, _, resp := inv.do(http.MethodPost, r.path, "ada", key, body)
					if status != http.StatusBadRequest || len(fake.names) != 0 || len(fake.scans) != 0 {
						t.Errorf("status %d projects %d scans %d body %s", status, len(fake.names), len(fake.scans), resp)
					}
					return
				}
				h.armConsume(fix)
				h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: r.role}})
				status, resp := h.do(http.MethodPost, r.path, "ada", key, body)
				writes := h.store.putApprN + h.store.putRevN + h.store.putTrustN + h.store.consumeN
				if status != http.StatusBadRequest || writes != 0 || len(h.signed) != 0 {
					t.Errorf("status %d writes %d signs %d body %s", status, writes, len(h.signed), resp)
				}
			})
		}
	}
}

func hexByte(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&15]})
}
