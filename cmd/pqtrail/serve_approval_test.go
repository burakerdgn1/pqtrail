package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/httpapi"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
	"pqtrail/internal/witness"
)

// TestApprovalConsumeOnce is the F4-8 consume path: one of fifty parallel
// consumes is accepted, a witness that is down is rejected, and rebuild from
// the log keeps the request consumed. Docker must be present; a missing
// daemon fails the test.
func TestApprovalConsumeOnce(t *testing.T) {
	ctx := context.Background()
	app := appDatabase(t, ctx)
	st, err := store.Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}

	issuer, tlsClient, tokenFor := approvalIssuer(t)
	logDir := t.TempDir()
	logKeys := filepath.Join(t.TempDir(), "log-keys")
	if err := evidence.GenerateKeys(logKeys); err != nil {
		t.Fatal(err)
	}
	vkeyPath, witnessURL, stopWitness := startConsumeWitness(t, logKeys)
	keys, err := scanKeys(
		filepath.Join(logKeys, evidence.Ed25519PubFile),
		filepath.Join(logKeys, evidence.MLDSA65PubFile),
		filepath.Join(logKeys, evidence.CheckpointVKey),
		"",
		[]string{vkeyPath},
	)
	if err != nil {
		t.Fatal(err)
	}
	slog, err := openServeLog(ctx, logDir, logKeys, witnessURL, keys, st)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = slog.Close(shut)
	})

	ada := newApprover(t, "ada")
	bela := newApprover(t, "bela")
	cyd := newApprover(t, "cyd")
	var warned strings.Builder
	if err := slog.keepAtStart(ctx, &warned); err != nil || warned.Len() != 0 || len(keptCheckpoints(t, logDir, logKeys, vkeyPath)) != 0 {
		t.Fatalf("start without a trust document: %v %q", err, warned.String())
	}
	payload, signed := buildConsumeTrust(t, issuer, logKeys, vkeyPath, ada, bela, cyd)
	root := trust.Digest(payload)
	params := evidence.DigestOf([]byte("params-v1"))
	if signedEnv, err := slog.SignConsumption(root, params, root); err != nil || len(signedEnv) == 0 {
		t.Fatalf("sign consumption: %v", err)
	}
	if ver, err := st.PutTrust(ctx, root, signed); err != nil || ver != 1 {
		t.Fatalf("PutTrust version %d: %v", ver, err)
	}
	if _, err := slog.WitnessTime(ctx); err != nil {
		t.Fatalf("witness time: %v", err)
	}

	conn, err := pgx.Connect(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	bindRole(t, ctx, conn, issuer, "ada", "approver", "executor")
	bindRole(t, ctx, conn, issuer, "bela", "requester")
	bindRole(t, ctx, conn, issuer, "bob", "approver")
	bindRole(t, ctx, conn, issuer, "admin", "admin")

	api := approvalAPI(t, st, issuer, tlsClient, keys, slog)
	issued, expires := approvalWindow()
	req1 := signedRequest(t, bela, issuer, root, params, "edge-1", issued, expires)
	req2 := signedRequest(t, bela, issuer, root, params, "edge-2", issued, expires)
	id1 := postRequest(t, api, tokenFor("bela"), "req-1", "proj", req1)
	approval1 := signedApproval(t, ada, issuer, root, req1)

	status, body := mustPost(t, api+"/v1/approval-requests/"+id1+"/approvals", tokenFor("admin"), "admin-1", approvalJSON(t, approval1))
	if status != http.StatusForbidden {
		t.Fatalf("admin approval: %d %s", status, body)
	}
	status, body = mustPost(t, api+"/v1/approval-requests/"+id1+"/approvals", tokenFor("bob"), "bob-1", approvalJSON(t, approval1))
	if status != http.StatusForbidden || approvalProblem(body) != "approver identity mismatch" {
		t.Fatalf("mismatched approver: %d %s", status, body)
	}
	status, body = mustPost(t, api+"/v1/approval-requests/"+id1+"/approvals", tokenFor("ada"), "ada-1", approvalJSON(t, approval1))
	if status != http.StatusAccepted {
		t.Fatalf("approval: %d %s", status, body)
	}
	approvalID := acceptedID(t, body)

	id2 := postRequest(t, api, tokenFor("bela"), "req-2", "proj", req2)
	approval2 := signedApproval(t, ada, issuer, root, req2)
	status, body = mustPost(t, api+"/v1/approval-requests/"+id2+"/approvals", tokenFor("ada"), "ada-2", approvalJSON(t, approval2))
	if status != http.StatusAccepted {
		t.Fatalf("second approval: %d %s", status, body)
	}
	approvalID2 := acceptedID(t, body)

	consumeJSON := approvalConsumeJSON(t, params)
	codes, bodies := parallelConsume(t, api, tokenFor("ada"), approvalID, consumeJSON)
	accepted, conflict := 0, 0
	for i, code := range codes {
		switch code {
		case http.StatusAccepted:
			accepted++
		case http.StatusConflict:
			conflict++
		default:
			t.Errorf("consume %d: %d %s", i, code, bodies[i])
		}
	}
	if accepted != 1 || conflict != 49 {
		t.Fatalf("parallel consume accepted=%d conflict=%d", accepted, conflict)
	}

	entries, err := logEntries(ctx, logDir)
	if err != nil {
		t.Fatal(err)
	}
	var cons []store.Entry
	for _, e := range entries {
		if e.Kind == store.KindConsumption {
			cons = append(cons, e)
		}
	}
	if len(cons) == 0 {
		t.Fatal("log has no consumption entry")
	}
	// The witness cosigned the log once after each entry; the last one, of the
	// full size, is the consumption's.
	kept := keptCheckpoints(t, logDir, logKeys, vkeyPath)
	if len(kept) != len(entries) {
		t.Fatalf("kept %d checkpoints, want one for each of %d entries", len(kept), len(entries))
	}
	for i, cp := range kept {
		if cp.Size != uint64(i)+1 { // #nosec G115 -- a small index.
			t.Fatalf("kept checkpoint %d has size %d, want %d", i, cp.Size, i+1)
		}
	}
	if _, err := st.Rebuild(ctx, cons); err != nil {
		t.Fatal(err)
	}
	status, body = mustPost(t, api+"/v1/approvals/"+approvalID+"/consume", tokenFor("ada"), "consume-again", consumeJSON)
	if status != http.StatusConflict || approvalProblem(body) != "approval already consumed" {
		t.Fatalf("consume after rebuild: %d %s", status, body)
	}

	stopWitness()
	if err := slog.keepAtStart(ctx, &warned); err != nil || !strings.Contains(warned.String(), "the log was not cosigned") {
		t.Fatalf("start with the witness down: %v %q", err, warned.String())
	}
	status, body = mustPost(t, api+"/v1/approvals/"+approvalID2+"/consume", tokenFor("ada"), "consume-down", consumeJSON)
	if status != http.StatusServiceUnavailable || approvalProblem(body) != "witness unreachable" {
		t.Fatalf("witness down: %d %s", status, body)
	}
}

func keptCheckpoints(t *testing.T, logDir, logKeys, vkeyPath string) []*evidence.Checkpoint {
	t.Helper()
	v, err := evidence.LoadVerifier(logKeys)
	if err != nil {
		t.Fatal(err)
	}
	if v, err = v.WithWitness(strings.TrimSpace(string(mustRead(t, vkeyPath)))); err != nil {
		t.Fatal(err)
	}
	kept, err := evidence.WitnessedCheckpoints(logDir, v)
	if err != nil {
		t.Fatal(err)
	}
	return kept
}

func startConsumeWitness(t *testing.T, logKeys string) (vkeyPath, witnessURL string, stop func()) {
	t.Helper()
	wdir := t.TempDir()
	if err := witness.GenerateKeys(wdir, "witness.example/w1"); err != nil {
		t.Fatal(err)
	}
	vkeyPath = filepath.Join(wdir, witness.VKeyFile)
	logVer, err := evidence.LoadVerifier(logKeys)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := witness.NewServer(witness.Config{
		Key: mustWitnessKey(t, wdir), Logs: []*evidence.Verifier{logVer},
		StatePath: filepath.Join(wdir, "state.json"), Init: true,
		Now: time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	hs := httptest.NewServer(ws.Handler())
	var once sync.Once
	stop = func() { once.Do(hs.Close) }
	t.Cleanup(stop)
	return vkeyPath, hs.URL, stop
}

func mustWitnessKey(t *testing.T, dir string) *witness.Key {
	t.Helper()
	key, err := witness.LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

type approverKey struct {
	signer           *trust.Signer
	id, subject, sev string
}

func newApprover(t *testing.T, id string) approverKey {
	t.Helper()
	dir := filepath.Join(t.TempDir(), id)
	if err := trust.GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	s, err := trust.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	sev := "high"
	if id == "ada" || id == "bela" {
		sev = "critical"
	}
	return approverKey{signer: s, id: id, subject: id, sev: sev}
}

func buildConsumeTrust(t *testing.T, issuer, logKeys, vkeyPath string, people ...approverKey) (payload, signed []byte) {
	t.Helper()
	cp, err := os.ReadFile(filepath.Join(logKeys, evidence.CheckpointVKey)) // #nosec G304 -- key dir from t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	wv, err := os.ReadFile(vkeyPath) // #nosec G304 -- witness dir from t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	var sources []trust.TimeSource // one per line of the file
	for _, vkey := range strings.Fields(string(wv)) {
		sources = append(sources, trust.TimeSource{Type: "cosignature/v1", VKey: vkey})
	}
	approvers := make([]trust.Approver, len(people))
	for i, p := range people {
		approvers[i] = p.signer.Approver(p.id, issuer, p.subject, p.sev)
	}
	payload, err = trust.Init(trust.Document{
		Log:         trust.Log{Origin: evidence.DefaultOrigin, VKeys: []string{strings.TrimSpace(string(cp))}},
		TimeSources: sources,
		Approvers:   approvers,
		Policy:      trust.Policy{CriticalApprovers: 2, MaxDays: 90},
	})
	if err != nil {
		t.Fatal(err)
	}
	signed = payload
	for _, p := range people {
		signed, err = trust.Sign(signed, p.signer)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := trust.VerifyChain([][]byte{signed}, trust.Digest(payload)); err != nil {
		t.Fatal(err)
	}
	return payload, signed
}

func approvalWindow() (issued, expires string) {
	now := time.Now().UTC()
	return now.Format("2006-01-02"), now.AddDate(0, 0, 30).Format("2006-01-02")
}

func signedRequest(t *testing.T, who approverKey, issuer, trustDigest, params, target, issued, expires string) []byte {
	t.Helper()
	st, err := approval.NewRequest(approval.Request{
		Kind: approval.KindAction, Severity: "low", Issued: issued, Expires: expires,
		Reason: "rotate the edge certificate", TrustDigest: trustDigest,
		Requester: approval.Identity{ID: who.id, Issuer: issuer, Subject: who.subject},
		Action:    &approval.Action{Type: "rotate-tls", ParametersDigest: params, Target: target},
	})
	if err != nil {
		t.Fatal(err)
	}
	return marshalSigned(t, who.signer, st)
}

func signedApproval(t *testing.T, who approverKey, issuer, trustDigest string, request []byte) []byte {
	t.Helper()
	env, err := evidence.ParseEnvelope(request)
	if err != nil {
		t.Fatal(err)
	}
	st, err := approval.NewApproval(approval.Approval{
		RequestDigest: evidence.DigestOf(env.Payload),
		TrustDigest:   trustDigest,
		Approver:      approval.Identity{ID: who.id, Issuer: issuer, Subject: who.subject},
	})
	if err != nil {
		t.Fatal(err)
	}
	return marshalSigned(t, who.signer, st)
}

func marshalSigned(t *testing.T, signer *trust.Signer, st *evidence.Statement) []byte {
	t.Helper()
	env, err := approval.SignStatement(signer, st)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func approvalJSON(t *testing.T, envelope []byte) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"envelope": string(envelope)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func approvalConsumeJSON(t *testing.T, params string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]string{"parametersDigest": params})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func postRequest(t *testing.T, api, token, key, project string, envelope []byte) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"projectID": project,
		"kind":      "action",
		"reason":    "rotate the edge certificate",
		"envelope":  string(envelope),
	})
	if err != nil {
		t.Fatal(err)
	}
	status, resp := mustPost(t, api+"/v1/approval-requests", token, key, body)
	if status != http.StatusAccepted {
		t.Fatalf("approval request: %d %s", status, resp)
	}
	return acceptedID(t, resp)
}

func approvalAPI(t *testing.T, st *store.Store, issuer string, tlsClient *http.Client, keys httpapi.ScanKeys, slog *serveLog) string {
	t.Helper()
	backed := postgresInventory{Store: st}
	cfg := httpapi.Config{
		Issuer: issuer, Audience: "pqtrail", Now: time.Now, HTTPClient: tlsClient,
		Directory: backed, Resources: backed, Inventory: backed,
		Approvals: st, Keys: keys,
	}
	slog.configure(&cfg, t.Output())
	srv, err := httpapi.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return hs.URL
}

func bindRole(t *testing.T, ctx context.Context, conn *pgx.Conn, issuer, subject string, roles ...string) {
	t.Helper()
	if _, err := conn.Exec(ctx, `INSERT INTO principals (id, issuer, subject) VALUES ($1, $2, $3)`, subject, issuer, subject); err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		id := subject + "-" + role
		if _, err := conn.Exec(ctx, `INSERT INTO role_bindings (id, principal_id, project_id, role_name) VALUES ($1, $2, 'proj', $3)`, id, subject, role); err != nil {
			t.Fatal(err)
		}
	}
}

func parallelConsume(t *testing.T, api, token, approvalID string, body []byte) ([]int, []string) {
	t.Helper()
	const n = 50
	codes := make([]int, n)
	bodies := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], bodies[i], errs[i] = postJSON(api+"/v1/approvals/"+approvalID+"/consume", token, "c-"+itoa(i), body)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("consume %d: %v", i, err)
		}
	}
	return codes, bodies
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [4]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func mustPost(t *testing.T, url, token, key string, body []byte) (int, string) {
	t.Helper()
	status, resp, err := postJSON(url, token, key, body)
	if err != nil {
		t.Fatal(err)
	}
	return status, resp
}

func postJSON(url, token, key string, body []byte) (int, string, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return 0, "", err
	}
	return resp.StatusCode, buf.String(), nil
}

func acceptedID(t *testing.T, body string) string {
	t.Helper()
	var acc struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &acc); err != nil || acc.ID == "" {
		t.Fatalf("accepted id: %v %s", err, body)
	}
	return acc.ID
}

func approvalProblem(body string) string {
	var p struct {
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal([]byte(body), &p)
	return p.Detail
}

func approvalIssuer(t *testing.T) (issuer string, client *http.Client, tokenFor func(subject string) string) {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var iss *httptest.Server
	iss = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": iss.URL, "jwks_uri": iss.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{uploadJWK(&rsaKey.PublicKey)}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(iss.Close)
	return iss.URL, iss.Client(), func(subject string) string {
		return approvalToken(t, rsaKey, iss.URL, subject)
	}
}

func approvalToken(t *testing.T, key *rsa.PrivateKey, issuer, subject string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(
		`{"iss":"` + issuer + `","sub":"` + subject + `","aud":"pqtrail","exp":4102444800}`,
	))
	sum := sha256.Sum256([]byte(header + "." + payload))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}
