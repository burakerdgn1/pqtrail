package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/transparency-dev/tessera/api/layout"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/httpapi"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
)

// TestF4CloseDemo is the F4 closing path: a real witnessed scan is uploaded,
// a risk acceptance is requested and approved twice, the report contains
// "kabul edildi", an action approval is consumed once and rejected the second
// time, the acceptance is revoked, and both bundles verify with --reevaluate.
// PQTRAIL_F4_DEMO, when set, receives the public artefacts of that run.
func TestF4CloseDemo(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	useRealScanner(t)
	if err := os.WriteFile(filepath.Join(e.repo, "src", "hash.js"), []byte("const crypto = require('crypto');\ncrypto.createHash('md5');\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.repo, "server.crt"), testCertPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}

	vkeyPath, witnessURL := startWitnessAt(t, e, func() time.Time { return time.Now().UTC() })
	issuer, tlsClient, tokenFor := approvalIssuer(t)
	ada, adaDir := demoApprover(t, e.root, "ada")
	bela, belaDir := demoApprover(t, e.root, "bela")
	cem, cemDir := demoApprover(t, e.root, "cem")
	payload, signed := buildConsumeTrust(t, issuer, e.keys, vkeyPath, ada, bela, cem)
	root := trust.Digest(payload)
	trustFile := filepath.Join(e.root, "trust.json")
	if err := os.WriteFile(trustFile, signed, 0o600); err != nil {
		t.Fatal(err)
	}

	app := appDatabase(t, ctx)
	st, err := store.Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	const project = "proj"
	if err := st.CreateProject(ctx, project, "F4 uçtan uca"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.PutTrust(ctx, root, signed); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	bindRole(t, ctx, conn, issuer, "ada", "scanner", "requester", "approver", "executor")
	bindRole(t, ctx, conn, issuer, "bela", "approver")
	bindRole(t, ctx, conn, issuer, "cem", "approver")

	// A scan package has no decision chain, so the upload rejects a trust root.
	// Approvals use the trust row written above.
	keys, err := scanKeys(
		filepath.Join(e.keys, evidence.Ed25519PubFile),
		filepath.Join(e.keys, evidence.MLDSA65PubFile),
		filepath.Join(e.keys, evidence.CheckpointVKey),
		"", []string{vkeyPath},
	)
	if err != nil {
		t.Fatal(err)
	}
	gate := &demoLog{logDir: e.log, logKeys: e.keys, witnessURL: witnessURL, keys: keys, st: st}
	signer, err := evidence.LoadSigner(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	gate.signer = signer

	scanExit := func(want int, extra ...string) (string, string) {
		t.Helper()
		args := append([]string{"scan", e.repo, "--policy", "tr-02102-1@2026-01", "--keyfiles",
			"--log", e.log, "--out", e.out, "--keys", e.keys, "--date", "2026-12-15",
			"--policy-root", e.policyRoot, "--witness-url", witnessURL, "--witness", vkeyPath}, extra...)
		code, out, errs := e.run(args...)
		if code != want {
			t.Fatalf("scan: exit %d, want %d: %s", code, want, errs)
		}
		return out, errs
	}
	scan := func(extra ...string) string {
		t.Helper()
		out, _ := scanExit(0, extra...)
		return out
	}

	first := scan()
	digest := resultLine(t, first)
	fp := md5Fingerprint(t, e)
	logVer, err := evidence.LoadVerifier(e.keys)
	if err != nil {
		t.Fatal(err)
	}
	uploaded := witnessedPackage(t, e.log, e.bundlePath(), logVer, strings.TrimSpace(string(mustRead(t, vkeyPath))))
	api := demoAPI(t, st, issuer, tlsClient, keys, gate)
	status, body := postProjectScan(t, api, tokenFor("ada"), project, "scan-witnessed", uploaded)
	if status != http.StatusAccepted {
		_, ierr := st.IngestScan(ctx, store.IngestScan{
			ProjectID: project, Uploader: "ada", Package: uploaded,
			Ed25519PEM: keys.Ed25519PEM, MLDSA65PEM: keys.MLDSA65PEM,
			CheckpointVerifierKey: keys.CheckpointVerifierKey, Witnesses: keys.Witnesses,
			Now: time.Now().UTC(),
		})
		t.Fatalf("upload: %d %s ingest: %v", status, body, ierr)
	}

	expires := time.Now().UTC().AddDate(0, 0, 30).Format(time.DateOnly)
	reqPath := filepath.Join(e.root, "risk-request.json")
	belaPath := filepath.Join(e.root, "risk-bela.json")
	cemPath := filepath.Join(e.root, "risk-cem.json")
	reqID := postServer(t, e, tokenFor("ada"), append([]string{"request", "--project", project, "--out", reqPath,
		"--log", e.log, "--log-keys", e.keys, "--witness-url", witnessURL, "--witness", vkeyPath,
		"--kind", "risk-acceptance", "--severity", "critical", "--expires", expires,
		"--reason", "md5 remains in the demo fixture", "--fingerprint", fp},
		serverAuth(api, adaDir, trustFile, root)...))
	belaID := postServer(t, e, tokenFor("bela"), append([]string{"approve", "--request-id", reqID, "--request", reqPath, "--out", belaPath},
		serverAuth(api, belaDir, trustFile, root)...))
	postServer(t, e, tokenFor("cem"), append([]string{"approve", "--request-id", reqID, "--request", reqPath, "--out", cemPath},
		serverAuth(api, cemDir, trustFile, root)...))

	accepted := scan("--decision", reqPath, "--decision", belaPath, "--decision", cemPath, "--trust", trustFile, "--trust-root", root)
	if resultLine(t, accepted) != digest {
		t.Fatalf("evaluation changed after acceptance: %s", resultLine(t, accepted))
	}
	report := readReport(t, e)
	if !strings.Contains(report, acceptedStatus) {
		t.Fatalf("report missing %q:\n%s", acceptedStatus, report)
	}
	acceptedBundle := filepath.Join(e.root, "accepted-bundle.json")
	acceptedReport := filepath.Join(e.root, "accepted-report.md")
	copyFile(t, e.bundlePath(), acceptedBundle)
	copyFile(t, filepath.Join(e.out, "report.md"), acceptedReport)
	copyFile(t, filepath.Join(e.out, "cbom.json"), filepath.Join(e.root, "accepted-cbom.json"))
	copyFile(t, filepath.Join(e.out, "evaluation.json"), filepath.Join(e.root, "accepted-evaluation.json"))

	params := evidence.DigestOf([]byte("f4-demo-rotate-server-cert"))
	actionPath := filepath.Join(e.root, "action-request.json")
	actionApproval := filepath.Join(e.root, "action-approval.json")
	actionID := postServer(t, e, tokenFor("ada"), append([]string{"request", "--project", project, "--out", actionPath,
		"--log", e.log, "--log-keys", e.keys, "--witness-url", witnessURL, "--witness", vkeyPath,
		"--kind", "action", "--severity", "low", "--expires", expires,
		"--reason", "rotate the demo certificate", "--action-type", "rotate-tls",
		"--parameters-digest", params, "--target", "server.crt"},
		serverAuth(api, adaDir, trustFile, root)...))
	approvalID := postServer(t, e, tokenFor("bela"), append([]string{"approve", "--request-id", actionID, "--request", actionPath, "--out", actionApproval},
		serverAuth(api, belaDir, trustFile, root)...))
	if approvalID == "" || belaID == "" {
		t.Fatal("empty approval id")
	}
	consume1, consume1Err := runConsume(t, e, api, tokenFor("ada"), approvalID, params)
	if consume1Err != "" {
		t.Fatalf("consume: %s", consume1Err)
	}
	_, consume2Err := runConsume(t, e, api, tokenFor("ada"), approvalID, params)
	if !strings.Contains(consume2Err, "409") || !strings.Contains(consume2Err, "already consumed") {
		t.Fatalf("second consume: %q", consume2Err)
	}
	if strings.Contains(consume1, tokenFor("ada")) || strings.Contains(consume2Err, tokenFor("ada")) {
		t.Fatal("consume output contains the token")
	}

	revokePath := filepath.Join(e.root, "revoke.json")
	postServer(t, e, tokenFor("ada"), append([]string{"revoke", "--approval-id", belaID, "--request", reqPath, "--out", revokePath},
		serverAuth(api, adaDir, trustFile, root)...))
	revoked, revokedErr := scanExit(1, "--decision", reqPath, "--decision", belaPath, "--decision", cemPath, "--decision", revokePath,
		"--trust", trustFile, "--trust-root", root)
	if resultLine(t, revoked) != digest {
		t.Fatalf("evaluation changed after revocation: %s", resultLine(t, revoked))
	}
	if !strings.Contains(revokedErr, "decision-validity (revoked)") {
		t.Fatalf("scan does not name the revoked decision: %s", revokedErr)
	}
	if strings.Contains(readReport(t, e), acceptedStatus) {
		t.Fatal("revoked finding still accepted")
	}

	code, vout, verrs := e.verify(acceptedBundle, "--reevaluate", "--witness", vkeyPath, "--trust-root", root, "--max-age", "1h")
	if code != 0 {
		t.Fatalf("verify accepted: %s\n%s", verrs, vout)
	}
	if !strings.Contains(vout, "OK report:") || !strings.Contains(vout, "decision entries are in the log") {
		t.Fatalf("verify accepted:\n%s", vout)
	}
	code, rvout, rverrs := e.verify(e.bundlePath(), "--reevaluate", "--witness", vkeyPath, "--trust-root", root, "--max-age", "1h")
	if code != 1 || !strings.Contains(rverrs, "decision-validity (revoked)") {
		t.Fatalf("verify revoked: exit %d, want 1: %s\n%s", code, rverrs, rvout)
	}
	if !strings.Contains(rvout, "OK report:") {
		t.Fatalf("verify revoked:\n%s", rvout)
	}

	pkg := decisionPackage(t, e.log, acceptedBundle, logVer, strings.TrimSpace(string(mustRead(t, vkeyPath))))
	if !packageAccepted(t, pkg, keys, root) {
		t.Fatal("evidence package did not verify")
	}

	dir := os.Getenv("PQTRAIL_F4_DEMO")
	if dir == "" {
		return
	}
	exportF4Demo(t, dir, exportInput{
		e: e, vkeyPath: vkeyPath, trustFile: trustFile, root: root,
		acceptedBundle: acceptedBundle, pkg: pkg,
		decisions: map[string]string{
			"risk-request.json": reqPath, "risk-bela.json": belaPath, "risk-cem.json": cemPath,
			"action-request.json": actionPath, "action-approval.json": actionApproval, "revoke.json": revokePath,
		},
		verifyAccepted: vout, verifyRevoked: rvout,
		consume: consume1 + "\n" + consume2Err,
		tokens:  []string{tokenFor("ada"), tokenFor("bela"), tokenFor("cem")},
	})
}

func useRealScanner(t *testing.T) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	scanner := filepath.Join(wd, "..", "..", "scanners", "jsts", "dist", "cli.js")
	if _, err := os.Stat(scanner); err != nil {
		t.Fatalf("js/ts scanner not built (%s); run make build-scanner", scanner)
	}
	t.Setenv("PQTRAIL_SCANNER_JSTS", scanner)
}

func demoApprover(t *testing.T, root, id string) (approverKey, string) {
	t.Helper()
	dir := filepath.Join(root, "approver-"+id)
	if err := trust.GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	s, err := trust.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	return approverKey{signer: s, id: id, subject: id, sev: "critical"}, dir
}

// demoLog opens the log only for the duration of one append or witness read.
// The CLI request closes its own opener before the POST, so the two do not overlap.
type demoLog struct {
	signer                      *evidence.Signer
	logDir, logKeys, witnessURL string
	keys                        httpapi.ScanKeys
	st                          *store.Store
	mu                          sync.Mutex
}

func (d *demoLog) SignConsumption(requestDigest, parametersDigest, trustDigest string) ([]byte, error) {
	useID, err := approval.NewUseID()
	if err != nil {
		return nil, err
	}
	st, err := approval.NewConsumption(approval.Consumption{
		RequestDigest: requestDigest, ParametersDigest: parametersDigest, TrustDigest: trustDigest, UseID: useID,
	})
	if err != nil {
		return nil, err
	}
	env, err := evidence.Sign(d.signer, st)
	if err != nil {
		return nil, err
	}
	return env.Marshal()
}

func (d *demoLog) AppendSigned(ctx context.Context, envelope []byte) (uint64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	slog, err := openServeLog(ctx, d.logDir, d.logKeys, d.witnessURL, d.keys, d.st)
	if err != nil {
		return 0, err
	}
	defer func() { _ = slog.Close(context.Background()) }()
	return slog.AppendSigned(ctx, envelope)
}

func (d *demoLog) WitnessTime(ctx context.Context) (time.Time, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	slog, err := openServeLog(ctx, d.logDir, d.logKeys, d.witnessURL, d.keys, d.st)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = slog.Close(context.Background()) }()
	return slog.WitnessTime(ctx)
}

func demoAPI(t *testing.T, st *store.Store, issuer string, tlsClient *http.Client, keys httpapi.ScanKeys, gate *demoLog) string {
	t.Helper()
	backed := postgresInventory{Store: st}
	srv, err := httpapi.New(httpapi.Config{
		Issuer: issuer, Audience: "pqtrail", Now: time.Now, HTTPClient: tlsClient,
		Directory: backed, Resources: backed, Inventory: backed,
		Approvals: st, Keys: keys,
		SignConsumption: gate.SignConsumption,
		AppendSigned:    gate.AppendSigned,
		WitnessTime:     gate.WitnessTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return hs.URL
}

func serverAuth(api, keys, trustFile, root string) []string {
	return []string{"--server", api, "--token", "TOKEN", "--keys", keys, "--trust", trustFile, "--trust-root", root}
}

func postServer(t *testing.T, e *env, token string, args []string) string {
	t.Helper()
	for i := range args {
		if args[i] == "--token" && i+1 < len(args) {
			args[i+1] = token
		}
	}
	code, out, errs := e.run(args...)
	if code != 0 {
		t.Fatalf("%s: %s", args[0], errs)
	}
	if strings.Contains(out, token) || strings.Contains(errs, token) || strings.Contains(errs, "operator's log key") {
		t.Fatalf("%s leaked token or appended locally: %q %q", args[0], out, errs)
	}
	id := strings.TrimSpace(out)
	if id == "" || strings.Contains(id, "\n") {
		t.Fatalf("%s stdout %q", args[0], out)
	}
	return id
}

func runConsume(t *testing.T, e *env, api, token, approvalID, params string) (string, string) {
	t.Helper()
	code, out, errs := e.run("consume", "--server", api, "--token", token, "--approval-id", approvalID, "--parameters-digest", params)
	if code == 0 {
		return out, ""
	}
	return out, errs
}

func postProjectScan(t *testing.T, api, token, project, key string, pkg []byte) (int, string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"evidencePackage": string(pkg)})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, api+"/v1/projects/"+project+"/scans", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(resp.Body, 1<<20)); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, buf.String()
}

func decisionPackage(t *testing.T, logDir, bundlePath string, v *evidence.Verifier, witnessVKey string) []byte {
	t.Helper()
	bundle := mustRead(t, bundlePath)
	trusted, err := v.WithWitness(witnessVKey)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string][]byte{}
	verified, err := verify.Verify(context.Background(), bundle, tileReader{root: logDir, seen: seen}, trusted)
	if err != nil {
		t.Fatal(err)
	}
	var cp []byte
	var tiles []verify.Tile
	for path, b := range seen {
		if path == layout.CheckpointPath {
			cp = b
			continue
		}
		tiles = append(tiles, verify.Tile{Path: path, Bytes: b})
	}
	decisions := make([][]byte, len(verified.Decisions))
	for i := range verified.Decisions {
		raw, err := verified.Decisions[i].Envelope.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		decisions[i] = raw
	}
	pkg, err := verify.BuildPackage(bundle, cp, tiles, verified.Trust, decisions)
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

func packageAccepted(t *testing.T, pkg []byte, keys httpapi.ScanKeys, root string) bool {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"package": string(pkg), "ed25519": keys.Ed25519PEM, "mldsa65": keys.MLDSA65PEM,
		"checkpoint": keys.CheckpointVerifierKey, "witnesses": keys.Witnesses,
		"trustRoot": root, "allowLegacy": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := verify.VerifyJSON(raw)
	var head struct {
		OK        bool   `json:"ok"`
		Time      string `json:"time"`
		Decisions int    `json:"decisions"`
	}
	if err := json.Unmarshal(out, &head); err != nil {
		t.Fatal(err)
	}
	return head.OK && head.Time != "" && head.Decisions >= 3
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- path is under t.TempDir or the demo export the test just wrote.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type exportInput struct {
	e                                      *env
	vkeyPath, trustFile, root              string
	acceptedBundle                         string
	pkg                                    []byte
	decisions                              map[string]string
	verifyAccepted, verifyRevoked, consume string
	tokens                                 []string
}

func exportF4Demo(t *testing.T, dir string, in exportInput) {
	t.Helper()
	write := func(name string, b []byte) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	copyInto := func(name, src string) {
		t.Helper()
		write(name, mustRead(t, src))
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	copyInto("trust.json", in.trustFile)
	write("trust-root", []byte(in.root+"\n"))
	copyInto("witness.vkey", in.vkeyPath)
	for _, name := range []string{evidence.Ed25519PubFile, evidence.MLDSA65PubFile, evidence.CheckpointVKey} {
		copyInto(filepath.Join("keys", name), filepath.Join(in.e.keys, name))
	}
	copyInto("out/bundle.json", in.acceptedBundle)
	copyInto("out/report.md", filepath.Join(in.e.root, "accepted-report.md"))
	copyInto("out/cbom.json", filepath.Join(in.e.root, "accepted-cbom.json"))
	copyInto("out/evaluation.json", filepath.Join(in.e.root, "accepted-evaluation.json"))
	copyInto("after-revoke/bundle.json", in.e.bundlePath())
	copyInto("after-revoke/report.md", filepath.Join(in.e.out, "report.md"))
	for name, src := range in.decisions {
		copyInto(filepath.Join("decisions", name), src)
	}
	write("verify-accepted.txt", []byte(in.verifyAccepted))
	write("verify-revoked.txt", []byte(in.verifyRevoked))
	write("consume.txt", []byte(in.consume))
	if err := copyPublicLog(in.e.log, filepath.Join(dir, "log")); err != nil {
		t.Fatal(err)
	}

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	wasmDir := filepath.Join(wd, "..", "..", "demo", "wasm-verify")
	writeWasm := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(wasmDir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeWasm("f4-package.json", in.pkg)
	writeWasm("f4-ed25519.pub", mustRead(t, filepath.Join(in.e.keys, evidence.Ed25519PubFile)))
	writeWasm("f4-mldsa65.pub", mustRead(t, filepath.Join(in.e.keys, evidence.MLDSA65PubFile)))
	writeWasm("f4-checkpoint.vkey", mustRead(t, filepath.Join(in.e.keys, evidence.CheckpointVKey)))
	writeWasm("f4-witness.vkey", mustRead(t, in.vkeyPath))
	writeWasm("f4-trust-root", []byte(in.root+"\n"))
	rejectPrivate(t, dir, in.tokens)
	rejectPrivate(t, wasmDir, in.tokens)
}

func copyPublicLog(from, to string) error {
	return filepath.WalkDir(from, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o750)
		}
		b, err := os.ReadFile(path) // #nosec G304 -- path is a tile under the test log.
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
}

func rejectPrivate(t *testing.T, root string, tokens []string) {
	t.Helper()
	banned := map[string]bool{"witness.key": true, "ed25519.key": true, "mldsa65.key": true, "checkpoint.key": true}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if banned[d.Name()] {
			t.Fatalf("private key copied: %s", path)
		}
		b, err := os.ReadFile(path) // #nosec G304 -- path is a file this test just exported.
		if err != nil {
			return err
		}
		text := string(b)
		if strings.Contains(text, "PRIVATE KEY") {
			t.Fatalf("private key material in %s", path)
		}
		for _, token := range tokens {
			if token != "" && strings.Contains(text, token) {
				t.Fatalf("token copied into %s", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
