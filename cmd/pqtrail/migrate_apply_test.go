package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
	"pqtrail/internal/witness"
)

type migrateTrustFixture struct {
	root        string
	requester   *trust.Signer
	approver    *trust.Signer
	approverDir string
	weakDir     string // an approver who may not revoke the medium request
	nextIndex   *uint64
}

var migrateTrustByApp sync.Map

func TestMigrateApplyUsesStoredConsumption(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(repo, "hash.js")
	if err := os.WriteFile(src, []byte("crypto.createHash('md5')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := filepath.Join(root, "findings.json")
	if err := os.WriteFile(findings, []byte(`[{"ruleId":"TR02102-1-MD5","assetName":"MD5","primitive":"hash","family":"MD5","locations":["hash.js"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out")
	if code, _, errs := runCLI(t, "migrate", "--repo", repo, "--out", out, "--findings", findings,
		"--playbooks", filepath.Join("..", "..", "playbooks"), "--client", "rules"); code != 0 {
		t.Fatalf("migrate: %s", errs)
	}
	patch, err := os.ReadFile(filepath.Join(out, "patch.diff"))
	if err != nil {
		t.Fatal(err)
	}
	app := appDatabase(t, ctx)
	wit := startApplyWitness(t, root)
	if code, _, _ := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--database-url", app, "--approval-id", "missing",
		"--log", wit.logDir, "--keys", wit.keys, "--witness", wit.vkey, "--witness-url", wit.url); code == 0 {
		t.Fatal("apply without a stored approval succeeded")
	}
	if code, _, _ := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--database-url", app, "--approval-id", "missing", "--evidence-time", "2026-02-15T12:00:00Z"); code == 0 {
		t.Fatal("apply accepted a caller-supplied evidence time")
	}
	resolved, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	wrongID := storeConsumedPatchApproval(t, ctx, app, patch, "other-repo", wit)
	if code, _, _ := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--database-url", app, "--approval-id", wrongID,
		"--log", wit.logDir, "--keys", wit.keys, "--witness", wit.vkey, "--witness-url", wit.url); code == 0 {
		t.Fatal("apply reused an approval bound to another target")
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "crypto.createHash('md5')\n" {
		t.Fatal("wrong-target apply changed the tree")
	}
	approvalID := storeConsumedPatchApproval(t, ctx, app, patch, resolved, wit)
	if code, _, errs := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--database-url", app, "--approval-id", approvalID,
		"--log", wit.logDir, "--keys", wit.keys, "--witness", wit.vkey, "--witness-url", wit.url); code != 0 {
		t.Fatalf("stored consume apply: %s", errs)
	}
	got, err = os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) == "crypto.createHash('md5')\n" {
		t.Fatal("consumed apply left MD5 in place")
	}
	if err := os.WriteFile(src, []byte("crypto.createHash('md5')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--database-url", app, "--approval-id", approvalID,
		"--log", wit.logDir, "--keys", wit.keys, "--witness", wit.vkey, "--witness-url", wit.url); code == 0 {
		t.Fatal("rolled-back tree reused the same consumed approval")
	}
	got, err = os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "crypto.createHash('md5')\n" {
		t.Fatal("refused reuse still changed the rolled-back tree")
	}
}

func TestMigrateApplyRejectsExpiredWitnessTime(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(repo, "hash.js")
	if err := os.WriteFile(src, []byte("crypto.createHash('md5')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := filepath.Join(root, "findings.json")
	if err := os.WriteFile(findings, []byte(`[{"ruleId":"TR02102-1-MD5","assetName":"MD5","primitive":"hash","family":"MD5","locations":["hash.js"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out")
	if code, _, errs := runCLI(t, "migrate", "--repo", repo, "--out", out, "--findings", findings,
		"--playbooks", filepath.Join("..", "..", "playbooks"), "--client", "rules"); code != 0 {
		t.Fatalf("migrate: %s", errs)
	}
	patch, err := os.ReadFile(filepath.Join(out, "patch.diff"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	app := appDatabase(t, ctx)
	wit := startApplyWitness(t, root)
	approvalID := storeConsumedPatchApprovalUntil(t, ctx, app, patch, resolved, "2026-12-10", wit)
	if code, _, _ := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--database-url", app, "--approval-id", approvalID,
		"--log", wit.logDir, "--keys", wit.keys, "--witness", wit.vkey, "--witness-url", wit.url); code == 0 {
		t.Fatal("apply wrote after the approval expired at witness time")
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "crypto.createHash('md5')\n" {
		t.Fatal("expired apply changed the tree")
	}
}

type applyWitness struct {
	logDir, keys, vkey, url string
	// clock is how far the witness clock is off, a time.Duration.
	clock *atomic.Int64
	// second is another witness that the trust file lists, if any.
	second *applyWitness
	// unstamped: the server got no cosignature after the consumption, so the
	// witness has not seen the log yet.
	unstamped bool
}

func startApplyWitness(t *testing.T, root string) applyWitness {
	t.Helper()
	keys := filepath.Join(root, "log-keys")
	logDir := filepath.Join(root, "log")
	if code, _, errs := runCLI(t, "keygen", "--keys", keys); code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	signer, err := evidence.LoadSigner(keys)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := evidence.OpenLog(t.Context(), logDir, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := lg.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	wdir := filepath.Join(root, "witness")
	if code, _, errs := runCLI(t, "witness", "keygen", "--dir", wdir, "--name", "witness.example/w1"); code != 0 {
		t.Fatalf("witness keygen: %s", errs)
	}
	vkeyPath := filepath.Join(wdir, witness.VKeyFile)
	key, err := witness.LoadKey(wdir)
	if err != nil {
		t.Fatal(err)
	}
	logVer, err := evidence.LoadVerifier(keys)
	if err != nil {
		t.Fatal(err)
	}
	clock := new(atomic.Int64)
	srv, err := witness.NewServer(witness.Config{
		Key: key, Logs: []*evidence.Verifier{logVer},
		StatePath: filepath.Join(wdir, "state.json"), Init: true,
		Now: func() time.Time { return time.Now().Add(time.Duration(clock.Load())) },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return applyWitness{logDir: logDir, keys: keys, vkey: vkeyPath, url: hs.URL, clock: clock}
}

func startApplyWitnessOnLog(t *testing.T, root, keys, logDir string) applyWitness {
	t.Helper()
	wit := startWitnessForLog(t, root, keys, "witness.example/w1")
	wit.logDir = logDir
	return wit
}

func startWitnessForLog(t *testing.T, root, keys, name string) applyWitness {
	t.Helper()
	wdir := filepath.Join(root, "witness")
	if code, _, errs := runCLI(t, "witness", "keygen", "--dir", wdir, "--name", name); code != 0 {
		t.Fatalf("witness keygen: %s", errs)
	}
	vkeyPath := filepath.Join(wdir, witness.VKeyFile)
	key, err := witness.LoadKey(wdir)
	if err != nil {
		t.Fatal(err)
	}
	logVer, err := evidence.LoadVerifier(keys)
	if err != nil {
		t.Fatal(err)
	}
	clock := new(atomic.Int64)
	srv, err := witness.NewServer(witness.Config{
		Key: key, Logs: []*evidence.Verifier{logVer},
		StatePath: filepath.Join(wdir, "state.json"), Init: true,
		Now: func() time.Time { return time.Now().Add(time.Duration(clock.Load())) },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return applyWitness{keys: keys, vkey: vkeyPath, url: hs.URL, clock: clock}
}

func TestMigrateApplyRejectsWitnessOutsideTrust(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(repo, "hash.js")
	if err := os.WriteFile(src, []byte("crypto.createHash('md5')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := filepath.Join(root, "findings.json")
	if err := os.WriteFile(findings, []byte(`[{"ruleId":"TR02102-1-MD5","assetName":"MD5","primitive":"hash","family":"MD5","locations":["hash.js"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out")
	if code, _, errs := runCLI(t, "migrate", "--repo", repo, "--out", out, "--findings", findings,
		"--playbooks", filepath.Join("..", "..", "playbooks"), "--client", "rules"); code != 0 {
		t.Fatalf("migrate: %s", errs)
	}
	patch, err := os.ReadFile(filepath.Join(out, "patch.diff"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	app := appDatabase(t, ctx)
	trusted := startApplyWitness(t, root)
	foreign := startWitnessForLog(t, t.TempDir(), trusted.keys, "witness.example/foreign")
	approvalID := storeConsumedPatchApproval(t, ctx, app, patch, resolved, trusted)
	if code, _, _ := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--database-url", app, "--approval-id", approvalID,
		"--log", trusted.logDir, "--keys", trusted.keys, "--witness", foreign.vkey, "--witness-url", foreign.url); code == 0 {
		t.Fatal("apply accepted a witness that the trust document does not list")
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "crypto.createHash('md5')\n" {
		t.Fatal("foreign-witness apply changed the tree")
	}
}

func TestMigrateApplyRejectsLogOutsideTrust(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(repo, "hash.js")
	if err := os.WriteFile(src, []byte("crypto.createHash('md5')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := filepath.Join(root, "findings.json")
	if err := os.WriteFile(findings, []byte(`[{"ruleId":"TR02102-1-MD5","assetName":"MD5","primitive":"hash","family":"MD5","locations":["hash.js"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out")
	if code, _, errs := runCLI(t, "migrate", "--repo", repo, "--out", out, "--findings", findings,
		"--playbooks", filepath.Join("..", "..", "playbooks"), "--client", "rules"); code != 0 {
		t.Fatalf("migrate: %s", errs)
	}
	patch, err := os.ReadFile(filepath.Join(out, "patch.diff"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	app := appDatabase(t, ctx)
	trusted := startApplyWitness(t, root)
	approvalID := storeConsumedPatchApprovalLog(t, ctx, app, patch, resolved, trusted, trust.Log{
		Origin: "other.example/log", VKeys: []string{"other+vkey"},
	})
	if code, _, errs := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--database-url", app, "--approval-id", approvalID,
		"--log", trusted.logDir, "--keys", trusted.keys, "--witness", trusted.vkey, "--witness-url", trusted.url); code == 0 {
		t.Fatal("apply accepted --log and --keys that the trust document does not name")
	} else if !strings.Contains(errs, "trust file is for log") && !strings.Contains(errs, "does not name this log") {
		t.Fatalf("apply rejected the unbound log for the wrong reason: %s", errs)
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "crypto.createHash('md5')\n" {
		t.Fatal("foreign-log apply changed the tree")
	}
}

func TestMigrateApplyRejectsCheckpointKeyOutsideTrust(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(repo, "hash.js")
	if err := os.WriteFile(src, []byte("crypto.createHash('md5')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings := filepath.Join(root, "findings.json")
	if err := os.WriteFile(findings, []byte(`[{"ruleId":"TR02102-1-MD5","assetName":"MD5","primitive":"hash","family":"MD5","locations":["hash.js"]}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out")
	if code, _, errs := runCLI(t, "migrate", "--repo", repo, "--out", out, "--findings", findings,
		"--playbooks", filepath.Join("..", "..", "playbooks"), "--client", "rules"); code != 0 {
		t.Fatalf("migrate: %s", errs)
	}
	patch, err := os.ReadFile(filepath.Join(out, "patch.diff"))
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	app := appDatabase(t, ctx)
	trusted := startApplyWitness(t, root)
	logVer, err := evidence.LoadVerifier(trusted.keys)
	if err != nil {
		t.Fatal(err)
	}
	approvalID := storeConsumedPatchApprovalLog(t, ctx, app, patch, resolved, trusted, trust.Log{
		Origin: logVer.Origin(), VKeys: []string{"other.example/log+aaaaaaaa"},
	})
	if code, _, errs := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--database-url", app, "--approval-id", approvalID,
		"--log", trusted.logDir, "--keys", trusted.keys, "--witness", trusted.vkey, "--witness-url", trusted.url); code == 0 {
		t.Fatal("apply accepted --keys whose checkpoint key the trust document does not name")
	} else if !strings.Contains(errs, "does not name this log") {
		t.Fatalf("apply rejected the unbound checkpoint key for the wrong reason: %s", errs)
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "crypto.createHash('md5')\n" {
		t.Fatal("unbound-checkpoint apply changed the tree")
	}
}

func storeConsumedPatchApproval(t *testing.T, ctx context.Context, app string, patch []byte, target string, wit applyWitness) string {
	t.Helper()
	return storeConsumedPatchApprovalUntil(t, ctx, app, patch, target, "2027-02-28", wit)
}

func storeConsumedPatchApprovalUntil(t *testing.T, ctx context.Context, app string, patch []byte, target, expires string, wit applyWitness) string {
	t.Helper()
	st, err := store.Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fix := migrateTrust(t, ctx, st, app, wit, trust.Log{})
	root := fix.root
	requester := fix.requester
	approver := fix.approver
	reqStmt, err := approval.NewRequest(approval.Request{
		Kind: approval.KindAction, Severity: "medium", Issued: "2026-12-01", Expires: expires,
		Reason: "apply the migration patch", TrustDigest: root,
		Requester: approval.Identity{ID: "req", Issuer: "https://idp.example/req", Subject: "sub-req"},
		Action:    &approval.Action{Type: "apply-patch", ParametersDigest: approval.BindPatch(patch), Target: target},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqEnv, err := approval.SignStatement(requester, reqStmt)
	if err != nil {
		t.Fatal(err)
	}
	reqRaw, err := reqEnv.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	appendFn := func(context.Context) (uint64, error) {
		*fix.nextIndex++
		return *fix.nextIndex, nil
	}
	reqID, err := st.PutRequest(ctx, "migrate", reqRaw, appendFn)
	if err != nil {
		t.Fatal(err)
	}
	apprStmt, err := approval.NewApproval(approval.Approval{
		RequestDigest: evidence.DigestOf(reqEnv.Payload),
		TrustDigest:   root,
		Approver:      approval.Identity{ID: "apr", Issuer: "https://idp.example/apr", Subject: "sub-apr"},
	})
	if err != nil {
		t.Fatal(err)
	}
	apprEnv, err := approval.SignStatement(approver, apprStmt)
	if err != nil {
		t.Fatal(err)
	}
	apprRaw, err := apprEnv.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	approvalID, err := st.PutApproval(ctx, reqID, apprRaw, appendFn)
	if err != nil {
		t.Fatal(err)
	}
	consumption := signedConsumption(t, wit, reqEnv, patch, fix.root)
	if err := st.ConsumePatch(ctx, reqID, patch, consumption, logAppend(ctx, wit, consumption)); err != nil {
		t.Fatal(err)
	}
	if !wit.unstamped { // as the server does
		keepCosigned(t, wit.logDir, wit.keys, wit.vkey, wit.url)
	}
	return approvalID
}

func storeConsumedPatchApprovalLog(t *testing.T, ctx context.Context, app string, patch []byte, target string, wit applyWitness, log trust.Log) string {
	t.Helper()
	st, err := store.Open(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fix := migrateTrust(t, ctx, st, app, wit, log)
	reqStmt, err := approval.NewRequest(approval.Request{
		Kind: approval.KindAction, Severity: "medium", Issued: "2026-12-01", Expires: "2027-02-28",
		Reason: "apply the migration patch", TrustDigest: fix.root,
		Requester: approval.Identity{ID: "req", Issuer: "https://idp.example/req", Subject: "sub-req"},
		Action:    &approval.Action{Type: "apply-patch", ParametersDigest: approval.BindPatch(patch), Target: target},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqEnv, err := approval.SignStatement(fix.requester, reqStmt)
	if err != nil {
		t.Fatal(err)
	}
	reqRaw, err := reqEnv.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	appendFn := func(context.Context) (uint64, error) {
		*fix.nextIndex++
		return *fix.nextIndex, nil
	}
	reqID, err := st.PutRequest(ctx, "migrate", reqRaw, appendFn)
	if err != nil {
		t.Fatal(err)
	}
	apprStmt, err := approval.NewApproval(approval.Approval{
		RequestDigest: evidence.DigestOf(reqEnv.Payload),
		TrustDigest:   fix.root,
		Approver:      approval.Identity{ID: "apr", Issuer: "https://idp.example/apr", Subject: "sub-apr"},
	})
	if err != nil {
		t.Fatal(err)
	}
	apprEnv, err := approval.SignStatement(fix.approver, apprStmt)
	if err != nil {
		t.Fatal(err)
	}
	apprRaw, err := apprEnv.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	approvalID, err := st.PutApproval(ctx, reqID, apprRaw, appendFn)
	if err != nil {
		t.Fatal(err)
	}
	consumption := signedConsumption(t, wit, reqEnv, patch, fix.root)
	if err := st.ConsumePatch(ctx, reqID, patch, consumption, logAppend(ctx, wit, consumption)); err != nil {
		t.Fatal(err)
	}
	if !wit.unstamped { // as the server does
		keepCosigned(t, wit.logDir, wit.keys, wit.vkey, wit.url)
	}
	return approvalID
}

// signedConsumption is the envelope a server logs when the action is consumed.
func signedConsumption(t *testing.T, wit applyWitness, request *evidence.Envelope, patch []byte, trustDigest string) []byte {
	t.Helper()
	st, err := approval.NewConsumption(approval.Consumption{
		RequestDigest: evidence.DigestOf(request.Payload), ParametersDigest: approval.BindPatch(patch), TrustDigest: trustDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadSigner(wit.keys)
	if err != nil {
		t.Fatal(err)
	}
	env, err := evidence.Sign(signer, st)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func logAppend(ctx context.Context, wit applyWitness, raw []byte) func(context.Context) (uint64, error) {
	return func(context.Context) (uint64, error) {
		signer, err := evidence.LoadSigner(wit.keys)
		if err != nil {
			return 0, err
		}
		env, err := evidence.ParseEnvelope(raw)
		if err != nil {
			return 0, err
		}
		lg, err := evidence.OpenLog(ctx, wit.logDir, signer)
		if err != nil {
			return 0, err
		}
		index, err := lg.AppendEnvelope(ctx, env)
		return index, errors.Join(err, lg.Close(ctx))
	}
}

func migrateTrust(t *testing.T, ctx context.Context, st *store.Store, app string, wit applyWitness, log trust.Log) migrateTrustFixture {
	t.Helper()
	if got, ok := migrateTrustByApp.Load(app); ok {
		return got.(migrateTrustFixture)
	}
	vkeyRaw, err := os.ReadFile(wit.vkey)
	if err != nil {
		t.Fatal(err)
	}
	logVer, err := evidence.LoadVerifier(wit.keys)
	if err != nil {
		t.Fatal(err)
	}
	requester := cmdApprover(t, "req")
	approver, approverDir := cmdApproverDir(t, "apr")
	witnessSigner, weakDir := cmdApproverDir(t, "wit")
	if log.Origin == "" {
		log = trust.Log{Origin: logVer.Origin(), VKeys: []string{logVer.CheckpointVerifierKey()}}
	}
	sources := []trust.TimeSource{{Type: "cosignature/v1", VKey: strings.TrimSpace(string(vkeyRaw))}}
	if wit.second != nil {
		sources = append(sources, trust.TimeSource{Type: "cosignature/v1", VKey: strings.TrimSpace(string(mustRead(t, wit.second.vkey)))})
	}
	doc := trust.Document{
		Log:         log,
		TimeSources: sources,
		Approvers: []trust.Approver{
			requester.Approver("req", "https://idp.example/req", "sub-req", "medium"),
			approver.Approver("apr", "https://idp.example/apr", "sub-apr", "medium"),
			witnessSigner.Approver("wit", "https://idp.example/wit", "sub-wit", "low"),
		},
		Policy: trust.Policy{CriticalApprovers: 2, MaxDays: 90},
	}
	payload, err := trust.Init(doc)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := trust.Sign(payload, requester)
	if err != nil {
		t.Fatal(err)
	}
	signed, err = trust.Sign(signed, approver)
	if err != nil {
		t.Fatal(err)
	}
	signed, err = trust.Sign(signed, witnessSigner)
	if err != nil {
		t.Fatal(err)
	}
	root := trust.Digest(payload)
	if _, err := st.PutTrust(ctx, root, signed); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateProject(ctx, "migrate", "migrate"); err != nil {
		t.Fatal(err)
	}
	next := uint64(1000) // the log itself gives the real, small indexes
	fix := migrateTrustFixture{root: root, requester: requester, approver: approver, approverDir: approverDir, weakDir: weakDir, nextIndex: &next}
	migrateTrustByApp.Store(app, fix)
	return fix
}

func cmdApprover(t *testing.T, id string) *trust.Signer {
	t.Helper()
	signer, _ := cmdApproverDir(t, id)
	return signer
}

func cmdApproverDir(t *testing.T, id string) (*trust.Signer, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), id)
	if err := trust.GenerateApproverKeys(dir); err != nil {
		t.Fatal(err)
	}
	signer, err := trust.LoadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	return signer, dir
}
