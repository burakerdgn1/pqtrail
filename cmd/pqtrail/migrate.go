package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"path/filepath"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/migrate"
	"pqtrail/internal/playbook"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
	"pqtrail/internal/witness"
)

func cmdMigrate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "apply" {
		return cmdMigrateApply(ctx, args[1:], stdout)
	}
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository to migrate")
	outDir := fs.String("out", "", "directory for the proposed patch")
	booksDir := fs.String("playbooks", "playbooks", "playbook directory")
	cbomFile := fs.String("cbom", "", "cbom.json from the scan")
	evalFile := fs.String("evaluation", "", "evaluation.json from the scan")
	findingsFile := fs.String("findings", "", "JSON findings array; instead of --cbom and --evaluation")
	clientMode := fs.String("client", "auto", "rules, fake, ollama, or auto")
	ollamaURL := fs.String("ollama-url", "http://127.0.0.1:11434", "local model URL; host must be 127.0.0.1")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *repo == "" || *outDir == "" {
		return usageError{"--repo and --out are required"}
	}
	client, err := migrate.SelectClient(migrate.ClientConfig{Mode: *clientMode, OllamaURL: *ollamaURL})
	if err != nil {
		return err
	}
	books, err := playbook.LoadDir(*booksDir)
	if err != nil {
		return err
	}
	findings, err := loadMigrateFindings(*findingsFile, *cbomFile, *evalFile)
	if err != nil {
		return err
	}
	res, err := migrate.Propose(ctx, migrate.Options{
		Repo:      *repo,
		Out:       *outDir,
		Playbooks: books,
		Findings:  findings,
		Client:    client,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "proposed patch with %s client\n  untrusted repo: %t\n  unmatched findings: %d\n  patch %s\n  wrote %s/{patch.diff,proposal.json}\n  working tree unchanged; apply needs a consumed action approval\n",
		safe(res.Client), res.UntrustedRepo, len(res.Unmatched), approval.BindPatch(res.Patch), safe(*outDir))
	_ = stderr
	return nil
}

func cmdMigrateApply(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("migrate apply", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository to patch")
	patchFile := fs.String("patch", "", "unified diff produced by pqtrail migrate")
	dsn := fs.String("database-url", "", "application database URL that holds the consumed approval")
	approvalID := fs.String("approval-id", "", "consumed action approval id")
	logDir := fs.String("log", "", "transparency log directory")
	keys := fs.String("keys", defaultKeys, "log signing keys")
	witnessFile := fs.String("witness", "", "witness.vkey that dates the log")
	witnessURL := fs.String("witness-url", "", "witness that dates the log")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *repo == "" || *patchFile == "" || *dsn == "" || *approvalID == "" || *logDir == "" || *witnessFile == "" || *witnessURL == "" {
		return usageError{"--repo, --patch, --database-url, --approval-id, --log, --witness and --witness-url are required"}
	}
	patch, err := os.ReadFile(*patchFile) //nolint:gosec // G304: operator-supplied patch file
	if err != nil {
		return err
	}
	target, err := filepath.Abs(*repo)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer st.Close()
	when, err := applyWitnessTime(ctx, st, *logDir, *keys, *witnessFile, *witnessURL)
	if err != nil {
		return err
	}
	if err := st.ApplyApprovedPatch(ctx, *approvalID, patch, target, when); err != nil {
		return err
	}
	token, err := st.ClaimPatchApply(ctx, *approvalID)
	if err != nil {
		return err
	}
	gate := storeApplyGate{ctx: ctx, store: st, approvalID: *approvalID, target: target, when: when, token: token}
	if err := migrate.Apply(*repo, patch, gate); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "applied patch %s to %s\n", approval.BindPatch(patch), safe(*repo))
	return nil
}

func applyWitnessTime(ctx context.Context, st *store.Store, logDir, keys, witnessFile, witnessURL string) (time.Time, error) {
	_, raw, ok, err := st.CurrentTrust(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if !ok {
		return time.Time{}, fmt.Errorf("no trust document")
	}
	env, err := evidence.ParseEnvelope(raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("trust document: %w", err)
	}
	doc, err := trust.Parse(env.Payload)
	if err != nil {
		return time.Time{}, fmt.Errorf("trust document: %w", err)
	}
	policy := doc.WitnessPolicy()
	logVer, err := evidence.LoadVerifier(keys)
	if err != nil {
		return time.Time{}, fmt.Errorf("log keys: %w", err)
	}
	if err := bindApplyLog(doc, logVer); err != nil {
		return time.Time{}, err
	}
	signer, err := evidence.LoadSigner(keys)
	if err != nil {
		return time.Time{}, fmt.Errorf("log keys: %w", err)
	}
	vkey, err := readVKey(witnessFile)
	if err != nil {
		return time.Time{}, err
	}
	eligible := false
	for _, listed := range policy.Eligible {
		if listed == vkey {
			eligible = true
			break
		}
	}
	if !eligible {
		return time.Time{}, fmt.Errorf("witness is not in the trust timeSources")
	}
	verifier, err := signer.Verifier().WithWitness(vkey)
	if err != nil {
		return time.Time{}, fmt.Errorf("--witness: %w", err)
	}
	client, err := witness.NewClient(witnessURL, vkey)
	if err != nil {
		return time.Time{}, err
	}
	lg, err := evidence.OpenLog(ctx, logDir, signer)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = lg.Close(ctx) }()
	when, err := evidence.WitnessTimePolicy(ctx, lg, verifier, policy.Required, policy.Eligible, evidence.WitnessAttempt{
		VKey: vkey, Cosigner: client,
	})
	if err != nil {
		return time.Time{}, err
	}
	if when.IsZero() {
		return time.Time{}, fmt.Errorf("no trusted witness time")
	}
	return when, nil
}

// bindApplyLog requires --keys to be the log named by the trust document,
// the same check trustFrom applies on the scan and decision path.
func bindApplyLog(doc *trust.Document, logVer *evidence.Verifier) error {
	if doc.Log.Origin != logVer.Origin() {
		return fmt.Errorf("trust file is for log %s, this log is %s", doc.Log.Origin, logVer.Origin())
	}
	want := logVer.CheckpointVerifierKey()
	for _, k := range doc.Log.VKeys {
		if k == want {
			return nil
		}
	}
	return fmt.Errorf("trust file does not name this log's checkpoint key")
}

type storeApplyGate struct {
	ctx        context.Context
	store      *store.Store
	approvalID string
	target     string
	when       time.Time
	token      string
}

func (g storeApplyGate) AllowApply(repo string, patch []byte) error {
	if repo != g.target {
		abs, err := filepath.Abs(repo)
		if err != nil {
			return err
		}
		if abs != g.target {
			return fmt.Errorf("apply target %q", repo)
		}
	}
	return g.store.RecheckApplyApproved(g.ctx, g.approvalID, patch, g.target, g.when, g.token)
}

func loadMigrateFindings(findingsFile, cbomFile, evalFile string) ([]migrate.Finding, error) {
	if findingsFile != "" {
		if cbomFile != "" || evalFile != "" {
			return nil, usageError{"--findings cannot be combined with --cbom or --evaluation"}
		}
		raw, err := os.ReadFile(findingsFile) //nolint:gosec // G304: operator-supplied findings file
		if err != nil {
			return nil, err
		}
		return migrate.ParseFindings(raw)
	}
	if cbomFile == "" || evalFile == "" {
		return nil, usageError{"--findings or both --cbom and --evaluation are required"}
	}
	cbomRaw, err := os.ReadFile(cbomFile) //nolint:gosec // G304: operator-supplied CBOM
	if err != nil {
		return nil, err
	}
	evalRaw, err := os.ReadFile(evalFile) //nolint:gosec // G304: operator-supplied evaluation
	if err != nil {
		return nil, err
	}
	return migrate.FindingsFromScan(cbomRaw, evalRaw)
}
