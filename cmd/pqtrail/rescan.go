package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"pqtrail/internal/evidence"
	"pqtrail/internal/rescan"
	"pqtrail/internal/verify"
)

func cmdRescan(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("rescan", flag.ContinueOnError)
	prevDir := fs.String("prev", "", "previous scan output directory")
	nextDir := fs.String("next", "", "new scan output directory")
	logDir := fs.String("log", "", "transparency log directory")
	keys := fs.String("keys", defaultKeys, "log signing keys")
	out := fs.String("out", "", "directory for the diff statement")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *prevDir == "" || *nextDir == "" || *logDir == "" || *out == "" {
		return usageError{"--prev, --next, --log and --out are required"}
	}
	prev, err := loadScanDir(ctx, *prevDir, *logDir, *keys)
	if err != nil {
		return err
	}
	next, err := loadScanDir(ctx, *nextDir, *logDir, *keys)
	if err != nil {
		return err
	}
	if err := rescan.SamePolicies(prev, next); err != nil {
		return fmt.Errorf("%w; scan the earlier state again with the new policies and compare with that", err)
	}
	diff, err := rescan.Diff(prev, next)
	if err != nil {
		return err
	}
	statement, err := rescan.StatementBytes(diff)
	if err != nil {
		return err
	}
	signer, err := evidence.LoadSigner(*keys)
	if err != nil {
		return err
	}
	env, err := evidence.SignPayload(signer, evidence.PayloadType, statement)
	if err != nil {
		return err
	}
	lg, err := evidence.OpenLog(ctx, *logDir, signer)
	if err != nil {
		return err
	}
	idx, err := lg.AppendEnvelope(ctx, env)
	if cerr := lg.Close(ctx); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return err
	}
	raw, err := env.Marshal()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "statement.json"), statement, 0o644); err != nil { //nolint:gosec // G306: public evidence
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "statement.dsse.json"), raw, 0o644); err != nil { //nolint:gosec // G306: public evidence
		return err
	}
	fmt.Fprintf(stdout, "rescan diff logged at index %d\n  resolved %d unchanged %d new %d unverified %d\n  wrote %s/{statement.json,statement.dsse.json}\n",
		idx, len(diff.Resolved), len(diff.Unchanged), len(diff.New), len(diff.Unverified), safe(*out))
	return nil
}

func verifyDiffCLI(ctx context.Context, stdout io.Writer, logDir, keys string, witnesses []string, stmtPath, prevPath, newPath string) error {
	if logDir == "" || stmtPath == "" || prevPath == "" || newPath == "" {
		return usageError{"--diff-statement, --prev-bundle, --new-bundle and --log are required together"}
	}
	v, err := evidence.LoadVerifier(keys)
	if err != nil {
		return fmt.Errorf("load trusted public keys from %s: %w", keys, err)
	}
	if v, err = withWitnesses(v, witnesses); err != nil {
		return err
	}
	prevRaw, err := os.ReadFile(prevPath) //nolint:gosec // G304: operator bundle
	if err != nil {
		return err
	}
	newRaw, err := os.ReadFile(newPath) //nolint:gosec // G304: operator bundle
	if err != nil {
		return err
	}
	stmt, err := os.ReadFile(stmtPath) //nolint:gosec // G304: operator statement
	if err != nil {
		return err
	}
	payload, err := evidence.VerifyLoggedEnvelope(ctx, stmt, logDir, v, rescan.PredicateType)
	if err != nil {
		return fmt.Errorf("diff statement: %w", err)
	}
	if _, _, _, err := evidence.ReportBundle(ctx, prevRaw, logDir, v); err != nil {
		return fmt.Errorf("previous bundle: %w", err)
	}
	if _, _, _, err := evidence.ReportBundle(ctx, newRaw, logDir, v); err != nil {
		return fmt.Errorf("new bundle: %w", err)
	}
	prev, err := loadScanFromBundle(prevRaw)
	if err != nil {
		return err
	}
	next, err := loadScanFromBundle(newRaw)
	if err != nil {
		return err
	}
	if err := verify.VerifyDiffScans(prev, next, payload); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "rescan diff verified offline")
	return nil
}

func loadScanFromBundle(pkg []byte) (rescan.Scan, error) {
	b, err := verify.ParseBundle(pkg)
	if err != nil {
		return rescan.Scan{}, err
	}
	cbomRaw, ok := b.Artifacts["cbom"]
	if !ok {
		cbomRaw, ok = b.Artifacts[verify.EntryCBOM]
	}
	if !ok || len(cbomRaw) == 0 {
		return rescan.Scan{}, fmt.Errorf("bundle has no CBOM artifact")
	}
	evalRaw, ok := b.Artifacts["evaluation"]
	if !ok {
		evalRaw, ok = b.Artifacts[verify.EntryEvaluation]
	}
	if !ok || len(evalRaw) == 0 {
		return rescan.Scan{}, fmt.Errorf("bundle has no evaluation artifact")
	}
	return rescan.Scan{
		ID:         rescan.ScanIDFromPackage(pkg),
		CBOM:       cbomRaw,
		Evaluation: evalRaw,
		Package:    pkg,
	}, nil
}

func loadScanDir(ctx context.Context, dir, logDir, keys string) (rescan.Scan, error) {
	pkg, err := os.ReadFile(filepath.Join(dir, "bundle.json")) //nolint:gosec // G304: operator scan directory
	if err != nil {
		return rescan.Scan{}, err
	}
	v, err := evidence.LoadVerifier(keys)
	if err != nil {
		return rescan.Scan{}, err
	}
	if _, _, _, err := evidence.ReportBundle(ctx, pkg, logDir, v); err != nil {
		return rescan.Scan{}, fmt.Errorf("scan bundle: %w", err)
	}
	scan, err := loadScanFromBundle(pkg)
	if err != nil {
		return rescan.Scan{}, err
	}
	if err := sidecarMatches(filepath.Join(dir, "cbom.json"), scan.CBOM); err != nil {
		return rescan.Scan{}, err
	}
	if err := sidecarMatches(filepath.Join(dir, "evaluation.json"), scan.Evaluation); err != nil {
		return rescan.Scan{}, err
	}
	return scan, nil
}

func sidecarMatches(path string, want []byte) error {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: operator scan directory
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if string(raw) != string(want) {
		return fmt.Errorf("scan sidecar %s does not match the signed bundle", filepath.Base(path))
	}
	return nil
}
