package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestF6MigrateAppAcceptance(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatal("node is required")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	scanner := filepath.Join(wd, "..", "..", "scanners", "jsts", "dist", "cli.js")
	if _, err := os.Stat(scanner); err != nil {
		t.Fatalf("js/ts scanner not built (%s); run make build-scanner", scanner)
	}
	t.Setenv("PQTRAIL_SCANNER_JSTS", scanner)

	root := t.TempDir()
	repo := filepath.Join(root, "app")
	copyDir(t, filepath.Join(wd, "..", "..", "corpus", "migrate-app"), repo)
	keys := filepath.Join(root, "keys")
	logDir := filepath.Join(root, "log")
	prevOut := filepath.Join(root, "prev")
	nextOut := filepath.Join(root, "next")
	migOut := filepath.Join(root, "migrate")
	diffOut := filepath.Join(root, "diff")
	policyRoot := filepath.Join(wd, "..", "..", "policy")
	playbooks := filepath.Join(wd, "..", "..", "playbooks")

	if code, _, errs := runCLI(t, "keygen", "--keys", keys); code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	if code, _, errs := runCLI(t, "scan", repo, "--policy", "tr-02102-1@2026-01", "--policy", "tr-02102-2@2026-01",
		"--log", logDir, "--out", prevOut, "--keys", keys, "--date", "2026-12-19", "--policy-root", policyRoot); code != 0 {
		t.Fatalf("first scan: %s", errs)
	}
	if code, out, errs := runCLI(t, "verify", filepath.Join(prevOut, "bundle.json"), "--log", logDir, "--keys", keys); code != 0 {
		t.Fatalf("verify first bundle: %s %s", out, errs)
	}

	if code, _, errs := runCLI(t, "migrate", "--repo", repo, "--out", migOut,
		"--cbom", filepath.Join(prevOut, "cbom.json"), "--evaluation", filepath.Join(prevOut, "evaluation.json"),
		"--playbooks", playbooks, "--client", "rules"); code != 0 {
		t.Fatalf("migrate: %s", errs)
	}
	hashPath := filepath.Join(repo, "hash.js")
	before, err := os.ReadFile(hashPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(before), "md5") {
		t.Fatal("first scan tree lost MD5 before apply")
	}
	patchPath := filepath.Join(migOut, "patch.diff")
	patch, err := os.ReadFile(patchPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(patch) == 0 {
		t.Fatal("migrate proposed an empty patch")
	}
	appDB := appDatabase(t, t.Context())
	wit := startApplyWitnessOnLog(t, root, keys, logDir)
	if code, _, _ := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", patchPath,
		"--database-url", appDB, "--approval-id", "missing",
		"--log", logDir, "--keys", keys, "--witness", wit.vkey, "--witness-url", wit.url); code == 0 {
		t.Fatal("apply without consume succeeded")
	}
	afterGate, _ := os.ReadFile(hashPath)
	if string(afterGate) != string(before) {
		t.Fatal("working tree changed without consume")
	}
	resolved, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	approvalID := storeConsumedPatchApproval(t, t.Context(), appDB, patch, resolved, wit)
	if code, _, errs := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", patchPath,
		"--database-url", appDB, "--approval-id", approvalID,
		"--log", logDir, "--keys", keys, "--witness", wit.vkey, "--witness-url", wit.url); code != 0 {
		t.Fatalf("consumed apply: %s", errs)
	}
	signPath := filepath.Join(repo, "sign.js")
	signSrc, err := os.ReadFile(signPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(signSrc), "pqtrailMLDSASign") {
		t.Fatal("RSA signature helper was not migrated to ML-DSA")
	}
	if strings.Contains(string(signSrc), "RSA-SHA256") {
		t.Fatal("RSA-SHA256 remains in the signature helper")
	}
	cmd := exec.Command("node", "--test")
	cmd.Dir = repo
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("migrated tests: %v\n%s", err, out)
	}

	if code, _, errs := runCLI(t, "scan", repo, "--policy", "tr-02102-1@2026-01", "--policy", "tr-02102-2@2026-01",
		"--log", logDir, "--out", nextOut, "--keys", keys, "--date", "2026-12-19", "--policy-root", policyRoot); code != 0 {
		t.Fatalf("rescan: %s", errs)
	}
	if code, out, errs := runCLI(t, "rescan", "--prev", prevOut, "--next", nextOut, "--log", logDir, "--keys", keys, "--out", diffOut); code != 0 {
		t.Fatalf("rescan diff: %s %s", out, errs)
	} else if !strings.Contains(out, "resolved ") {
		t.Fatalf("diff output %q", out)
	}
	stmt, err := os.ReadFile(filepath.Join(diffOut, "statement.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stmt), `"resolved"`) || !strings.Contains(string(stmt), "TR02102-1-MD5") {
		t.Fatalf("diff statement missing resolved MD5 finding:\n%s", stmt)
	}
	if code, _, _ := runCLI(t, "verify", "--diff-statement", filepath.Join(diffOut, "statement.json"),
		"--prev-bundle", filepath.Join(prevOut, "bundle.json"), "--new-bundle", filepath.Join(nextOut, "bundle.json"),
		"--log", logDir, "--keys", keys); code == 0 {
		t.Fatal("unsigned statement.json verified")
	}
	if code, out, errs := runCLI(t, "verify", "--diff-statement", filepath.Join(diffOut, "statement.dsse.json"),
		"--prev-bundle", filepath.Join(prevOut, "bundle.json"), "--new-bundle", filepath.Join(nextOut, "bundle.json"),
		"--log", logDir, "--keys", keys); code != 0 {
		t.Fatalf("verify diff: %s %s", out, errs)
	}

	assertHybridRecorded(t, repo, root)
}

func assertHybridRecorded(t *testing.T, repo, root string) {
	t.Helper()
	server := exec.Command("node", "tls-server.js", "18443")
	server.Dir = repo
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Process.Kill() }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:18443", 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("migrated TLS helper did not listen: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	targets := filepath.Join(root, "targets.json")
	body := `{"version":"pqtrail-targets/v0.1","authorization":"F6 demo local TLS helper","targets":[{"host":"127.0.0.1","port":18443,"allowPrivate":true}]}`
	if err := os.WriteFile(targets, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	policyRoot := filepath.Join(wd, "..", "..", "policy")
	code, out, errs := runCLI(t, "hybrid", "--tls-targets", targets, "--policy-root", policyRoot, "--date", "2026-12-19")
	if code != 0 {
		t.Fatalf("hybrid check: %s %s", out, errs)
	}
	if strings.Contains(strings.ToLower(out), "quantum-safe") || strings.Contains(strings.ToLower(out), "quantum safe") {
		t.Fatalf("hybrid output claimed quantum-safe:\n%s", out)
	}
	if !strings.Contains(out, "group ") || !strings.Contains(out, "certificate signature") || !strings.Contains(out, "finding ") {
		t.Fatalf("hybrid output missing separate records:\n%s", out)
	}
	if !strings.Contains(out, "evaluated ") {
		t.Fatalf("hybrid output missing OPA evaluation of mapped rules:\n%s", out)
	}
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}
