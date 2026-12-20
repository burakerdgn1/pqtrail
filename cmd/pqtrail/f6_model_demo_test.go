//go:build modelmeasure

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestF6MigrateAppAcceptanceModel(t *testing.T) {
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

	var report strings.Builder
	record := func(line string) {
		report.WriteString(line)
		report.WriteByte('\n')
		t.Log(line)
	}

	if code, _, errs := runCLI(t, "keygen", "--keys", keys); code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	if code, _, errs := runCLI(t, "scan", repo, "--policy", "tr-02102-1@2026-01", "--policy", "tr-02102-2@2026-01",
		"--log", logDir, "--out", prevOut, "--keys", keys, "--date", "2026-12-19", "--policy-root", policyRoot); code != 0 {
		t.Fatalf("first scan: %s", errs)
	}
	record("first scan: ok")
	if code, out, errs := runCLI(t, "verify", filepath.Join(prevOut, "bundle.json"), "--log", logDir, "--keys", keys); code != 0 {
		t.Fatalf("verify first bundle: %s %s", out, errs)
	}
	record("verify first bundle: ok")

	code, out, errs := runCLI(t, "migrate", "--repo", repo, "--out", migOut,
		"--cbom", filepath.Join(prevOut, "cbom.json"), "--evaluation", filepath.Join(prevOut, "evaluation.json"),
		"--playbooks", playbooks, "--client", "ollama")
	record("migrate client ollama exit " + strconv.Itoa(code))
	record(strings.TrimSpace(out + "\n" + errs))
	if code != 0 {
		_ = os.WriteFile("/tmp/pqtrail-f6-model-demo.txt", []byte(report.String()), 0o644)
		t.Fatalf("migrate: %s", errs)
	}
	proposal, err := os.ReadFile(filepath.Join(migOut, "proposal.json"))
	if err != nil {
		t.Fatal(err)
	}
	record("proposal.json:\n" + string(proposal))
	hashPath := filepath.Join(repo, "hash.js")
	before, err := os.ReadFile(hashPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(before), "md5") {
		t.Fatal("first scan tree lost MD5 before apply")
	}
	record("working tree unchanged after propose: ok")
	patchPath := filepath.Join(migOut, "patch.diff")
	patch, err := os.ReadFile(patchPath)
	if err != nil {
		t.Fatal(err)
	}
	record("patch bytes: " + strconv.Itoa(len(patch)))
	if len(patch) == 0 {
		_ = os.WriteFile("/tmp/pqtrail-f6-model-demo.txt", []byte(report.String()), 0o644)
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
	record("apply without consume: refused, tree unchanged")
	resolved, err := filepath.Abs(repo)
	if err != nil {
		t.Fatal(err)
	}
	approvalID := storeConsumedPatchApproval(t, t.Context(), appDB, patch, resolved, wit)
	if code, _, errs := runCLI(t, "migrate", "apply", "--repo", repo, "--patch", patchPath,
		"--database-url", appDB, "--approval-id", approvalID,
		"--log", logDir, "--keys", keys, "--witness", wit.vkey, "--witness-url", wit.url); code != 0 {
		record("consumed apply failed: " + errs)
		_ = os.WriteFile("/tmp/pqtrail-f6-model-demo.txt", []byte(report.String()), 0o644)
		t.Fatalf("consumed apply: %s", errs)
	}
	record("consumed apply: ok")
	signPath := filepath.Join(repo, "sign.js")
	signSrc, err := os.ReadFile(signPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(signSrc), "pqtrailMLDSASign") {
		record("sign.js: pqtrailMLDSASign present")
	} else {
		record("sign.js: pqtrailMLDSASign missing")
	}
	if strings.Contains(string(signSrc), "RSA-SHA256") {
		record("sign.js: RSA-SHA256 still present")
	} else {
		record("sign.js: RSA-SHA256 absent")
	}
	cmd := exec.Command("node", "--test")
	cmd.Dir = repo
	if out, err := cmd.CombinedOutput(); err != nil {
		record("node --test failed:\n" + string(out))
		_ = os.WriteFile("/tmp/pqtrail-f6-model-demo.txt", []byte(report.String()), 0o644)
		t.Fatalf("migrated tests: %v\n%s", err, out)
	}
	record("node --test: ok")

	if code, _, errs := runCLI(t, "scan", repo, "--policy", "tr-02102-1@2026-01", "--policy", "tr-02102-2@2026-01",
		"--log", logDir, "--out", nextOut, "--keys", keys, "--date", "2026-12-19", "--policy-root", policyRoot); code != 0 {
		t.Fatalf("rescan: %s", errs)
	}
	if code, out, errs := runCLI(t, "rescan", "--prev", prevOut, "--next", nextOut, "--log", logDir, "--keys", keys, "--out", diffOut); code != 0 {
		record("rescan diff failed: " + errs + out)
		_ = os.WriteFile("/tmp/pqtrail-f6-model-demo.txt", []byte(report.String()), 0o644)
		t.Fatalf("rescan diff: %s %s", out, errs)
	} else {
		record("rescan diff: " + strings.TrimSpace(out))
	}
	stmt, err := os.ReadFile(filepath.Join(diffOut, "statement.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stmt), `"resolved"`) && strings.Contains(string(stmt), "TR02102-1-MD5") {
		record("diff statement: TR02102-1-MD5 resolved")
	} else {
		record("diff statement: MD5 not resolved")
	}
	if code, _, _ := runCLI(t, "verify", "--diff-statement", filepath.Join(diffOut, "statement.json"),
		"--prev-bundle", filepath.Join(prevOut, "bundle.json"), "--new-bundle", filepath.Join(nextOut, "bundle.json"),
		"--log", logDir, "--keys", keys); code == 0 {
		t.Fatal("unsigned statement.json verified")
	}
	record("unsigned statement.json: refused")
	if code, out, errs := runCLI(t, "verify", "--diff-statement", filepath.Join(diffOut, "statement.dsse.json"),
		"--prev-bundle", filepath.Join(prevOut, "bundle.json"), "--new-bundle", filepath.Join(nextOut, "bundle.json"),
		"--log", logDir, "--keys", keys); code != 0 {
		record("verify diff failed: " + errs + out)
		_ = os.WriteFile("/tmp/pqtrail-f6-model-demo.txt", []byte(report.String()), 0o644)
		t.Fatalf("verify diff: %s %s", out, errs)
	}
	record("verify signed diff: ok")
	assertHybridRecorded(t, repo, root)
	record("hybrid check: recorded")
	if err := os.WriteFile("/tmp/pqtrail-f6-model-demo.txt", []byte(report.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
