package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
)

func TestReleaseSnapshotFailsWithoutGoreleaser(t *testing.T) {
	if _, err := exec.LookPath("goreleaser"); err == nil {
		t.Log("goreleaser is installed; missing-tool path not exercised")
		return
	}
	cmd := exec.Command("make", "release-snapshot")
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected missing goreleaser failure, got %s", out)
	}
	if !strings.Contains(string(out), "missing tool: goreleaser") {
		t.Fatalf("got %s", out)
	}
}

func TestSignLocalFailsWithoutCosign(t *testing.T) {
	if _, err := exec.LookPath("cosign"); err == nil {
		t.Log("cosign is installed; missing-tool path not exercised")
		return
	}
	key := filepath.Join(t.TempDir(), "cosign.key")
	if err := os.WriteFile(key, []byte("not-a-real-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("make", "sign-local", "DIST="+t.TempDir(), "COSIGN_KEY="+key)
	cmd.Dir = repoRoot(t)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected missing cosign failure, got %s", out)
	}
	if !strings.Contains(string(out), "missing tool: cosign") {
		t.Fatalf("got %s", out)
	}
}

func TestSnapshotLocalChecksumsAndProvenance(t *testing.T) {
	root := repoRoot(t)
	outDir := t.TempDir()
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "snapshot-local.sh"), outDir)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("snapshot: %v\n%s", err, out)
	}
	commit, err := exec.Command("git", "-C", root, "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	verify := exec.Command("bash", filepath.Join(root, "scripts", "verify-release.sh"), outDir, strings.TrimSpace(string(commit)))
	verify.Dir = root
	vout, err := verify.CombinedOutput()
	if err != nil {
		t.Fatalf("verify: %v\n%s", err, vout)
	}
	archive := filepath.Join(outDir, "pqtrail_darwin_arm64.tar.gz")
	raw, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xff
	if err := os.WriteFile(archive, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	bad := exec.Command("bash", filepath.Join(root, "scripts", "verify-release.sh"), outDir, strings.TrimSpace(string(commit)))
	bad.Dir = root
	if err := bad.Run(); err == nil {
		t.Fatal("expected checksum failure after byte change")
	}
}

func TestMigrateAppCBOMMatchesSchema(t *testing.T) {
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
	outDir := filepath.Join(root, "out")
	if code, _, errs := runCLI(t, "keygen", "--keys", keys); code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	code, _, errs := runCLI(t, "scan", repo, "--policy", "tr-02102-1@2026-01",
		"--log", logDir, "--out", outDir, "--keys", keys, "--date", "2026-12-19",
		"--policy-root", filepath.Join(wd, "..", "..", "policy"))
	if code != 0 {
		t.Fatalf("scan: %s", errs)
	}
	raw, err := os.ReadFile(filepath.Join(outDir, "cbom.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Validate(raw); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(outDir, "bundle.json")
	code, _, errs = runCLI(t, "verify", bundle, "--log", logDir, "--keys", keys,
		"--policy-root", filepath.Join(wd, "..", "..", "policy"), "--reevaluate")
	if code != 0 {
		t.Fatalf("verify: %s", errs)
	}
	if err := os.WriteFile(bundle, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, _ = runCLI(t, "verify", bundle, "--log", logDir, "--keys", keys,
		"--policy-root", filepath.Join(wd, "..", "..", "policy"))
	if code == 0 {
		t.Fatal("expected verify to fail after bundle tamper")
	}
}

func TestCommittedOwnCBOMMatchesSchema(t *testing.T) {
	path := filepath.Join(repoRoot(t), "demo", "own-cbom-2026-12-19", "cbom.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cbom.Validate(raw); err != nil {
		t.Fatal(err)
	}
}
