package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadScanDirRejectsSidecarMismatch(t *testing.T) {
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
	keys := filepath.Join(root, "keys")
	logDir := filepath.Join(root, "log")
	out := filepath.Join(root, "out")
	repo := filepath.Join(root, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "hash.js"), []byte("crypto.createHash('md5')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCLI(t, "keygen", "--keys", keys); code != 0 {
		t.Fatalf("keygen: %s", errs)
	}
	if code, _, errs := runCLI(t, "scan", repo, "--policy", "tr-02102-1@2026-01",
		"--log", logDir, "--out", out, "--keys", keys, "--date", "2026-12-19",
		"--policy-root", filepath.Join("..", "..", "policy")); code != 0 {
		t.Fatalf("scan: %s", errs)
	}
	if err := os.WriteFile(filepath.Join(out, "cbom.json"), []byte(`{"tampered":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadScanDir(t.Context(), out, logDir, keys); err == nil {
		t.Fatal("rescan accepted a sidecar CBOM that does not match the signed bundle")
	}
	raw, err := os.ReadFile(filepath.Join(out, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "bundle.json"), append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadScanDir(t.Context(), out, logDir, keys); err == nil {
		t.Fatal("rescan accepted a bundle that is not the signed logged package")
	}
}
