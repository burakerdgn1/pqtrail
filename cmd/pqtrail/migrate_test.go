package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqtrail/internal/approval"
)

func TestMigrateProposeDoesNotWriteTree(t *testing.T) {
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
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"migrate", "--repo", repo, "--out", out, "--findings", findings,
		"--playbooks", filepath.Join("..", "..", "playbooks"), "--client", "rules",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d stderr %s", code, stderr.String())
	}
	got, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "crypto.createHash('md5')\n" {
		t.Fatalf("working tree changed: %q", got)
	}
	if !strings.Contains(stdout.String(), "working tree unchanged") {
		t.Fatalf("stdout %q", stdout.String())
	}
	patch, err := os.ReadFile(filepath.Join(out, "patch.diff"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(patch, []byte("sha256")) {
		t.Fatalf("patch %s", patch)
	}

	code = run([]string{
		"migrate", "apply", "--repo", repo, "--patch", filepath.Join(out, "patch.diff"),
		"--status", "consumed", "--action-type", "apply-patch",
		"--parameters-digest", approval.BindPatch(patch), "--target", "repo",
	}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("apply trusted caller-supplied consumed status")
	}
	got, _ = os.ReadFile(src)
	if string(got) != "crypto.createHash('md5')\n" {
		t.Fatalf("flag-only apply wrote %q", got)
	}
}

func TestMigrateRejectsRemoteModelURL(t *testing.T) {
	var stdout, stderr bytes.Buffer
	root := t.TempDir()
	findings := filepath.Join(root, "findings.json")
	if err := os.WriteFile(findings, []byte(`[{"ruleId":"TR02102-1-MD5"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	code := run([]string{
		"migrate", "--repo", root, "--out", filepath.Join(root, "out"),
		"--findings", findings, "--client", "ollama",
		"--ollama-url", "http://example.com:11434",
	}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("remote model url accepted")
	}
}
