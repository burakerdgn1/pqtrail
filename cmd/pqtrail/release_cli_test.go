package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunVersionPrintsCommit(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	got := out.String()
	if !strings.Contains(got, version) {
		t.Fatalf("version missing: %q", got)
	}
	if !strings.Contains(got, "commit ") {
		t.Fatalf("commit missing: %q", got)
	}
}

func TestExportPublicScript(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "export-public.sh")
	if _, err := os.Stat(script); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	cmd := exec.Command("bash", script, dest)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("export: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dest, "_to_delete")); err == nil {
		t.Fatal("exported _to_delete")
	}
	if _, err := os.Stat(filepath.Join(dest, "docs", "notes", "defter.md")); err == nil {
		t.Fatal("exported defter.md")
	}
	if left, err := filepath.Glob(filepath.Join(dest, "docs", "notes", "denetim-*")); err != nil || len(left) != 0 {
		t.Fatalf("exported audit notes with open findings: %v %v", left, err)
	}
	// The note must exist and be tracked here, or its absence there proves
	// nothing. In the public copy it must be missing here as well.
	public := publicExport(t, root)
	const openNote = "docs/notes/denetim-2026-12-acik.md"
	if in := tracked(t, root, openNote); public != (in == "") {
		t.Fatalf("%s tracked: %t, in the public copy: %t", openNote, in != "", public)
	}
	if _, err := os.Stat(filepath.Join(dest, filepath.FromSlash(openNote))); !os.IsNotExist(err) {
		t.Fatalf("exported %s: %v", openNote, err)
	}
	// The benchmark draft is unpublished and the other note holds corpus items.
	for _, prefix := range []string{"docs/notes/olcum-benchmark-", "docs/notes/olcum-insan-gerekli-"} {
		if in := tracked(t, root, prefix+"*"); public != (in == "") {
			t.Fatalf("%s* tracked: %t, in the public copy: %t", prefix, in != "", public)
		}
		if left, err := filepath.Glob(filepath.Join(dest, filepath.FromSlash(prefix)+"*")); err != nil || len(left) != 0 {
			t.Errorf("exported unpublished notes: %v %v", left, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dest, "LICENSE")); err != nil {
		t.Fatal("LICENSE missing from export")
	}
	if _, err := os.Stat(filepath.Join(dest, "README.md")); err != nil {
		t.Fatal("README missing from export")
	}
	check := exec.Command("bash", filepath.Join(root, "scripts", "check-public.sh"), dest)
	check.Dir = root
	out, err = check.CombinedOutput()
	if err != nil {
		t.Fatalf("check-public: %v\n%s", err, out)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
