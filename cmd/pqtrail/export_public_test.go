package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// exportPublic runs scripts/export-public.sh with args and fails the test if
// it does not succeed.
func exportPublic(t *testing.T, env []string, args ...string) string {
	t.Helper()
	root := repoRoot(t)
	cmd := exec.Command("bash", append([]string{filepath.Join(root, "scripts", "export-public.sh")}, args...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("export %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// publicExport tells whether root is a tree written by scripts/export-public.sh.
// There the internal notes are missing by design, so the tests check that root
// itself lacks them instead of checking that it has them.
func publicExport(t *testing.T, root string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(root, ".public-export"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// tracked lists the files of root that git tracks and pattern matches.
func tracked(t *testing.T, root, pattern string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", root, "ls-files", "--", pattern).Output()
	if err != nil {
		t.Fatalf("git ls-files %s: %v", pattern, err)
	}
	return string(out)
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// Every internal note named in the export rules exists here and is missing
// there; the downloads record loses its corpus section and the corpus
// directory is not named.
func TestExportPublicLeavesOutTheCorpusTraces(t *testing.T) {
	root := repoRoot(t)
	dest := filepath.Join(t.TempDir(), "public")
	exportPublic(t, nil, dest)
	public := publicExport(t, root)
	if !publicExport(t, dest) {
		t.Error("the export has no .public-export")
	}
	if public && tracked(t, root, ".public-export") == "" {
		t.Error(".public-export exists here but is not tracked")
	}
	for _, pattern := range []string{
		"_to_delete/*",
		"docs/notes/defter.md",
		"docs/notes/review-*",
		"docs/notes/denetim-*",
		"docs/notes/olcum-benchmark-*",
		"docs/notes/olcum-insan-gerekli-korpus.md",
		"docs/notes/olcum-korpus-rw-manifest.md",
		"docs/notes/olcum-korpus-rw-ilk-*",
	} {
		in := tracked(t, root, pattern)
		switch {
		case public && in != "":
			t.Errorf("the public copy tracks %s", strings.TrimSpace(in))
		case !public && in == "":
			t.Errorf("nothing tracked matches %s, so its absence proves nothing", pattern)
			continue
		}
		if left, err := filepath.Glob(filepath.Join(dest, filepath.FromSlash(pattern))); err != nil || len(left) != 0 {
			t.Errorf("exported %s: %v %v", pattern, left, err)
		}
	}
	src, err := os.ReadFile(filepath.Join(root, "docs", "notes", "indirmeler.md"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(filepath.Join(dest, "docs", "notes", "indirmeler.md"))
	if err != nil {
		t.Fatal(err)
	}
	if public == strings.Contains(string(src), "korpusta:") || strings.Contains(string(pub), "korpusta:") {
		t.Error("the corpus packages of docs/notes/indirmeler.md are not left out")
	}
	if !strings.Contains(string(pub), "## 24.12.2026 — BSI kaynakları") {
		t.Error("the export dropped the sections after the corpus one")
	}
	walkRoot := dest
	if public {
		walkRoot = root
	}
	err = filepath.WalkDir(walkRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != walkRoot && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "bin") {
				return filepath.SkipDir
			}
			return nil
		}
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a file of the export or of the public copy
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), "pqtrail-corpus-"+"rw") {
			t.Errorf("%s names the corpus directory", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// --sync makes the tracked files of a git work tree equal to the export. A file
// that the export does not have is moved out, not deleted; untracked files and
// history stay.
func TestExportPublicSync(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "public")
	exportPublic(t, nil, dest)
	git(t, dest, "init", "-q")
	if err := os.WriteFile(filepath.Join(dest, "stale.txt"), []byte("gone from the source\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "README.md"), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, dest, "add", "-A")
	git(t, dest, "commit", "-q", "-m", "old")
	if err := os.WriteFile(filepath.Join(dest, ".git", "info", "exclude"), []byte("build/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dest, "build"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "build", "out"), []byte("ignored\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	moved := filepath.Join(t.TempDir(), "moved")
	exportPublic(t, []string{"PUBLIC_SYNC_MOVED_TO=" + moved}, "--sync", dest)
	if _, err := os.Stat(filepath.Join(dest, "stale.txt")); !os.IsNotExist(err) {
		t.Errorf("stale.txt is still there: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(moved, "stale.txt")); err != nil || string(b) != "gone from the source\n" {
		t.Errorf("stale.txt was not moved: %q %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "README.md")); err != nil || string(b) == "old\n" {
		t.Errorf("README.md was not updated: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "build", "out")); err != nil {
		t.Errorf("an ignored file was touched: %v", err)
	}
	status := git(t, dest, "status", "--porcelain")
	if !strings.Contains(status, " D stale.txt") || !strings.Contains(status, " M README.md") {
		t.Errorf("status after sync:\n%s", status)
	}
	if n := strings.TrimSpace(git(t, dest, "rev-list", "--count", "HEAD")); n != "1" {
		t.Errorf("sync committed: %s commits", n)
	}

	// A second sync needs a clean work tree.
	root := repoRoot(t)
	cmd := exec.Command("bash", filepath.Join(root, "scripts", "export-public.sh"), "--sync", dest)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "PUBLIC_SYNC_MOVED_TO="+moved)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "needs a clean work tree") {
		t.Errorf("sync into a changed work tree: %v\n%s", err, out)
	}
}
