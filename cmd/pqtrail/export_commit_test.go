package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportSourceCommit(t *testing.T) {
	const commit = "0123456789abcdef0123456789abcdef01234567"
	root := t.TempDir()
	export := func(dir string, extra ...string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := run(append([]string{"export", "cbomkit", "--policy", "tr-02102-1@2026-01.2", "--date", "2026-12-25",
			"--policy-root", filepath.Join("..", "..", "policy"), "--out", filepath.Join(root, dir)}, extra...), &stdout, &stderr)
		return code, stderr.String()
	}
	for dir, extra := range map[string][]string{"with": {"--source-commit", commit}, "without": nil} {
		if code, errs := export(dir, extra...); code != 0 {
			t.Fatalf("%s: exit %d: %s", dir, code, errs)
		}
		readme, err := os.ReadFile(filepath.Join(root, dir, "README.md"))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := strings.Contains(string(readme), "--source-commit "+commit), extra != nil; got != want {
			t.Errorf("%s: README names the commit: %v, want %v", dir, got, want)
		}
	}
	for _, bad := range []string{"", "HEAD", commit[:12], strings.ToUpper(commit)} {
		if code, errs := export("bad", "--source-commit", bad); code == 0 || !strings.Contains(errs, "commit") {
			t.Errorf("--source-commit %q: exit %d: %s", bad, code, errs)
		}
		if _, err := os.Stat(filepath.Join(root, "bad")); err == nil {
			t.Fatalf("--source-commit %q: something was exported", bad)
		}
	}
}
