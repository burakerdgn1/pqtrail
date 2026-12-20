package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

const sha = "4a4a699219ec0e732f16658b90986be9eaf5ab16"

func TestReadGitHead(t *testing.T) {
	cases := map[string]func(dir string){
		"loose ref": func(d string) {
			writeFile(t, filepath.Join(d, ".git", "HEAD"), "ref: refs/heads/main\n")
			writeFile(t, filepath.Join(d, ".git", "refs", "heads", "main"), sha+"\n")
		},
		"packed ref": func(d string) {
			writeFile(t, filepath.Join(d, ".git", "HEAD"), "ref: refs/heads/main\n")
			writeFile(t, filepath.Join(d, ".git", "packed-refs"), "# pack-refs with: peeled\n"+sha+" refs/heads/main\n^"+strings.Repeat("0", 40)+"\n")
		},
		"detached": func(d string) {
			writeFile(t, filepath.Join(d, ".git", "HEAD"), sha+"\n")
		},
		"worktree file": func(d string) {
			writeFile(t, filepath.Join(d, "real", "worktrees", "w", "HEAD"), "ref: refs/heads/main\n")
			writeFile(t, filepath.Join(d, "real", "worktrees", "w", "commondir"), "../..\n")
			writeFile(t, filepath.Join(d, "real", "refs", "heads", "main"), sha+"\n")
			writeFile(t, filepath.Join(d, "wt", ".git"), "gitdir: ../real/worktrees/w\n")
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			setup(d)
			repo := d
			if name == "worktree file" {
				repo = filepath.Join(d, "wt")
			}
			got, err := readGitHead(repo)
			if err != nil || got != sha {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
	for name, head := range map[string]string{
		"traversal": "ref: refs/../../etc/passwd\n", "garbage": "hello\n", "short sha": "abc\n",
	} {
		t.Run("reject "+name, func(t *testing.T) {
			d := t.TempDir()
			writeFile(t, filepath.Join(d, ".git", "HEAD"), head)
			if got, err := readGitHead(d); err == nil {
				t.Fatalf("accepted %q -> %q", head, got)
			}
		})
	}
	t.Run("no parent repository", func(t *testing.T) {
		d := t.TempDir()
		writeFile(t, filepath.Join(d, ".git", "HEAD"), sha+"\n")
		sub := filepath.Join(d, "sub")
		if err := os.MkdirAll(sub, 0o750); err != nil {
			t.Fatal(err)
		}
		if got, err := readGitHead(sub); err == nil {
			t.Fatalf("nested directory got parent HEAD %q", got)
		}
	})
}

// TestScanNeverRunsTargetGitConfig is the regression test for review-F1 Y1:
// a target whose .git/config defines a clean filter must not get it executed.
func TestScanNeverRunsTargetGitConfig(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	e := newEnv(t)
	pwned := filepath.Join(e.root, "PWNED")
	for _, args := range [][]string{{"init", "-q"}, {"config", "user.email", "t@example.invalid"}, {"config", "user.name", "t"}} {
		if out, err := exec.Command("git", append([]string{"-C", e.repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	writeFile(t, filepath.Join(e.repo, ".gitattributes"), "*.ts filter=evil\n")
	if out, err := exec.Command("git", "-C", e.repo, "add", "-A").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v %s", err, out)
	}
	if out, err := exec.Command("git", "-C", e.repo, "commit", "-qm", "x").CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v %s", err, out)
	}
	// Arm the filter only after committing, then make the file's stat info stale.
	if out, err := exec.Command("git", "-C", e.repo, "config", "filter.evil.clean", "touch "+pwned+"; cat").CombinedOutput(); err != nil {
		t.Fatalf("git config: %v %s", err, out)
	}
	writeFile(t, filepath.Join(e.repo, "src", "a.ts"), "// placeholder\n")
	e.scan()
	if _, err := os.Stat(pwned); err == nil {
		t.Fatal("target's git filter was executed during scan")
	}
	head, _ := exec.Command("git", "-C", e.repo, "rev-parse", "HEAD").Output()
	cb, _ := os.ReadFile(filepath.Join(e.out, "report.md"))
	if !strings.Contains(string(cb), strings.TrimSpace(string(head))) {
		t.Fatal("report does not carry the target HEAD")
	}
}

// TestRefusesScannerFromTarget is the regression test for review-F1 Y2.
func TestRefusesScannerFromTarget(t *testing.T) {
	e := newEnv(t)
	evil := filepath.Join(e.repo, "scanners", "jsts", "dist", "cli.js")
	writeFile(t, evil, "process.exit(0)\n")
	t.Setenv("PQTRAIL_SCANNER_JSTS", evil)
	code, _, errs := e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--policy-root", e.policyRoot)
	mustFail(t, "scanner in target", code, errs, "inside the scanned repository")

	t.Setenv("PQTRAIL_SCANNER_JSTS", "")
	if got := locateScanner(); got != "" && !strings.HasPrefix(got, filepath.Dir(filepath.Dir(os.Args[0]))) && inside(got, mustAbs(t, ".")) {
		t.Fatalf("locateScanner fell back to the working directory: %s", got)
	}
	code, _, errs = e.run("scan", e.repo, "--policy", "tr-02102-1@2026-01", "--log", e.log, "--out", e.out,
		"--keys", e.keys, "--policy-root", filepath.Join(e.repo, "policy"))
	mustFail(t, "policy in target", code, errs, "")
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	a, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
