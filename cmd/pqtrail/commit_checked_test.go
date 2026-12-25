package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// checkedRepo is a repository of its own with one commit. recipe is the body of
// its `make check`.
type checkedRepo struct {
	t      *testing.T
	dir    string
	script string
	env    []string
}

func newCheckedRepo(t *testing.T, recipe string) *checkedRepo {
	t.Helper()
	r := &checkedRepo{
		t: t, dir: t.TempDir(),
		script: filepath.Join(repoRoot(t), "scripts", "commit-checked.sh"),
	}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") && !strings.HasPrefix(kv, "GOVULN_") {
			r.env = append(r.env, kv)
		}
	}
	r.env = append(r.env,
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.test",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.test")
	r.write("Makefile", "GOVULNCHECK := false\n.PHONY: check\ncheck:\n\t"+recipe+"\n")
	r.write("a.txt", "a\n")
	r.git("init", "-q", "-b", "main")
	r.git("add", ".")
	r.git("commit", "-q", "-m", "first")
	return r
}

func (r *checkedRepo) write(name, body string) {
	r.t.Helper()
	p := filepath.Join(r.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *checkedRepo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir, cmd.Env = r.dir, r.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *checkedRepo) commit(env []string, args ...string) (string, bool) {
	r.t.Helper()
	cmd := exec.Command("bash", append([]string{r.script}, args...)...)
	cmd.Dir, cmd.Env = r.dir, append(append([]string{}, r.env...), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

func (r *checkedRepo) subjects() string {
	r.t.Helper()
	return r.git("log", "--format=%s", "--reverse")
}

func TestCommitCheckedRefusesARedCheck(t *testing.T) {
	for name, env := range map[string][]string{
		"plain":                       nil,
		"make told to ignore errors":  {"MAKEFLAGS=i"},
		"make told to run nothing":    {"MAKEFLAGS=n"},
		"GNU make flags":              {"GNUMAKEFLAGS=-n"},
		"govulncheck allowed to skip": {"GOVULN_OFFLINE_OK=1"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newCheckedRepo(t, "@echo ran; exit 3")
			r.write("a.txt", "b\n")
			r.git("add", "a.txt")
			staged := r.git("write-tree")
			out, ok := r.commit(env, "-m", "second")
			if ok || !strings.Contains(out, "make check failed") || !strings.Contains(out, "ran\n") {
				t.Fatalf("ok=%v, want a refusal after the check:\n%s", ok, out)
			}
			if got := r.subjects(); got != "first" {
				t.Fatalf("commits after a red check: %s", got)
			}
			if got := r.git("write-tree"); got != staged {
				t.Fatal("the refusal changed the index")
			}
			if got := r.git("stash", "list"); got != "" {
				t.Fatalf("stash used: %s", got)
			}
		})
	}
}

// A function called make, from BASH_ENV, must not stand in for the check.
func TestCommitCheckedRunsTheRealMake(t *testing.T) {
	r := newCheckedRepo(t, "@exit 3")
	r.write("a.txt", "b\n")
	r.git("add", "a.txt")
	env := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(env, []byte("make() { true; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, ok := r.commit([]string{"BASH_ENV=" + env}, "-m", "second"); ok {
		t.Fatalf("committed:\n%s", out)
	}
}

// go-test.sh must fail when a part fails, and must not lose tests to SHARDS.
func TestGoTestScript(t *testing.T) {
	bin := t.TempDir()
	fake := `#!/bin/bash
case "$*" in
  "list ./...") printf 'pqtrail/a\npqtrail/cmd/pqtrail\n' ;;
  *-list*) printf 'TestA\nTestB\nFuzzC\nTestD\nok x\n' ;;
  *) echo "ran $*"; [[ "$*" != *"$FAIL_ON"* ]] ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(fake), 0o700); err != nil { // #nosec G306 -- a test's fake tool must be executable
		t.Fatal(err)
	}
	for _, tc := range []struct {
		shards, failOn string
		ok             bool
	}{
		{"", "nothing", true}, {"1", "nothing", true}, {"9", "nothing", true},
		{"", "TestB", false}, {"", "FuzzC", false}, {"", "pqtrail/a", false},
		{"0", "nothing", false}, {"-1", "nothing", false}, {"4-1", "nothing", false}, {"x", "nothing", false},
	} {
		cmd := exec.Command("bash", filepath.Join(repoRoot(t), "scripts", "go-test.sh"))
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "SHARDS="+tc.shards, "FAIL_ON="+tc.failOn)
		out, err := cmd.CombinedOutput()
		if (err == nil) != tc.ok {
			t.Errorf("SHARDS=%q, failing %s: %v\n%s", tc.shards, tc.failOn, err, out)
		}
		for _, name := range []string{"TestA", "TestB", "FuzzC", "TestD"} {
			if n := strings.Count(string(out), name); tc.ok && n != 1 {
				t.Errorf("SHARDS=%q: %s ran %d times\n%s", tc.shards, name, n, out)
			}
		}
	}
}

func TestCommitCheckedCommitsTheStagedTree(t *testing.T) {
	r := newCheckedRepo(t, "@true")
	r.write("a.txt", "b\n")
	r.git("add", "a.txt")
	r.write("_to_delete/old.txt", "left alone\n")
	out, ok := r.commit(nil, "-m", "second\n\nBody.")
	if !ok || !strings.Contains(out, "make check is green after") {
		t.Fatalf("ok=%v:\n%s", ok, out)
	}
	if got := r.git("log", "-1", "--format=%B"); got != "second\n\nBody." {
		t.Fatalf("message %q", got)
	}
	if got := r.git("status", "--porcelain"); got != "?? _to_delete/" {
		t.Fatalf("status %q", got)
	}
}

// One green run may cover several commits, but only if the last one holds the
// tree the check ran on.
func TestCommitCheckedSeveralCommitsOneRun(t *testing.T) {
	r := newCheckedRepo(t, "@echo ran")
	r.write("b.txt", "b\n")
	r.write("a.txt", "changed\n")
	r.git("mv", "Makefile", "GNUmakefile")

	args := []string{"-m", "second", "b.txt", "--next", "-m", "third", "a.txt"}
	out, ok := r.commit(nil, args...)
	if ok || !strings.Contains(out, "GNUmakefile") || strings.Contains(out, "ran\n") {
		t.Fatalf("ok=%v, want a refusal that names the file left out, before the check:\n%s", ok, out)
	}
	if got := r.subjects(); got != "first" {
		t.Fatalf("commits: %s", got)
	}

	out, ok = r.commit(nil, append(args, "Makefile", "GNUmakefile")...)
	if !ok || strings.Count(out, "ran\n") != 1 {
		t.Fatalf("ok=%v, want one run:\n%s", ok, out)
	}
	if got := r.subjects(); got != "first\nsecond\nthird" {
		t.Fatalf("commits: %s", got)
	}
	if got := r.git("show", "--format=", "--name-only", "HEAD~1"); got != "b.txt" {
		t.Fatalf("second commit holds %s", got)
	}
	if got := r.git("status", "--porcelain"); got != "" {
		t.Fatalf("left over: %s", got)
	}
}

func TestCommitCheckedRefusesAnotherTree(t *testing.T) {
	t.Run("unstaged change", func(t *testing.T) {
		r := newCheckedRepo(t, "@true")
		r.write("b.txt", "b\n")
		r.git("add", "b.txt")
		r.write("a.txt", "the check would need this\n")
		if out, ok := r.commit(nil, "-m", "second"); ok || !strings.Contains(out, "a.txt") {
			t.Fatalf("ok=%v:\n%s", ok, out)
		}
	})
	t.Run("untracked file", func(t *testing.T) {
		r := newCheckedRepo(t, "@true")
		r.write("a.txt", "b\n")
		r.git("add", "a.txt")
		r.write("new.txt", "forgotten\n")
		if out, ok := r.commit(nil, "-m", "second"); ok || !strings.Contains(out, "new.txt") {
			t.Fatalf("ok=%v:\n%s", ok, out)
		}
	})
	t.Run("changed during the check", func(t *testing.T) {
		r := newCheckedRepo(t, "@echo later > a.txt")
		r.write("a.txt", "b\n")
		r.git("add", "a.txt")
		if out, ok := r.commit(nil, "-m", "second"); ok || !strings.Contains(out, "changed during the check") {
			t.Fatalf("ok=%v:\n%s", ok, out)
		}
	})
	t.Run("unreadable file next to a forgotten one", func(t *testing.T) {
		r := newCheckedRepo(t, "@true")
		r.write("a.txt", "b\n")
		r.git("add", "a.txt")
		r.write("locked.txt", "x\n")
		r.write("new.txt", "forgotten\n")
		if err := os.Chmod(filepath.Join(r.dir, "locked.txt"), 0); err != nil {
			t.Fatal(err)
		}
		if out, ok := r.commit(nil, "-m", "second"); ok || !strings.Contains(out, "cannot be read") {
			t.Fatalf("ok=%v:\n%s", ok, out)
		}
	})
	t.Run("ignored file that the check sees", func(t *testing.T) {
		r := newCheckedRepo(t, "@true")
		r.write(".gitignore", "keys/\nbin/\n")
		r.git("add", ".gitignore")
		r.write("bin/built", "x\n") // a build output is no reason to refuse
		r.write("internal/keys/keys.go", "package keys\n")
		if out, ok := r.commit(nil, "-m", "second"); ok || !strings.Contains(out, "internal/keys/") || strings.Contains(out, "bin/") {
			t.Fatalf("ok=%v:\n%s", ok, out)
		}
	})
	t.Run("installed packages in a fixture", func(t *testing.T) {
		r := newCheckedRepo(t, "@true")
		r.write(".gitignore", "node_modules/\n")
		r.git("add", ".gitignore")
		r.write("scanners/jsts/package.json", "{}")
		r.git("add", "scanners/jsts/package.json")
		r.write("scanners/jsts/node_modules/x/index.js", "x\n")
		r.write("corpus/s1/node_modules/dep/index.js", "x\n")
		r.write("corpus/s1/a.js", "x\n")
		r.git("add", "corpus/s1/a.js")
		if out, ok := r.commit(nil, "-m", "second"); ok || !strings.Contains(out, "corpus/s1/node_modules/") || strings.Contains(out, "scanners/jsts/") {
			t.Fatalf("ok=%v:\n%s", ok, out)
		}
	})
	t.Run("ignored file made by the check", func(t *testing.T) {
		r := newCheckedRepo(t, "@mkdir -p internal/keys && echo x > internal/keys/x.go")
		r.write(".gitignore", "keys/\n")
		r.git("add", ".gitignore")
		if out, ok := r.commit(nil, "-m", "second"); ok || !strings.Contains(out, "internal/keys/") {
			t.Fatalf("ok=%v:\n%s", ok, out)
		}
	})
	for _, flag := range []string{"--skip-worktree", "--assume-unchanged"} {
		t.Run("hidden change "+flag, func(t *testing.T) {
			r := newCheckedRepo(t, "@true")
			r.write("b.txt", "b\n")
			r.git("add", "b.txt")
			r.git("update-index", flag, "a.txt")
			r.write("a.txt", "the check would see this\n")
			if out, ok := r.commit(nil, "-m", "second"); ok || !strings.Contains(out, "a.txt") {
				t.Fatalf("ok=%v:\n%s", ok, out)
			}
		})
	}
	t.Run("nothing staged", func(t *testing.T) {
		r := newCheckedRepo(t, "@true")
		if out, ok := r.commit(nil, "-m", "second"); ok || !strings.Contains(out, "nothing is staged") {
			t.Fatalf("ok=%v:\n%s", ok, out)
		}
	})
}

func TestCommitCheckedMarksASkippedGovulncheck(t *testing.T) {
	r := newCheckedRepo(t, "$(GOVULNCHECK)")
	r.write("a.txt", "b\n")
	r.git("add", "a.txt")
	if out, ok := r.commit(nil, "-m", "second"); ok {
		t.Fatalf("the failing govulncheck passed:\n%s", out)
	}
	if out, ok := r.commit([]string{"GOVULN_OFFLINE_OK=1"}, "-m", "second\n\nBody."); !ok {
		t.Fatalf("refused:\n%s", out)
	}
	want := "second [govulncheck skipped: offline]\n\nBody."
	if got := r.git("log", "-1", "--format=%B"); got != want {
		t.Fatalf("message %q, want %q", got, want)
	}
}

func TestCommitCheckedCompletesAMerge(t *testing.T) {
	r := newCheckedRepo(t, "@true")
	r.git("checkout", "-q", "-b", "side")
	r.write("b.txt", "b\n")
	r.git("add", "b.txt")
	r.git("commit", "-q", "-m", "side")
	r.git("checkout", "-q", "main")
	r.git("merge", "-q", "--no-ff", "--no-commit", "side")
	if out, ok := r.commit(nil, "-m", "merge side"); !ok {
		t.Fatalf("refused:\n%s", out)
	}
	if got := r.git("log", "-1", "--format=%P"); len(strings.Fields(got)) != 2 {
		t.Fatalf("parents %q, want two", got)
	}
}
