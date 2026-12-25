package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"pqtrail/internal/evidence"
	"pqtrail/internal/store"
)

// --diff-statement checks one statement. An option it would not apply is an
// error, so that nobody takes the diff check for the check they asked for.
func TestDiffStatementRejectsOtherOptions(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	diff := []string{"--diff-statement", missing, "--prev-bundle", missing, "--new-bundle", missing, "--log", missing, "--keys", missing}
	for _, tc := range []struct {
		names string
		args  []string
	}{
		{"bundle.json", []string{"bundle.json"}},
		{"--extract", []string{"--extract", missing}},
		{"--reevaluate", []string{"--reevaluate"}},
		{"--trust-root", []string{"--trust-root", "sha256:" + strings.Repeat("0", 64)}},
		{"--max-age", []string{"--max-age", "1h"}},
		{"--policy", []string{"--policy", "tr-02102-1@2026-01"}},
		{"--policy-root", []string{"--policy-root", missing}},
		{"--expect-commit", []string{"--expect-commit", "abc"}},
		{"--expect-target", []string{"--expect-target", "x"}},
		{"--allow-legacy", []string{"--allow-legacy"}},
		{"--max-evidence-skew", []string{"--max-evidence-skew", "1h"}},
	} {
		code, _, errs := runCLI(t, slices.Concat([]string{"verify"}, tc.args, diff)...)
		if first, _, _ := strings.Cut(errs, "\n"); code != 2 || !strings.Contains(first, tc.names) {
			t.Errorf("%s: exit %d, want 2 and its name: %s", tc.names, code, first)
		}
	}
	if code, _, errs := runCLI(t, append([]string{"verify"}, diff...)...); code != 1 {
		t.Errorf("without another option: exit %d, want 1 for the missing keys: %s", code, errs)
	}
}

func TestExtractNeedsNewOrEmptyDirectory(t *testing.T) {
	e := newEnv(t)
	e.scan()
	extracted := []string{"cbom.json", "evaluation.json", "report.md"}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, dir string)
		code  int
		want  []string
	}{
		{"missing", func(*testing.T, string) {}, 0, extracted},
		{"empty", func(t *testing.T, dir string) { mustMkdir(t, dir) }, 0, extracted},
		{"empty with its own mode", func(t *testing.T, dir string) {
			mustMkdir(t, dir)
			if err := os.Chmod(dir, 0o770); err != nil { // wider than the usual umask
				t.Fatal(err)
			}
		}, 0, extracted},
		{"old extraction", func(t *testing.T, dir string) {
			mustMkdir(t, dir)
			if err := os.WriteFile(filepath.Join(dir, "cbom.json"), []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 2, []string{"cbom.json"}},
		{"file", func(t *testing.T, dir string) {
			mustMkdir(t, filepath.Dir(dir))
			if err := os.WriteFile(dir, []byte("old"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, 2, nil},
		{"working directory", func(t *testing.T, dir string) { mustMkdir(t, dir); t.Chdir(dir) }, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent := filepath.Join(t.TempDir(), "parent")
			dir := filepath.Join(parent, "extracted")
			tc.setup(t, dir)
			code, _, errs := e.verify(e.bundlePath(), "--extract", dir)
			if code != tc.code {
				t.Fatalf("exit %d, want %d: %s", code, tc.code, errs)
			}
			if tc.name == "file" {
				if got := string(mustRead(t, dir)); got != "old" {
					t.Fatalf("file changed to %q", got)
				}
				return
			}
			if got := listDir(t, dir); !slices.Equal(got, tc.want) {
				t.Errorf("target holds %q, want %q", got, tc.want)
			}
			if info, err := os.Stat(dir); tc.name == "empty with its own mode" && (err != nil || info.Mode().Perm() != 0o770) {
				t.Errorf("the directory's mode changed: %v %v", info.Mode(), err)
			}
			if tc.name == "old extraction" && string(mustRead(t, filepath.Join(dir, "cbom.json"))) != "old" {
				t.Error("an existing file was replaced")
			}
			if got := listDir(t, parent); !slices.Equal(got, []string{"extracted"}) {
				t.Errorf("left next to the target: %q", got)
			}
		})
	}
}

// A write that fails half way leaves neither a partial set nor a staging
// directory.
func TestWriteNewDirIsAllOrNothing(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "extracted")
	err := writeNewDir(dir, map[string][]byte{"a.json": []byte("a"), "no-such-dir/b.json": []byte("b")})
	if err == nil {
		t.Fatal("a failed write was not reported")
	}
	if got := listDir(t, parent); len(got) != 0 {
		t.Errorf("left behind: %q", got)
	}
}

func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A rebuild cannot know whether a consumed patch was written, so it counts it
// as applied. The operator must see how many approvals that closed.
func TestServerRebuildReportsPatchesCountedAsApplied(t *testing.T) {
	f := newApplyFixture(t)
	request, err := evidence.ParseEnvelope(f.request(t))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := evidence.LoadSigner(f.wit.keys)
	if err != nil {
		t.Fatal(err)
	}
	lg, err := evidence.OpenLog(t.Context(), f.wit.logDir, signer)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture has logged the consumption already.
	if _, err := lg.AppendEnvelope(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	if err := lg.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	fresh := appDatabase(t, t.Context())
	st, err := store.Open(t.Context(), fresh)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	for i, want := range []string{"counted as applied: 1", "counted as applied: 0"} {
		code, out, errs := runCLI(t, "server", "rebuild", "--database-url", fresh, "--log", f.wit.logDir)
		if code != 0 || !strings.Contains(out, "rebuilt 2\n") || !strings.Contains(out, want) {
			t.Errorf("run %d: exit %d, want %q: %s%s", i+1, code, want, out, errs)
		}
	}
}
