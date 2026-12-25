package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// jstsCopy copies package-lock.json and node_modules/typescript of the
// scanner into a new directory.
func jstsCopy(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "scanners", "jsts")
	dst := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dst, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"-p", filepath.Join(src, "package-lock.json"), dst},
		{"-Rp", filepath.Join(src, "node_modules", "typescript"), filepath.Join(dst, "node_modules")},
	} {
		if out, err := exec.Command("cp", args...).CombinedOutput(); err != nil {
			t.Fatalf("cp %v: %v %s", args, err, out)
		}
	}
	return dst
}

func verifyTypescript(dir string) (string, error) {
	cmd := exec.Command("bash", filepath.Join("..", "..", "scripts", "verify-typescript.sh"))
	cmd.Env = append(os.Environ(), "PQTRAIL_JSTS_DIR="+dir)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func editFile(t *testing.T, path string, edit func([]byte) []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, edit(raw), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyTypescript(t *testing.T) {
	t.Parallel()
	const lockIntegrity = `"integrity": "sha512-y2Tv`
	for name, tc := range map[string]struct {
		edit func(t *testing.T, dir string)
		want string
	}{
		"installed as locked": {func(*testing.T, string) {}, "verify-typescript: OK"},
		"a changed file": {func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, "node_modules", "typescript", "lib", "typescript.js"),
				func(b []byte) []byte { return append(b, "\n// changed\n"...) })
		}, "differs from the tarball"},
		"an added file": {func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "node_modules", "typescript", "extra.js"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "differs from the tarball"},
		"another integrity": {func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, "package-lock.json"), func(b []byte) []byte {
				if !bytes.Contains(b, []byte(lockIntegrity)) {
					t.Fatal("the lockfile does not have the typescript 6.0.3 integrity")
				}
				return bytes.Replace(b, []byte(lockIntegrity), []byte(`"integrity": "sha512-AAAA`), 1)
			})
		}, "package-lock.json has sha512-AAAA"},
		"another registry": {func(t *testing.T, dir string) {
			editFile(t, filepath.Join(dir, "package-lock.json"), func(b []byte) []byte {
				return bytes.Replace(b, []byte("https://registry.npmjs.org/typescript/-/"), []byte("https://example.org/typescript/-/"), 1)
			})
		}, "not to registry.npmjs.org"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := jstsCopy(t)
			tc.edit(t, dir)
			out, err := verifyTypescript(dir)
			if !strings.Contains(out, tc.want) {
				t.Fatalf("output %q, want %q", out, tc.want)
			}
			if ok := tc.want == "verify-typescript: OK"; ok != (err == nil) {
				t.Fatalf("err %v for %q", err, out)
			}
		})
	}
}
