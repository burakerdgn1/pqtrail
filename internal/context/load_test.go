package bomcontext

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const minimal = `{"version":"pqtrail-context/v0.1","quantumThreatYear":2033}`

func write(t *testing.T, p, s string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func link(t *testing.T, dest, name string) string {
	t.Helper()
	if err := os.Symlink(dest, name); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	in := write(t, filepath.Join(repo, "sub", "ctx.json"), minimal)
	out := write(t, filepath.Join(dir, "ops", "ctx.json"), minimal)
	// Name prefix of the target, but a different directory.
	sibling := write(t, filepath.Join(dir, "repo-ops", "ctx.json"), minimal)
	repoLink := link(t, repo, filepath.Join(dir, "repolink"))

	accepted := map[string]string{
		"outside":            out,
		"sibling prefix":     sibling,
		"symlink outside":    link(t, out, filepath.Join(dir, "l-out")),
		"relative symlink":   link(t, filepath.Join("ops", "ctx.json"), filepath.Join(dir, "l-rel")),
		"lexical dotdot out": repo + "/../ops/ctx.json",
	}
	for name, p := range accepted {
		for _, target := range []string{repo, repoLink} {
			f, err := Load(p, target)
			if err != nil {
				t.Errorf("%s (target %s): %v", name, target, err)
			} else if ThreatYear(f) != 2033 {
				t.Errorf("%s: wrong file", name)
			}
		}
	}

	escape := link(t, out, filepath.Join(repo, "escape"))
	rejected := map[string]string{
		"inside":                  in,
		"symlink to inside":       link(t, in, filepath.Join(dir, "l-in")),
		"symlinked directory":     filepath.Join(link(t, filepath.Join(repo, "sub"), filepath.Join(dir, "l-dir")), "ctx.json"),
		"through repo link":       filepath.Join(repoLink, "sub", "ctx.json"),
		"target link to outside":  escape,
		"chain through target":    link(t, escape, filepath.Join(dir, "l-chain")),
		"dotdot in link":          link(t, "ops/../repo/sub/ctx.json", filepath.Join(dir, "l-dots")),
		"outside then back again": filepath.Join(dir, "ops") + "/../repo/sub/ctx.json",
	}
	for name, p := range rejected {
		for _, target := range []string{repo, repoLink} {
			if _, err := Load(p, target); !errors.Is(err, ErrInsideTarget) {
				t.Errorf("%s (target %s): err = %v, want ErrInsideTarget", name, target, err)
			}
		}
	}

	// Case-insensitive file systems: another spelling is the same directory.
	upper := filepath.Join(dir, "REPO", "sub", "ctx.json")
	if _, err := os.Stat(upper); err == nil {
		if _, err := Load(upper, repo); !errors.Is(err, ErrInsideTarget) {
			t.Errorf("case variant: %v", err)
		}
	}
}

func TestLoadErrors(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	ok := write(t, filepath.Join(dir, "ok.json"), minimal)
	loop := link(t, "loop", filepath.Join(dir, "loop"))
	big := write(t, filepath.Join(dir, "big.json"), minimal+strings.Repeat(" ", MaxBytes))
	for name, c := range map[string][2]string{
		"missing file":     {filepath.Join(dir, "nope"), repo},
		"missing target":   {ok, filepath.Join(dir, "nope")},
		"target is a file": {ok, ok},
		"directory":        {t.TempDir(), repo},
		"symlink loop":     {loop, repo},
		"too large":        {big, repo},
		"not json":         {write(t, filepath.Join(dir, "bad"), "x"), repo},
	} {
		if _, err := Load(c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Exactly MaxBytes is allowed.
	edge := write(t, filepath.Join(dir, "edge.json"), minimal+strings.Repeat(" ", MaxBytes-len(minimal)))
	if _, err := Load(edge, repo); err != nil {
		t.Errorf("MaxBytes: %v", err)
	}
	f, err := Load("", repo)
	if err != nil || ThreatYear(f) != 2030 {
		t.Errorf("empty path: %+v %v", f, err)
	}
}
