package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// readGitHead returns the commit HEAD points to in repo/.git, reading the
// repository files directly. pqtrail never runs git on the target: a
// target's .git/config can make git execute commands (core.fsmonitor,
// filter.<x>.clean, …), see docs/notes/review-F1.md Y1. Only repo/.git is
// consulted, never a parent directory's repository.
func readGitHead(repo string) (string, error) {
	gitDir, err := resolveGitDir(repo)
	if err != nil {
		return "", err
	}
	common := gitDir
	if c, err := readSmall(filepath.Join(gitDir, "commondir")); err == nil {
		c = strings.TrimSpace(c)
		if !filepath.IsAbs(c) {
			c = filepath.Join(gitDir, c)
		}
		common = c
	}
	head, err := readSmall(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return "", err
	}
	head = strings.TrimSpace(head)
	for depth := 0; depth < 5; depth++ {
		if isObjectID(head) {
			return head, nil
		}
		ref, ok := strings.CutPrefix(head, "ref: ")
		if !ok || !validRef(ref) {
			return "", errors.New("git: malformed HEAD")
		}
		next, err := lookupRef(gitDir, common, ref)
		if err != nil {
			return "", err
		}
		head = next
	}
	return "", errors.New("git: symbolic ref chain too long")
}

var (
	objectIDRe = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	refRe      = regexp.MustCompile(`^refs/[A-Za-z0-9._/-]+$`)
)

func isObjectID(s string) bool { return objectIDRe.MatchString(s) }

func validRef(r string) bool {
	return refRe.MatchString(r) && !strings.Contains(r, "..") && !strings.Contains(r, "//") && !strings.HasSuffix(r, "/")
}

func resolveGitDir(repo string) (string, error) {
	p := filepath.Join(repo, ".git")
	st, err := os.Lstat(p) // #nosec G703 -- .git of the operator-named target
	if err != nil {
		return "", err
	}
	if st.IsDir() {
		return p, nil
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("git: .git is neither a directory nor a file")
	}
	// Worktree or submodule: "gitdir: <path>".
	s, err := readSmall(p)
	if err != nil {
		return "", err
	}
	dir, ok := strings.CutPrefix(strings.TrimSpace(s), "gitdir: ")
	if !ok || dir == "" {
		return "", errors.New("git: malformed .git file")
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(repo, dir)
	}
	return dir, nil
}

func lookupRef(gitDir, common, ref string) (string, error) {
	for _, base := range []string{gitDir, common} {
		if s, err := readSmall(filepath.Join(base, filepath.FromSlash(ref))); err == nil {
			return strings.TrimSpace(s), nil
		}
	}
	// Lstat first: opening a FIFO would block for ever (review-F2 A10).
	packed := filepath.Join(common, "packed-refs")
	if st, err := os.Lstat(packed); err != nil || !st.Mode().IsRegular() {
		return "", errors.New("git: ref " + ref + " not found")
	}
	f, err := os.Open(packed) // #nosec G304 -- fixed name under the target's git dir
	if err != nil {
		return "", errors.New("git: ref " + ref + " not found")
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<20))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "^") {
			continue
		}
		id, name, ok := strings.Cut(line, " ")
		if ok && name == ref && isObjectID(id) {
			return id, nil
		}
	}
	return "", errors.New("git: ref " + ref + " not found")
}

// readSmall reads a regular file of at most 4 KiB without following a final symlink.
func readSmall(p string) (string, error) {
	st, err := os.Lstat(p) // #nosec G703 -- fixed name; regular files only
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() > 4096 {
		return "", errors.New("git: unexpected file " + filepath.Base(p))
	}
	b, err := os.ReadFile(p) // #nosec G304 G703 -- fixed names under the target's git dir
	if err != nil {
		return "", err
	}
	return string(bytes.TrimRight(b, "\x00")), nil
}

// gitDirOutside reports whether the target's HEAD is read from a directory
// outside the target (a worktree or submodule, or a .git file that points to
// another repository). The operator is told (review-F2 A11).
func gitDirOutside(repo string) bool {
	dir, err := resolveGitDir(repo)
	if err != nil {
		return false
	}
	dirs := []string{dir}
	if c, err := readSmall(filepath.Join(dir, "commondir")); err == nil {
		c = strings.TrimSpace(c)
		if !filepath.IsAbs(c) {
			c = filepath.Join(dir, c)
		}
		dirs = append(dirs, c)
	}
	for _, d := range dirs {
		if r, err := realAbs(d); err != nil || !inside(r, repo) {
			return true
		}
	}
	return false
}
