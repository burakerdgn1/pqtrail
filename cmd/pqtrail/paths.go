package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// realAbs returns p as an absolute path with every symbolic link resolved up
// to its nearest existing ancestor; components that do not exist yet are
// appended unchanged. A dangling link is an error: creating p would create
// the link's target. Use the returned path afterwards, not p, so that what
// was checked is what is opened (review-F2 A8).
func realAbs(p string) (string, error) {
	cur, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	rest := ""
	for {
		_, err := os.Lstat(cur) // #nosec G703 -- resolves operator-named paths; nothing is opened
		if err == nil {
			break
		}
		parent := filepath.Dir(cur)
		if !errors.Is(err, fs.ErrNotExist) || parent == cur {
			return "", err
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
	r, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", err
	}
	return filepath.Join(r, rest), nil
}

// inside reports whether p is dir or lies below it. Existing ancestors are
// compared by file identity, not by name: on a case-insensitive file system
// two spellings name the same directory.
func inside(p, dir string) bool {
	if rel, err := filepath.Rel(dir, p); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return true
	}
	ds, err := os.Stat(dir) // #nosec G703 -- identity check only
	if err != nil {
		return false
	}
	for d := p; ; d = filepath.Dir(d) {
		if st, err := os.Stat(d); err == nil && os.SameFile(st, ds) {
			return true
		}
		if d == filepath.Dir(d) {
			return false
		}
	}
}
