package bomcontext

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// ErrInsideTarget is returned by Load when the context file belongs to the
// scanned repository.
var ErrInsideTarget = errors.New("context file is inside the scanned repository; the target must not supply its own context")

// maxLinks bounds symlink resolution, like the kernel's ELOOP limit.
const maxLinks = 40

// Load reads and parses the context file at path. targetDir is the scanned
// repository: the file is rejected with ErrInsideTarget when its path, or any
// directory or symlink passed while resolving it, lies in targetDir, so the
// target can neither hold the file nor choose which file is read. An empty
// path returns Default().
func Load(path, targetDir string) (*File, error) {
	if path == "" {
		return Default(), nil
	}
	target, err := os.Stat(targetDir)
	if err != nil {
		return nil, fmt.Errorf("context: target: %w", err)
	}
	if !target.IsDir() {
		return nil, fmt.Errorf("context: target %s is not a directory", targetDir)
	}
	real, err := resolveOutside(path, target)
	if err != nil {
		return nil, fmt.Errorf("context: %s: %w", path, err)
	}
	// Checked before opening: opening a FIFO would block.
	if fi, err := os.Lstat(real); err != nil {
		return nil, fmt.Errorf("context: %w", err)
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("context: %s is not a regular file", path)
	}
	f, err := os.Open(real) // #nosec G304 -- operator-supplied path, checked above
	if err != nil {
		return nil, fmt.Errorf("context: %w", err)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("context: read %s: %w", path, err)
	}
	return Parse(raw)
}

// resolveOutside resolves all symlinks of path one component at a time and
// fails as soon as a visited directory is target. Directories are compared
// by identity (os.SameFile), which also covers case-insensitive file systems.
func resolveOutside(path string, target fs.FileInfo) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	split := func(p string) []string {
		return strings.Split(filepath.ToSlash(p), "/")
	}
	root := filepath.VolumeName(abs) + string(filepath.Separator)
	cur := root
	rest := split(abs[len(filepath.VolumeName(abs)):])
	links := 0
	for {
		fi, err := os.Lstat(cur)
		if err != nil {
			return "", err
		}
		if os.SameFile(fi, target) {
			return "", ErrInsideTarget
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			if links++; links > maxLinks {
				return "", errors.New("too many symbolic links")
			}
			dest, err := os.Readlink(cur)
			if err != nil {
				return "", err
			}
			if filepath.IsAbs(dest) {
				cur = root
			} else {
				cur = filepath.Dir(cur)
			}
			rest = append(split(dest), rest...)
			continue
		}
		for len(rest) > 0 && (rest[0] == "" || rest[0] == ".") {
			rest = rest[1:]
		}
		if len(rest) == 0 {
			return cur, nil
		}
		cur = filepath.Join(cur, rest[0]) // ".." is safe: cur has no symlinks
		rest = rest[1:]
	}
}
