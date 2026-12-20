package image

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

// blob is one file of the archive.
type blob struct {
	*io.SectionReader
	close func()
}

// source gives access to the files of the outer archive or layout directory.
// open returns an error wrapping fs.ErrNotExist for absent files.
type source interface {
	open(name string) (blob, error)
	close()
}

func (s *scanner) openSource(abs string) (source, error) {
	fi, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("image: %w", err)
	}
	if fi.IsDir() {
		r, err := os.OpenRoot(abs)
		if err != nil {
			return nil, fmt.Errorf("image: %w", err)
		}
		return dirSource{r}, nil
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file or directory", ErrFormat)
	}
	f, err := os.OpenFile(abs, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // the archive the caller named
	if err != nil {
		return nil, fmt.Errorf("image: %w", err)
	}
	t, err := s.indexTar(f)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return t, nil
}

type dirSource struct{ root *os.Root }

func (d dirSource) close() { _ = d.root.Close() }

// open accepts only regular files reached through real directories: a
// symbolic link anywhere in name is refused.
func (d dirSource) open(name string) (blob, error) {
	parts := strings.Split(name, "/")
	var before fs.FileInfo
	for i := range parts {
		fi, err := d.root.Lstat(filepath.Join(parts[:i+1]...))
		if err != nil {
			return blob{}, fmt.Errorf("image: %w", err)
		}
		if i < len(parts)-1 && !fi.IsDir() || i == len(parts)-1 && !fi.Mode().IsRegular() {
			return blob{}, fmt.Errorf("%w: %q is a link or not a regular file", ErrFormat, name)
		}
		before = fi
	}
	f, err := d.root.OpenFile(filepath.FromSlash(name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return blob{}, fmt.Errorf("image: %w", err)
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		_ = f.Close()
		return blob{}, fmt.Errorf("%w: %q changed while opening", ErrFormat, name)
	}
	return blob{io.NewSectionReader(f, 0, after.Size()), func() { _ = f.Close() }}, nil
}

type tarEntry struct {
	off, size int64
	link      string // link target as an archive name; "" for a regular file
	isLink    bool
}

type tarSource struct {
	f       *os.File
	entries map[string]tarEntry
}

func (t *tarSource) close() { _ = t.f.Close() }

// indexTar records where each file of the outer archive is. Entries with
// unsafe names are counted and can never be referred to.
func (s *scanner) indexTar(f *os.File) (*tarSource, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("image: %w", err)
	}
	t := &tarSource{f: f, entries: map[string]tarEntry{}}
	tr := tar.NewReader(f)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return t, nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return nil, fmt.Errorf("%w: unreadable tar archive (a compressed outer archive is not supported)", ErrFormat)
		}
		if err := s.countEntry(); err != nil {
			return nil, err
		}
		name, ok := cleanName(h.Name)
		if !ok {
			s.skip("unsafePath", "")
			continue
		}
		var e tarEntry
		switch h.Typeflag {
		case tar.TypeReg:
			if isSparse(h) {
				s.skip("special", "")
				continue
			}
			off, err := f.Seek(0, io.SeekCurrent)
			if err != nil {
				return nil, fmt.Errorf("image: %w", err)
			}
			if h.Size < 0 || h.Size > fi.Size()-off {
				return nil, fmt.Errorf("%w: truncated tar archive", ErrFormat)
			}
			e = tarEntry{off: off, size: h.Size}
		case tar.TypeSymlink:
			// Relative to the entry's directory; escaping targets stay unusable.
			e.isLink = true
			if !path.IsAbs(h.Linkname) {
				e.link, _ = cleanName(path.Join(path.Dir(name), h.Linkname)) //nolint:gosec // only a key of the in-memory index
			}
		case tar.TypeLink:
			e.isLink = true
			e.link, _ = cleanName(h.Linkname)
		default:
			continue
		}
		if _, dup := t.entries[name]; dup {
			return nil, fmt.Errorf("%w: duplicate archive entry", ErrFormat)
		}
		t.entries[name] = e
	}
}

// open follows links only from one archive entry to another.
func (t *tarSource) open(name string) (blob, error) {
	e, ok := t.entries[name]
	for hops := 0; ok && e.isLink; hops++ {
		if e.link == "" || hops == 8 {
			return blob{}, fmt.Errorf("%w: link %q leaves the archive or loops", ErrFormat, name)
		}
		e, ok = t.entries[e.link]
	}
	if !ok {
		return blob{}, fmt.Errorf("image: %q: %w", name, fs.ErrNotExist)
	}
	return blob{io.NewSectionReader(t.f, e.off, e.size), func() {}}, nil
}

func isSparse(h *tar.Header) bool {
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return true
		}
	}
	return false
}

// cleanName turns a tar entry name into a relative slash path. It is false for
// absolute names, names with ".." segments and other unusable names. "" with
// true is the root.
func cleanName(name string) (string, bool) {
	if len(name) > maxNameLen || strings.HasPrefix(name, "/") || strings.ContainsRune(name, 0) {
		return "", false
	}
	for seg := range strings.SplitSeq(name, "/") {
		if seg == ".." {
			return "", false
		}
	}
	if c := path.Clean(name); c != "." {
		return strings.ToValidUTF8(c, "\uFFFD"), true
	}
	return "", true
}
