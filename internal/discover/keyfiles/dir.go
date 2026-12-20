package keyfiles

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pqtrail/internal/cbom"
)

// Defaults and fixed limits of ScanDir.
const (
	DefaultMaxFileBytes = 16 << 20
	DefaultMaxFiles     = 500_000

	maxDirDepth    = 64
	maxDirEntries  = 100_000          // entries of one directory
	maxOutputBytes = 48 << 20         // below cbom.MaxSize
	maxScanTime    = 10 * time.Minute // in addition to ctx
	maxSkipPaths   = 50
)

const toolVersion = "0.1.0"

// Options limits a directory scan. Zero values select the defaults.
type Options struct {
	MaxFileBytes int64 // larger files are skipped and counted; at most MaxDataBytes
	MaxFiles     int   // files after this many (in path order) are skipped and counted
}

// Counters in metadata.properties, pqtrail:keyfile.skipped.<name>. All are
// always present. The content reasons (from ScanBytes) come first: their paths
// take precedence in the path sample.
var skipCounters = []string{
	issueMalformed, issuePartial, issueUnsupported, issueUnrecognized, issueMarker, issueLimit,
	reasonTooLarge, "unreadable", "fileCap", "outputCap", "tooDeep", "dirTooLarge", "special", "gitDirs", "symlink",
}

const (
	propFiles    = "pqtrail:keyfile.files"
	propSkipped  = "pqtrail:keyfile.skipped."
	propSkipPath = "pqtrail:keyfile.skipped.path"
)

type scanner struct {
	ctx    context.Context
	root   *os.Root
	opts   Options
	bom    *cbom.BOM
	counts map[string]int
	paths  map[string][]string // reason -> first paths in walk order
	files  int
	output int
	buf    []byte
}

// ScanDir scans all regular files below root.
//
// Candidate rule: every regular file up to MaxFileBytes is read once and
// judged by content alone (keystore magic, a DER/BER SEQUENCE at offset 0, PEM
// markers or SSH key lines anywhere); names are only used to report files that
// look like key files but are not recognised. Nothing but .git directories and
// bare git repositories' object stores is excluded, dependency folders
// included. Symbolic links are not followed and only regular files are opened.
//
// Files that could not be (completely) read are counted in metadata.properties.
// The result is valid CycloneDX 1.7, normalised and depends only on the
// directory's name and content. If ctx ends or the scan takes longer than ten
// minutes the result would be arbitrary, so an error is returned instead.
func ScanDir(ctx context.Context, root string, o Options) (*cbom.BOM, error) {
	if o.MaxFileBytes < 0 || o.MaxFileBytes > MaxDataBytes || o.MaxFiles < 0 {
		return nil, fmt.Errorf("keyfiles: invalid options: MaxFileBytes must be 0..%d, MaxFiles >= 0", MaxDataBytes)
	}
	if o.MaxFileBytes == 0 {
		o.MaxFileBytes = DefaultMaxFileBytes
	}
	if o.MaxFiles == 0 {
		o.MaxFiles = DefaultMaxFiles
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("keyfiles: %w", err)
	}
	r, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("keyfiles: %w", err)
	}
	defer func() { _ = r.Close() }()
	ctx, cancel := context.WithTimeout(ctx, maxScanTime)
	defer cancel()

	v := 1
	s := &scanner{
		ctx: ctx, root: r, opts: o, counts: map[string]int{}, paths: map[string][]string{},
		bom: &cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: cbom.SpecVersion, Version: &v},
	}
	if err := s.dir(".", 0); err != nil {
		return nil, err
	}
	s.metadata(filepath.Base(abs))
	if err := cbom.Normalize(s.bom); err != nil {
		return nil, fmt.Errorf("keyfiles: %w", err)
	}
	return s.bom, nil
}

func (s *scanner) skip(reason, rel string) {
	s.counts[reason]++
	if len(s.paths[reason]) < maxSkipPaths {
		s.paths[reason] = append(s.paths[reason], validUTF8(rel))
	}
}

// dir scans one directory in name order. Only a done context is an error.
func (s *scanner) dir(rel string, depth int) error {
	entries, reason := s.list(rel)
	if reason != "" {
		s.skip(reason, rel)
		return s.ctx.Err()
	}
	bare := isBareRepo(entries)
	for _, e := range entries {
		if err := s.ctx.Err(); err != nil {
			return fmt.Errorf("keyfiles: scan stopped: %w", err)
		}
		p := path.Join(rel, e.Name())
		// Type comes from the directory itself; file() checks again.
		switch t := e.Type(); {
		case t.IsDir():
			switch {
			case e.Name() == ".git" || bare && e.Name() == "objects":
				s.skip("gitDirs", p)
			case depth+1 > maxDirDepth:
				s.skip("tooDeep", p)
			default:
				if err := s.dir(p, depth+1); err != nil {
					return err
				}
			}
		case t.IsRegular():
			s.file(p)
		case t&fs.ModeSymlink != 0:
			s.skip("symlink", p)
		default:
			s.skip("special", p)
		}
	}
	return nil
}

// list reads a directory, sorted by name. A directory with too many entries is
// skipped as a whole: which entries a partial read returns is up to the file
// system.
func (s *scanner) list(rel string) ([]fs.DirEntry, string) {
	// O_NONBLOCK: never hang if the entry was replaced by a FIFO.
	f, err := s.root.OpenFile(filepath.FromSlash(rel), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "unreadable"
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.IsDir() {
		return nil, "unreadable"
	}
	entries, err := f.ReadDir(maxDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, "unreadable"
	}
	if len(entries) > maxDirEntries {
		return nil, "dirTooLarge"
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, ""
}

// isBareRepo recognises a git directory that is not called .git.
func isBareRepo(entries []fs.DirEntry) bool {
	n := 0
	for _, e := range entries {
		if e.Name() == "HEAD" && e.Type().IsRegular() || (e.Name() == "objects" || e.Name() == "refs") && e.IsDir() {
			n++
		}
	}
	return n == 3
}

func (s *scanner) file(rel string) {
	if s.files >= s.opts.MaxFiles {
		s.skip("fileCap", rel)
		return
	}
	s.files++
	data, reason := s.read(rel)
	if reason != "" {
		s.skip(reason, rel)
		return
	}
	comps, err := ScanBytes(rel, data)
	for _, r := range reasonsOf(err) {
		s.skip(r, rel)
	}
	if len(comps) == 0 {
		return
	}
	name := validUTF8(rel)
	size := 4*len(name) + 400
	test := isTestPath(name)
	dep := cbom.Dependency{Ref: "file:" + name}
	for i := range comps {
		if test {
			occ := comps[i].Evidence.Occurrences
			for j := range occ {
				occ[j].AdditionalContext += " pqtrail:context=test"
			}
		}
		if raw, err := json.Marshal(comps[i]); err == nil {
			size += len(raw) + len(comps[i].BOMRef) + 4
		}
		dep.DependsOn = append(dep.DependsOn, comps[i].BOMRef)
	}
	if s.output+size > maxOutputBytes {
		s.skip("outputCap", rel)
		return
	}
	s.output += size
	s.bom.Components = append(s.bom.Components, cbom.Component{Type: cbom.TypeFile, BOMRef: dep.Ref, Name: name})
	s.bom.Components = append(s.bom.Components, comps...)
	s.bom.Dependencies = append(s.bom.Dependencies, dep, cbom.Dependency{Ref: "app:root", DependsOn: []string{dep.Ref}})
}

// read returns the content of a regular file. The returned slice is reused by
// the next call.
func (s *scanner) read(rel string) ([]byte, string) {
	name := filepath.FromSlash(rel)
	before, err := s.root.Lstat(name)
	if err != nil {
		return nil, "unreadable"
	}
	if !before.Mode().IsRegular() {
		return nil, "special"
	}
	if before.Size() > s.opts.MaxFileBytes {
		return nil, reasonTooLarge
	}
	f, err := s.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "unreadable"
	}
	defer func() { _ = f.Close() }()
	// The file opened must be the one looked at, not a link put in its place.
	after, err := f.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, "special"
	}
	limit := s.opts.MaxFileBytes
	s.buf = s.buf[:0]
	for {
		s.buf = slices.Grow(s.buf, 64<<10)
		n, err := f.Read(s.buf[len(s.buf):cap(s.buf)])
		s.buf = s.buf[:len(s.buf)+n]
		if int64(len(s.buf)) > limit {
			return nil, reasonTooLarge
		}
		if errors.Is(err, io.EOF) {
			return s.buf, ""
		}
		if err != nil || s.ctx.Err() != nil {
			return nil, "unreadable"
		}
	}
}

func (s *scanner) metadata(rootName string) {
	type prop struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	props := []prop{{propFiles, strconv.Itoa(s.files)}}
	var paths []string
	for _, r := range skipCounters {
		props = append(props, prop{propSkipped + r, strconv.Itoa(s.counts[r])})
		for _, p := range s.paths[r] {
			if len(paths) < maxSkipPaths && !slices.Contains(paths, p) {
				paths = append(paths, p)
			}
		}
	}
	slices.Sort(paths)
	for _, p := range paths {
		props = append(props, prop{propSkipPath, p})
	}
	if len(s.bom.Dependencies) == 0 {
		s.bom.Dependencies = []cbom.Dependency{{Ref: "app:root"}}
	}
	m := &cbom.Metadata{Component: &cbom.Component{Type: "application", BOMRef: "app:root", Name: validUTF8(rootName)}}
	extra(&m.Extra, "properties", props)
	extra(&m.Extra, "tools", map[string]any{"components": []map[string]string{
		{"type": "application", "name": "pqtrail-scanner-keyfiles", "version": toolVersion},
	}})
	s.bom.Metadata = m
}

// Test code rule of scanners/jsts/src/context.ts; rel is relative to the root.
var testDirs = []string{"test", "tests", "__tests__", "__mocks__", "e2e", "fixtures", "__fixtures__", "examples"}

func isTestPath(rel string) bool {
	dir, file := path.Split(rel)
	for _, marker := range []string{".test.", ".spec."} {
		if strings.Contains(file, marker) {
			return true
		}
	}
	return slices.ContainsFunc(strings.Split(dir, "/"), func(s string) bool { return slices.Contains(testDirs, s) })
}
