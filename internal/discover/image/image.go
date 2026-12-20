// Package image scans local container image archives (a "docker save" tar or
// an OCI image layout as directory or tar) for keys, certificates and
// cryptographic libraries. Nothing is pulled, no daemon is contacted and no
// layer is extracted to disk. Symbolic links are never followed outside the
// archive, and no key material reaches the output or an error.
package image

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"pqtrail/internal/cbom"
)

// Defaults of Options.
const (
	DefaultMaxFileBytes    = 16 << 20
	DefaultMaxTotalBytes   = 8 << 30
	DefaultMaxRatio        = 200
	DefaultMaxEntries      = 1_000_000
	DefaultMaxDepth        = 64
	DefaultMaxJSONBytes    = 4 << 20
	DefaultRatioFloorBytes = 16 << 20
)

const (
	maxFileBytesCap = 64 << 20 // keyfiles.MaxDataBytes
	maxLayers       = 512
	maxImages       = 64
	maxNameLen      = 4096
	maxNameBytes    = 256 << 20 // all paths in layers together
	maxRetained     = 256 << 20 // findings of one layer held in memory
	componentCost   = 2048      // estimated memory of one component
	maxIndexDepth   = 4
	maxOutputBytes  = 48 << 20 // below cbom.MaxSize
	maxScanTime     = 10 * time.Minute
	maxSkipPaths    = 50

	sourceImage = "image"
	toolName    = "pqtrail-scanner-image"
	toolVersion = "0.1.0"

	propPrefix   = "pqtrail:image."
	propSkipped  = propPrefix + "skipped."
	propSkipPath = propSkipped + "path"
	propDeleted  = "pqtrail:layer.deleted"
	propManager  = "pqtrail:package.manager"
)

// Errors that abort a scan; test with errors.Is.
var (
	ErrDigest = errors.New("image: digest or size mismatch")
	ErrLimit  = errors.New("image: resource limit exceeded")
	ErrFormat = errors.New("image: malformed or unsupported image archive")
)

// Options limits a scan. Zero values select the defaults.
type Options struct {
	MaxFileBytes    int64 // larger files in a layer are skipped and counted
	MaxTotalBytes   int64 // decompressed bytes of all layers
	MaxRatio        int64 // decompressed/compressed size of one layer ...
	RatioFloorBytes int64 // ... checked only above this decompressed size
	MaxEntries      int   // tar entries of the archive and all layers
	MaxDepth        int   // path segments; deeper entries are skipped and counted
	MaxJSONBytes    int64 // manifests, indexes and configs
}

func (o Options) withDefaults() (Options, error) {
	if o.MaxFileBytes < 0 || o.MaxFileBytes > maxFileBytesCap || o.MaxTotalBytes < 0 || o.MaxRatio < 0 ||
		o.RatioFloorBytes < 0 || o.MaxEntries < 0 || o.MaxDepth < 0 || o.MaxJSONBytes < 0 {
		return o, errors.New("image: invalid options")
	}
	def := func(p *int64, v int64) {
		if *p == 0 {
			*p = v
		}
	}
	def(&o.MaxFileBytes, DefaultMaxFileBytes)
	def(&o.MaxTotalBytes, DefaultMaxTotalBytes)
	def(&o.MaxRatio, DefaultMaxRatio)
	def(&o.RatioFloorBytes, DefaultRatioFloorBytes)
	def(&o.MaxJSONBytes, DefaultMaxJSONBytes)
	if o.MaxEntries == 0 {
		o.MaxEntries = DefaultMaxEntries
	}
	if o.MaxDepth == 0 {
		o.MaxDepth = DefaultMaxDepth
	}
	o.MaxTotalBytes = min(o.MaxTotalBytes, 1<<50)
	o.MaxRatio = min(o.MaxRatio, 1<<20)
	o.MaxJSONBytes = min(o.MaxJSONBytes, 64<<20)
	return o, nil
}

// Counters in metadata.properties, pqtrail:image.skipped.<name>. All are always
// present. The first six come from keyfiles.ScanBytes.
var skipCounters = []string{
	"malformed", "partial", "unsupported", "unrecognized", "marker", "limit",
	"tooLarge", "outputCap", "tooDeep", "unsafePath", "unsupportedLayer", "missingManifest", "manifestMismatch",
	"packageDB", "hardlink", "symlink", "special",
}

type scanner struct {
	ctx     context.Context
	opts    Options
	src     source
	name    string // base name of the archive
	bom     *cbom.BOM
	counts  map[string]int
	paths   map[string][]string
	entries int
	names   int   // bytes of all layer paths
	total   int64 // decompressed bytes read so far
	output  int
	files   int
	layers  int
}

func (s *scanner) skip(reason, location string) {
	s.counts[reason]++
	if location != "" && len(s.paths[reason]) < maxSkipPaths {
		s.paths[reason] = append(s.paths[reason], location)
	}
}

func (s *scanner) countEntry() error {
	s.entries++
	if s.entries > s.opts.MaxEntries {
		return fmt.Errorf("%w: too many entries", ErrLimit)
	}
	if err := s.ctx.Err(); err != nil {
		return fmt.Errorf("image: scan stopped: %w", err)
	}
	return nil
}

// Scan reads the image archive or OCI layout directory at path. Locations are
// "<name>!/<file>", where name is the base name of path (followed by "#<digest
// prefix>" if the archive holds more than one image). The result is valid
// CycloneDX 1.7, normalised and depends only on the name and content of path.
// Integrity and limit violations abort the scan; files that could not be read
// are counted in metadata.properties.
func Scan(ctx context.Context, path string, o Options) (*cbom.BOM, error) {
	o, err := o.withDefaults()
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("image: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, maxScanTime)
	defer cancel()
	v := 1
	s := &scanner{
		ctx: ctx, opts: o, counts: map[string]int{}, paths: map[string][]string{},
		bom: &cbom.BOM{BOMFormat: "CycloneDX", SpecVersion: cbom.SpecVersion, Version: &v},
	}
	if s.src, err = s.openSource(abs); err != nil {
		return nil, err
	}
	defer s.src.close()

	s.name = strings.ToValidUTF8(filepath.Base(abs), "\uFFFD")
	images, err := s.images()
	if err != nil {
		return nil, err
	}
	if len(images) == 0 {
		return nil, fmt.Errorf("%w: no image found", ErrFormat)
	}
	name := s.name
	for _, img := range images {
		prefix := name
		if len(images) > 1 {
			prefix += "#" + img.id[:12]
		}
		if err := s.image(prefix, img); err != nil {
			return nil, err
		}
	}
	if err := s.metadata(name, len(images)); err != nil {
		return nil, err
	}
	if err := cbom.Normalize(s.bom); err != nil {
		return nil, fmt.Errorf("image: %w", err)
	}
	return s.bom, nil
}

func (s *scanner) metadata(name string, images int) error {
	type prop struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	props := []prop{
		{propPrefix + "images", strconv.Itoa(images)},
		{propPrefix + "layers", strconv.Itoa(s.layers)},
		{propPrefix + "files", strconv.Itoa(s.files)},
	}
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
	root := cbom.Dependency{Ref: cbom.RootRef}
	for _, c := range s.bom.Components {
		if c.Type == cbom.TypeFile || c.Type == typeLibrary {
			root.DependsOn = append(root.DependsOn, c.BOMRef)
		}
	}
	s.bom.Dependencies = append(s.bom.Dependencies, root)
	rawProps, err := json.Marshal(props)
	if err != nil {
		return fmt.Errorf("image: %w", err)
	}
	tools, err := json.Marshal(map[string]any{"components": []map[string]string{
		{"type": "application", "name": toolName, "version": toolVersion},
	}})
	if err != nil {
		return fmt.Errorf("image: %w", err)
	}
	s.bom.Metadata = &cbom.Metadata{
		Component: &cbom.Component{Type: "application", BOMRef: cbom.RootRef, Name: name},
		Extra:     cbom.Extra{"properties": rawProps, "tools": tools},
	}
	return nil
}
