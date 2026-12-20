package image

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"path"
	"slices"
	"strings"

	"pqtrail/internal/cbom"
	"pqtrail/internal/discover/keyfiles"
)

// view is what the layers above the one being read contain.
type view struct {
	present map[string]bool // path -> is a directory
	removed map[string]bool // whiteouts
	opaque  map[string]bool // directories whose lower content is hidden
	live    map[string]bool // "location\x00bom-ref" of visible assets
}

// hides reports whether p of a lower layer is deleted or replaced.
func (v *view) hides(p string) bool {
	if _, ok := v.present[p]; ok || v.removed[p] {
		return true
	}
	for p != "" {
		p = parent(p)
		isDir, ok := v.present[p]
		if v.removed[p] || v.opaque[p] || ok && !isDir {
			return true
		}
	}
	return false
}

func parent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

// finding is what one version of a file holds.
type finding struct {
	path     string
	comps    []cbom.Component // from keyfiles
	packages []byte           // content of a package database
}

// layerContent is what one layer adds and removes.
type layerContent struct {
	present  map[string]bool
	removed  []string
	opaque   []string
	files    map[string]*finding // the effective version of each path
	replaced []*finding          // earlier entries of the same path in this layer
	retained int                 // estimated bytes held by files and replaced
}

// keep records f unless the layer's findings already take too much memory.
func (l *layerContent) keep(s *scanner, loc string, f *finding) {
	cost := len(f.packages) + componentCost*len(f.comps)
	if l.retained+cost > maxRetained {
		s.skip("outputCap", loc)
		return
	}
	l.retained += cost
	l.files[f.path] = f
}

func (l *layerContent) add(p string, isDir bool) {
	if f := l.files[p]; f != nil {
		f.packages = nil // only the effective database is read
		l.replaced = append(l.replaced, f)
		delete(l.files, p)
	}
	l.present[p] = isDir
	for d := parent(p); d != ""; d = parent(d) {
		if l.present[d] {
			break
		}
		l.present[d] = true
	}
}

// image reads the layers from the top down, so that for every file it is known
// whether it is visible in the final file system.
func (s *scanner) image(name string, img imageRef) error {
	v := &view{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}}
	for i := len(img.layers) - 1; i >= 0; i-- {
		s.layers++
		l, err := s.layer(name, img.layers[i])
		if err != nil {
			return fmt.Errorf("image: layer %d: %w", i, err)
		}
		if l == nil {
			continue
		}
		s.report(name, v, l)
		for p, isDir := range l.present {
			// The upper layer decides what a path is.
			if _, ok := v.present[p]; !ok {
				v.present[p] = isDir
			}
		}
		for _, p := range l.removed {
			v.removed[p] = true
		}
		for _, p := range l.opaque {
			v.opaque[p] = true
		}
	}
	return nil
}

// countingReader fails once more than limit bytes were read.
type countingReader struct {
	s     *scanner
	r     io.Reader
	n     int64
	limit int64
	sum   hash.Hash
}

func (c *countingReader) Read(p []byte) (int, error) {
	if err := c.s.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.limit {
		return 0, fmt.Errorf("%w: decompressed size or compression ratio", ErrLimit)
	}
	c.sum.Write(p[:n])
	return n, err
}

// layer verifies and reads one layer. It returns nil, nil for a layer in a
// format that cannot be read.
func (s *scanner) layer(name string, ref layerRef) (*layerContent, error) {
	b, err := s.src.open(ref.name)
	if err != nil {
		return nil, err
	}
	defer b.close()
	size := b.Size()
	if ref.size >= 0 && size != ref.size {
		return nil, fmt.Errorf("%w: layer size", ErrDigest)
	}
	if size > s.opts.MaxTotalBytes {
		return nil, fmt.Errorf("%w: layer file too large", ErrLimit)
	}
	if ref.digest != "" {
		h := sha256.New()
		if _, err := io.Copy(h, &countingReader{s: s, r: io.NewSectionReader(b, 0, size), limit: size, sum: h0{}}); err != nil {
			return nil, fmt.Errorf("image: %w", err)
		}
		if hex.EncodeToString(h.Sum(nil)) != ref.digest {
			return nil, fmt.Errorf("%w: layer blob", ErrDigest)
		}
	}

	br := bufio.NewReader(io.NewSectionReader(b, 0, size))
	magic, _ := br.Peek(4)
	var r io.Reader = br
	limit := s.opts.MaxTotalBytes - s.total
	switch {
	case bytes.HasPrefix(magic, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("%w: bad gzip layer", ErrFormat)
		}
		r = gz
		if size <= s.opts.MaxTotalBytes/s.opts.MaxRatio {
			limit = min(limit, max(s.opts.RatioFloorBytes, size*s.opts.MaxRatio))
		}
	case bytes.Equal(magic, []byte{0x28, 0xb5, 0x2f, 0xfd}), bytes.HasPrefix(magic, []byte("BZh")), bytes.HasPrefix(magic, []byte{0xfd, '7', 'z', 'X'}):
		s.skip("unsupportedLayer", name+"!/"+ref.name)
		return nil, nil
	}
	cr := &countingReader{s: s, r: r, limit: limit, sum: sha256.New()}
	l, err := s.readTar(name, cr)
	if err != nil {
		return nil, err
	}
	// The digest covers the padding after the end of the archive too.
	if _, err := io.Copy(io.Discard, cr); err != nil {
		return nil, layerError(err)
	}
	s.total += cr.n
	if ref.diffID != "" && hex.EncodeToString(cr.sum.Sum(nil)) != ref.diffID {
		return nil, fmt.Errorf("%w: layer diff_id", ErrDigest)
	}
	return l, nil
}

// h0 discards: the blob digest is computed by the copy itself.
type h0 struct{ hash.Hash }

func (h0) Write(p []byte) (int, error) { return len(p), nil }

func layerError(err error) error {
	if errors.Is(err, ErrLimit) {
		return err
	}
	return fmt.Errorf("%w: unreadable layer: %w", ErrFormat, err)
}

func (s *scanner) readTar(name string, r io.Reader) (*layerContent, error) {
	l := &layerContent{present: map[string]bool{}, files: map[string]*finding{}}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return l, nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return nil, layerError(err)
		}
		if err := s.countEntry(); err != nil {
			return nil, err
		}
		p, ok := cleanName(h.Name)
		if !ok {
			s.skip("unsafePath", name+"!/"+strings.ToValidUTF8(h.Name[:min(len(h.Name), 200)], "\uFFFD"))
			continue
		}
		if p == "" {
			continue
		}
		loc := name + "!/" + p
		if strings.Count(p, "/") >= s.opts.MaxDepth {
			s.skip("tooDeep", loc)
			continue
		}
		if s.names += len(p); s.names > maxNameBytes {
			return nil, fmt.Errorf("%w: paths too long in total", ErrLimit)
		}
		if base := path.Base(p); strings.HasPrefix(base, ".wh.") {
			switch target := strings.TrimPrefix(base, ".wh."); {
			case base == ".wh..wh..opq":
				l.opaque = append(l.opaque, parent(p))
			case strings.HasPrefix(target, ".wh.") || target == "" || target == "." || target == "..":
				// Other AUFS metadata.
			default:
				l.removed = append(l.removed, path.Join(parent(p), target))
			}
			continue
		}
		switch h.Typeflag {
		case tar.TypeDir:
			l.add(p, true)
		case tar.TypeReg, tar.TypeGNUSparse:
			l.add(p, false)
			f, err := s.file(loc, p, h.Size, tr)
			if err != nil {
				return nil, err
			}
			if f != nil {
				l.keep(s, loc, f)
			}
		case tar.TypeLink:
			// A hard link to a file of this layer is another name of its content.
			target, ok := cleanName(h.Linkname)
			f := l.files[target]
			l.add(p, false)
			switch {
			case ok && f != nil:
				l.keep(s, loc, relocate(f, p, loc))
			default:
				s.skip("hardlink", "")
			}
		case tar.TypeSymlink:
			l.add(p, false)
			s.skip("symlink", "")
		default:
			l.add(p, false)
			s.skip("special", "")
		}
	}
}

func relocate(f *finding, p, loc string) *finding {
	out := &finding{path: p, packages: f.packages}
	for _, c := range f.comps {
		if c.Evidence != nil {
			occs := slices.Clone(c.Evidence.Occurrences)
			for i := range occs {
				occs[i].Location = loc
			}
			c.Evidence = &cbom.Evidence{Occurrences: occs}
		}
		c.Properties = slices.Clone(c.Properties)
		out.comps = append(out.comps, c)
	}
	return out
}

// file reads one regular file of a layer. It returns nil if there is nothing
// to report.
func (s *scanner) file(loc, p string, size int64, r io.Reader) (*finding, error) {
	s.files++
	if size > s.opts.MaxFileBytes {
		s.skip("tooLarge", loc)
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r, s.opts.MaxFileBytes+1))
	if err != nil {
		return nil, layerError(err)
	}
	// Sparse entries expand to more than the layer stream holds.
	if s.total += max(0, int64(len(data))-size); s.total > s.opts.MaxTotalBytes {
		return nil, fmt.Errorf("%w: decompressed size", ErrLimit)
	}
	f := &finding{path: p}
	if packageDB(p) != "" {
		f.packages = data
	}
	comps, err := keyfiles.ScanBytes(loc, data)
	var se *keyfiles.ScanError
	if errors.As(err, &se) {
		for _, reason := range se.Reasons {
			s.skip(reason, loc)
		}
	}
	f.comps = comps
	if f.comps == nil && f.packages == nil {
		return nil, nil
	}
	return f, nil
}

// report adds the findings of one layer to the BOM.
func (s *scanner) report(name string, above *view, l *layerContent) {
	var visible, hidden []*finding
	for p, f := range l.files {
		if above.hides(p) {
			hidden = append(hidden, f)
		} else {
			visible = append(visible, f)
		}
	}
	hidden = append(hidden, l.replaced...)
	byPath := func(a, b *finding) int { return strings.Compare(a.path, b.path) }
	slices.SortFunc(visible, byPath)
	slices.SortStableFunc(hidden, byPath)
	for _, f := range visible {
		loc := name + "!/" + f.path
		if f.packages != nil {
			s.libraries(loc, f.path, f.packages)
		}
		for i := range f.comps {
			above.live[loc+"\x00"+f.comps[i].BOMRef] = true
		}
		s.addFile(loc, f.comps)
	}
	for _, f := range hidden {
		loc := name + "!/" + f.path
		s.addFile(loc, deletedKeys(loc, above, f.comps))
	}
}

// deletedKeys keeps the private and secret keys of an invisible file version
// that are not visible at the same location, with their algorithms.
func deletedKeys(loc string, v *view, comps []cbom.Component) []cbom.Component {
	var out []cbom.Component
	needed := map[string]bool{}
	for _, c := range comps {
		cp := c.CryptoProperties
		if cp == nil || cp.RelatedCryptoMaterialProperties == nil {
			continue
		}
		rm := cp.RelatedCryptoMaterialProperties
		if rm.Type != "private-key" && rm.Type != "secret-key" || v.live[loc+"\x00"+c.BOMRef] {
			continue
		}
		var ref string
		if json.Unmarshal(rm.Extra["algorithmRef"], &ref) == nil {
			needed[ref] = true
		}
		var by struct{ AlgorithmRef string }
		if json.Unmarshal(rm.Extra["securedBy"], &by) == nil {
			needed[by.AlgorithmRef] = true
		}
		c.SetProp(propDeleted, "true")
		if c.Evidence != nil {
			occs := slices.Clone(c.Evidence.Occurrences)
			for i := range occs {
				occs[i].AdditionalContext += " " + propDeleted + "=true"
			}
			c.Evidence = &cbom.Evidence{Occurrences: occs}
		}
		out = append(out, c)
	}
	for _, c := range comps {
		if needed[c.BOMRef] && c.CryptoProperties.AssetType == "algorithm" {
			out = append(out, c)
		}
	}
	return out
}

func (s *scanner) addFile(loc string, comps []cbom.Component) {
	if len(comps) == 0 {
		return
	}
	dep := cbom.Dependency{Ref: "file:" + loc}
	size := 4*len(loc) + 400
	for i := range comps {
		comps[i].SetProp(cbom.PropSource, sourceImage)
		if raw, err := json.Marshal(comps[i]); err == nil {
			size += len(raw) + len(comps[i].BOMRef) + 4
		}
		dep.DependsOn = append(dep.DependsOn, comps[i].BOMRef)
	}
	if s.output+size > maxOutputBytes {
		s.skip("outputCap", loc)
		return
	}
	s.output += size
	s.bom.Components = append(s.bom.Components, cbom.Component{Type: cbom.TypeFile, BOMRef: dep.Ref, Name: loc})
	s.bom.Components = append(s.bom.Components, comps...)
	s.bom.Dependencies = append(s.bom.Dependencies, dep)
}
