package measure

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type tarEntry struct {
	hdr  tar.Header
	data []byte
}

var tarTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func writeTar(entries []tarEntry) ([]byte, error) {
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range entries {
		h := e.hdr
		h.ModTime, h.Size = tarTime, int64(len(e.data))
		if err := w.WriteHeader(&h); err != nil {
			return nil, err
		}
		if _, err := w.Write(e.data); err != nil {
			return nil, err
		}
	}
	err := w.Close()
	return buf.Bytes(), err
}

func regular(name string, data []byte) tarEntry {
	return tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644}, data}
}

// layer renders one layer (n is 1-based) and records its files. A file is known
// as "path" (the topmost version) and as "path@n".
func (b *builder) layer(f *Fixture, n int, l LayerSpec) ([]byte, error) {
	var entries []tarEntry
	dirs := map[string]bool{}
	for _, s := range l.Entries {
		if safePath(s.Path) {
			var missing []string
			for d := path.Dir(s.Path); d != "." && !dirs[d]; d = path.Dir(d) {
				dirs[d] = true
				missing = append([]string{d}, missing...)
			}
			for _, d := range missing {
				entries = append(entries, tarEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o755}})
			}
		}
		switch {
		case s.Dir:
			dirs[s.Path] = true
			entries = append(entries, tarEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: s.Path + "/", Mode: 0o755}})
			continue
		case s.Symlink != "":
			entries = append(entries, tarEntry{hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: s.Path, Linkname: s.Symlink, Mode: 0o777}})
			continue
		case s.Hardlink != "":
			entries = append(entries, tarEntry{hdr: tar.Header{Typeflag: tar.TypeLink, Name: s.Path, Linkname: s.Hardlink, Mode: 0o644}})
			continue
		}
		c, err := b.file(s)
		if err != nil {
			return nil, fmt.Errorf("layer %d, %q: %w", n, s.Path, err)
		}
		entries = append(entries, regular(s.Path, c.data))
		if strings.HasPrefix(path.Base(s.Path), ".wh.") {
			continue
		}
		for _, at := range []string{s.Path, s.Path + "@" + strconv.Itoa(n)} {
			f.content[at], f.places[at] = c, "!/"+s.Path
		}
	}
	return writeTar(entries)
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int    `json:"size"`
}

// image writes the archive. Layers come first and the manifest last, as
// docker save does, so a truncated archive has no manifest.
func (b *builder) image(f *Fixture, dir string) error {
	im := b.recipe.Image
	if im.Name == "" || im.Name != filepath.Base(im.Name) {
		return fmt.Errorf("bad image name %q", im.Name)
	}
	var diffIDs []string
	var layers [][]byte
	for i, l := range im.Layers {
		raw, err := b.layer(f, i+1, l)
		if err != nil {
			return err
		}
		diffIDs = append(diffIDs, digest(raw))
		if l.Gzip {
			var z bytes.Buffer
			w := gzip.NewWriter(&z)
			if _, err := w.Write(raw); err != nil {
				return err
			}
			if err := w.Close(); err != nil {
				return err
			}
			raw = z.Bytes()
		}
		layers = append(layers, raw)
	}
	if im.Tamper == "digest" { // the recorded digests describe other bytes
		diffIDs[0] = digest([]byte(diffIDs[0]))
	}
	ids := make([]string, len(diffIDs))
	for i, d := range diffIDs {
		ids[i] = "sha256:" + d
	}
	config := must(json.Marshal(map[string]any{
		"architecture": "amd64", "os": "linux", "created": tarTime, "config": map[string]any{},
		"rootfs": map[string]any{"type": "layers", "diff_ids": ids},
	}))
	var entries []tarEntry
	switch im.Format {
	case "docker":
		var names []string
		for i, l := range layers {
			if im.Layers[i].Gzip {
				return errors.New("docker save layers are not compressed")
			}
			n := digest([]byte(strconv.Itoa(i)+diffIDs[i])) + "/layer.tar"
			names = append(names, n)
			entries = append(entries, regular(n, l))
		}
		cfg := digest(config) + ".json"
		manifest := must(json.Marshal([]map[string]any{{"Config": cfg, "RepoTags": []string{"corpus/app:1.0"}, "Layers": names}}))
		entries = append(entries, regular(cfg, config), regular("manifest.json", manifest))
	case "oci-tar", "oci-dir":
		blob := func(data []byte, mediaType string, wrong bool) descriptor {
			d := digest(data)
			if wrong {
				d = digest([]byte(d))
			}
			entries = append(entries, regular("blobs/sha256/"+d, data))
			return descriptor{mediaType, "sha256:" + d, len(data)}
		}
		var ds []descriptor
		for i, l := range layers {
			mt := "application/vnd.oci.image.layer.v1.tar"
			if im.Layers[i].Gzip {
				mt += "+gzip"
			}
			ds = append(ds, blob(l, mt, im.Tamper == "digest" && i == 0))
		}
		const mtManifest = "application/vnd.oci.image.manifest.v1+json"
		cfg := blob(config, "application/vnd.oci.image.config.v1+json", false)
		m := blob(must(json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": mtManifest, "config": cfg, "layers": ds})), mtManifest, false)
		index := must(json.Marshal(map[string]any{
			"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []descriptor{m}}))
		entries = append(entries, regular("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)), regular("index.json", index))
	default:
		return fmt.Errorf("unknown image format %q", im.Format)
	}
	f.Input.Archive = filepath.Join(dir, im.Name)
	if im.Format == "oci-dir" {
		for _, e := range entries {
			p := filepath.Join(f.Input.Archive, filepath.FromSlash(e.hdr.Name))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(p, e.data, 0o600); err != nil {
				return err
			}
		}
		return nil
	}
	raw, err := writeTar(entries)
	if err != nil {
		return err
	}
	if im.Tamper == "truncate" {
		raw = raw[:len(raw)*2/5]
	}
	return os.WriteFile(f.Input.Archive, raw, 0o600)
}
