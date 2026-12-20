package image

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
)

type descriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

// layerRef is one layer of an image.
type layerRef struct {
	name   string // file in the source
	digest string // hex SHA-256 of the file, "" if not known
	size   int64  // declared size, -1 if not known
	diffID string // hex SHA-256 of the decompressed tar, "" if not known
}

type imageRef struct {
	id     string // hex SHA-256 identifying the image
	config string // hex SHA-256 of the image config
	layers []layerRef
}

// images reads every list of images the source has. "docker load" follows
// manifest.json, OCI tools follow index.json, so an image that only one of the
// two names is scanned as well and counted.
func (s *scanner) images() ([]imageRef, error) {
	var out []imageRef
	raw, err := s.readJSON("manifest.json")
	docker := err == nil
	switch {
	case docker:
		if out, err = s.dockerImages(raw); err != nil {
			return nil, err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	raw, err = s.readJSON("index.json")
	if errors.Is(err, fs.ErrNotExist) {
		if docker {
			return out, nil
		}
		return nil, fmt.Errorf("%w: neither manifest.json nor index.json", ErrFormat)
	}
	if err != nil {
		return nil, err
	}
	var oci []imageRef
	if err := s.index(raw, 0, map[string]bool{}, &oci); err != nil {
		return nil, err
	}
	if !docker {
		return oci, nil
	}
	listed := len(out)
	for _, img := range oci {
		if !slices.ContainsFunc(out[:listed], img.coveredBy) {
			s.skip("manifestMismatch", "")
			if err := s.addImage(&out, img); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// coveredBy says whether scanning other reads the same files as scanning i.
// Layers without a diff_id are never taken to be the same.
func (i imageRef) coveredBy(other imageRef) bool {
	return i.config == other.config && slices.EqualFunc(i.layers, other.layers, func(a, b layerRef) bool {
		return a.diffID != "" && a.diffID == b.diffID
	})
}

func (s *scanner) readJSON(name string) ([]byte, error) {
	b, err := s.src.open(name)
	if err != nil {
		return nil, err
	}
	defer b.close()
	if b.Size() > s.opts.MaxJSONBytes {
		return nil, fmt.Errorf("%w: %q is too large", ErrLimit, name)
	}
	data, err := io.ReadAll(b)
	if err != nil {
		return nil, fmt.Errorf("image: %q: %w", name, err)
	}
	return data, nil
}

func unmarshal(data []byte, v any, what string) error {
	if json.Unmarshal(data, v) != nil {
		return fmt.Errorf("%w: malformed JSON in %s", ErrFormat, what)
	}
	return nil
}

// sha256Of returns the hex part of a "sha256:<hex>" digest.
func sha256Of(digest string) (string, error) {
	h, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || !isHex64(h) {
		return "", fmt.Errorf("%w: unsupported or invalid digest", ErrFormat)
	}
	return h, nil
}

func isHex64(h string) bool {
	return len(h) == 64 && strings.Trim(h, "0123456789abcdef") == ""
}

func hashHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type imageConfig struct {
	RootFS struct {
		DiffIDs []string `json:"diff_ids"`
	} `json:"rootfs"`
}

func (s *scanner) addImage(out *[]imageRef, img imageRef) error {
	if len(*out) >= maxImages || len(img.layers) > maxLayers {
		return fmt.Errorf("%w: too many images or layers", ErrLimit)
	}
	*out = append(*out, img)
	return nil
}

// dockerImages reads the manifest.json of "docker save".
func (s *scanner) dockerImages(raw []byte) ([]imageRef, error) {
	var list []struct {
		Config string
		Layers []string
	}
	if err := unmarshal(raw, &list, "manifest.json"); err != nil {
		return nil, err
	}
	if len(list) > maxImages {
		return nil, fmt.Errorf("%w: too many images", ErrLimit)
	}
	var out []imageRef
	seen := map[string]bool{}
	for _, m := range list {
		cfgName, ok := cleanName(m.Config)
		if !ok || cfgName == "" {
			return nil, fmt.Errorf("%w: unsafe config path", ErrFormat)
		}
		data, err := s.readJSON(cfgName)
		if err != nil {
			return nil, err
		}
		id := hashHex(data)
		if want := nameDigest(cfgName); want != "" && want != id {
			return nil, fmt.Errorf("%w: image config", ErrDigest)
		}
		var cfg imageConfig
		if err := unmarshal(data, &cfg, "image config"); err != nil {
			return nil, err
		}
		if len(cfg.RootFS.DiffIDs) != len(m.Layers) {
			return nil, fmt.Errorf("%w: layer count differs between manifest and config", ErrFormat)
		}
		img := imageRef{id: id, config: id}
		for i, l := range m.Layers {
			name, ok := cleanName(l)
			if !ok || name == "" {
				return nil, fmt.Errorf("%w: unsafe layer path", ErrFormat)
			}
			diff, err := sha256Of(cfg.RootFS.DiffIDs[i])
			if err != nil {
				return nil, err
			}
			img.layers = append(img.layers, layerRef{name: name, digest: nameDigest(name), size: -1, diffID: diff})
		}
		key := id + "\x00" + strings.Join(m.Layers, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		if err := s.addImage(&out, img); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// nameDigest is the digest that a content-addressed file name claims.
func nameDigest(name string) string {
	if h, ok := strings.CutPrefix(name, "blobs/sha256/"); ok && isHex64(h) {
		return h
	}
	if h, ok := strings.CutSuffix(name, ".json"); ok && isHex64(h) {
		return h
	}
	return ""
}

// blobJSON reads and verifies the JSON blob d.
func (s *scanner) blobJSON(d descriptor) ([]byte, string, error) {
	h, err := sha256Of(d.Digest)
	if err != nil {
		return nil, "", err
	}
	data, err := s.readJSON("blobs/sha256/" + h)
	if err != nil {
		return nil, "", err
	}
	if int64(len(data)) != d.Size || hashHex(data) != h {
		return nil, "", fmt.Errorf("%w: blob %s", ErrDigest, h)
	}
	return data, h, nil
}

// index walks an OCI image index or Docker manifest list.
func (s *scanner) index(raw []byte, depth int, seen map[string]bool, out *[]imageRef) error {
	var idx struct {
		Manifests []descriptor `json:"manifests"`
	}
	if err := unmarshal(raw, &idx, "image index"); err != nil {
		return err
	}
	for _, d := range idx.Manifests {
		if err := s.countEntry(); err != nil {
			return err
		}
		if seen[d.Digest] {
			continue
		}
		seen[d.Digest] = true
		data, id, err := s.blobJSON(d)
		if errors.Is(err, fs.ErrNotExist) {
			// Multi-platform layouts may hold only some platforms.
			s.skip("missingManifest", "")
			continue
		}
		if err != nil {
			return err
		}
		var m struct {
			MediaType string       `json:"mediaType"`
			Config    *descriptor  `json:"config"`
			Layers    []descriptor `json:"layers"`
			Manifests []descriptor `json:"manifests"`
		}
		if err := unmarshal(data, &m, "image manifest"); err != nil {
			return err
		}
		isIndex := m.Manifests != nil
		if err := checkKind(isIndex, m.Config != nil || m.Layers != nil, d.MediaType, m.MediaType); err != nil {
			return err
		}
		if isIndex {
			if depth >= maxIndexDepth {
				return fmt.Errorf("%w: image index nested too deeply", ErrLimit)
			}
			if err := s.index(data, depth+1, seen, out); err != nil {
				return err
			}
			continue
		}
		if m.Config == nil {
			return fmt.Errorf("%w: manifest without config", ErrFormat)
		}
		cfgData, cfgID, err := s.blobJSON(*m.Config)
		if err != nil {
			return err
		}
		var cfg imageConfig
		if err := unmarshal(cfgData, &cfg, "image config"); err != nil {
			return err
		}
		img := imageRef{id: id, config: cfgID}
		for i, l := range m.Layers {
			h, err := sha256Of(l.Digest)
			if err != nil {
				return err
			}
			ref := layerRef{name: "blobs/sha256/" + h, digest: h, size: l.Size}
			if len(cfg.RootFS.DiffIDs) == len(m.Layers) {
				if ref.diffID, err = sha256Of(cfg.RootFS.DiffIDs[i]); err != nil {
					return err
				}
			}
			// Attestations and other non-filesystem content.
			if strings.HasSuffix(l.MediaType, "+json") {
				s.skip("unsupportedLayer", s.name+"!/"+ref.name)
				continue
			}
			img.layers = append(img.layers, ref)
		}
		if len(img.layers) == 0 {
			continue
		}
		if err := s.addImage(out, img); err != nil {
			return err
		}
	}
	return nil
}

// checkKind rejects a blob that runtimes, which go by the media type, could
// read differently from this scanner, which goes by the content.
func checkKind(isIndex, isManifest bool, mediaTypes ...string) error {
	if isIndex && isManifest {
		return fmt.Errorf("%w: blob is both an image index and a manifest", ErrFormat)
	}
	for _, t := range mediaTypes {
		switch t {
		case "application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json":
			if !isIndex {
				return fmt.Errorf("%w: image index without manifests", ErrFormat)
			}
		case "application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json":
			if isIndex {
				return fmt.Errorf("%w: image manifest that lists manifests", ErrFormat)
			}
		}
	}
	return nil
}
