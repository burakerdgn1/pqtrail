package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Limits for policy bundles. Bundles are small, hand-written Rego; anything
// larger is treated as an error rather than processed.
const (
	maxBundleFiles     = 256
	maxBundleFileBytes = 1 << 20
	maxBundleBytes     = 8 << 20
)

// dataFile is the bundle-relative path of the bundle's metadata / data
// document. It must contain
// {"pqtrail":{"policy":{"name":..,"version":..,"query":"data.pqtrail.<pkg>.findings"}}}
// and is loaded as the OPA data document.
const dataFile = "data.json"

var (
	refNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	refVersionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.-]{0,31}$`)
	// bundlePathRe restricts bundle file paths to plain ASCII so that the
	// manifest keys need no JSON escaping and sort identically in UTF-16 and
	// byte order.
	bundlePathRe = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	queryRe      = regexp.MustCompile(`^data\.pqtrail\.[a-z][a-z0-9_]*\.findings$`)
)

// Ref names a policy bundle and its version, written "name@version",
// for example "tr-02102-1@2026-01".
type Ref struct{ Name, Version string }

// String returns the "name@version" form of r.
func (r Ref) String() string { return r.Name + "@" + r.Version }

// ParseRef parses a "name@version" policy reference.
func ParseRef(s string) (Ref, error) {
	name, version, ok := strings.Cut(s, "@")
	if !ok {
		return Ref{}, fmt.Errorf("policy ref %q: want name@version", s)
	}
	if !refNameRe.MatchString(name) {
		return Ref{}, fmt.Errorf("policy ref %q: invalid name", s)
	}
	if !refVersionRe.MatchString(version) {
		return Ref{}, fmt.Errorf("policy ref %q: invalid version", s)
	}
	return Ref{Name: name, Version: version}, nil
}

// Bundle is a loaded policy bundle. The file contents are read once by Load;
// Evaluate uses exactly the bytes that Digest covers.
type Bundle struct {
	Ref    Ref
	Dir    string
	Digest string // "sha256:" + hex(sha256(JCS manifest {relpath: sha256hex}))

	// MoscaAllAssets asks for Mosca's inequality also on certificates, key
	// material and protocols, not only on algorithms
	// (data.json: pqtrail.policy.moscaAllAssets).
	MoscaAllAssets bool

	files map[string][]byte // bundle-relative, "/"-separated path -> content
	query string            // findings query declared in data.json
}

// Dir returns where ref is, or would be, below policyRoot. The version
// published first is in <name>, every other one in <name>@<version>, so that a
// new version leaves the published ones as they are. Load checks that the
// directory holds the version.
func Dir(policyRoot string, ref Ref) string {
	return versionDir(policyRoot, ref.Name, ref.Version)
}

func versionDir(parent, name, version string) string {
	if version != "" {
		dir := filepath.Join(parent, name+"@"+version)
		if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
			return dir
		}
	}
	return filepath.Join(parent, name)
}

// Load reads the bundle at Dir(policyRoot, ref), computes its digest over all
// regular files and checks that data.json declares the requested name and
// version. Symbolic links and non-regular files are rejected.
func Load(policyRoot string, ref Ref) (*Bundle, error) {
	if !refNameRe.MatchString(ref.Name) || !refVersionRe.MatchString(ref.Version) {
		return nil, fmt.Errorf("policy: invalid ref %q", ref.String())
	}
	dir := Dir(policyRoot, ref)
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", ref, err)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("policy %s: bundle directory %s is a symlink", ref, dir)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("policy %s: %s is not a directory", ref, dir)
	}

	files, err := readBundleFiles(dir)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", ref, err)
	}
	meta, err := checkMetadata(files, ref)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", ref, err)
	}
	digest, err := manifestDigest(files)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", ref, err)
	}
	return &Bundle{Ref: ref, Dir: dir, Digest: digest, MoscaAllAssets: meta.MoscaAllAssets, files: files, query: meta.Query}, nil
}

// Files returns a copy of the files Load read, keyed by bundle-relative path.
// The copy does not share backing arrays with the bundle.
func (b *Bundle) Files() map[string][]byte {
	if b == nil || len(b.files) == 0 {
		return map[string][]byte{}
	}
	out := make(map[string][]byte, len(b.files))
	for name, body := range b.files {
		out[name] = bytes.Clone(body)
	}
	return out
}

func readBundleFiles(dir string) (map[string][]byte, error) {
	files := map[string][]byte{}
	total := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		mode := d.Type()
		switch {
		case mode&fs.ModeSymlink != 0:
			return fmt.Errorf("symlink not allowed in policy bundle: %s", rel)
		case d.IsDir():
			return nil
		case !mode.IsRegular():
			return fmt.Errorf("non-regular file not allowed in policy bundle: %s", rel)
		}
		if !bundlePathRe.MatchString(rel) {
			return fmt.Errorf("unsupported file name in policy bundle: %q", rel)
		}
		if len(files) >= maxBundleFiles {
			return fmt.Errorf("policy bundle has more than %d files", maxBundleFiles)
		}
		content, err := readRegularFile(path)
		if err != nil {
			return err
		}
		total += len(content)
		if total > maxBundleBytes {
			return fmt.Errorf("policy bundle larger than %d bytes", maxBundleBytes)
		}
		files[rel] = content
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// readRegularFile reads path, refusing anything that is not (or stops being)
// a regular file of bounded size.
func readRegularFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- path comes from walking the bundle directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", path)
	}
	if fi.Size() > maxBundleFileBytes {
		return nil, fmt.Errorf("file larger than %d bytes: %s", maxBundleFileBytes, path)
	}
	content, err := io.ReadAll(io.LimitReader(f, maxBundleFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxBundleFileBytes {
		return nil, fmt.Errorf("file larger than %d bytes: %s", maxBundleFileBytes, path)
	}
	return content, nil
}

type metadataDoc struct {
	Pqtrail struct {
		Policy metadata `json:"policy"`
	} `json:"pqtrail"`
}

type metadata struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Query          string `json:"query"`
	MoscaAllAssets bool   `json:"moscaAllAssets"`
}

// checkMetadata validates data.json against ref and returns what it declares.
func checkMetadata(files map[string][]byte, ref Ref) (metadata, error) {
	raw, ok := files[dataFile]
	if !ok {
		return metadata{}, fmt.Errorf("missing %s", dataFile)
	}
	var md metadataDoc
	if err := json.Unmarshal(raw, &md); err != nil {
		return metadata{}, fmt.Errorf("%s: %w", dataFile, err)
	}
	if md.Pqtrail.Policy.Name != ref.Name {
		return metadata{}, fmt.Errorf("%s declares policy name %q, want %q", dataFile, md.Pqtrail.Policy.Name, ref.Name)
	}
	if md.Pqtrail.Policy.Version != ref.Version {
		return metadata{}, fmt.Errorf("%s declares policy version %q, want %q", dataFile, md.Pqtrail.Policy.Version, ref.Version)
	}
	if !queryRe.MatchString(md.Pqtrail.Policy.Query) {
		return metadata{}, fmt.Errorf("%s: invalid query %q, want data.pqtrail.<package>.findings", dataFile, md.Pqtrail.Policy.Query)
	}
	return md.Pqtrail.Policy, nil
}

// manifestDigest returns "sha256:"+hex(sha256(M)) where M is the JCS form of
// the object {"<relpath>": "<sha256hex of content>", ...} over all files.
//
// The manifest is built directly: keys are restricted to bundlePathRe (plain
// ASCII without characters that need escaping), values are lower-case hex,
// members are sorted bytewise (equal to UTF-16 order for ASCII) and no
// whitespace is emitted. For this input that is byte-identical to RFC 8785.
// TODO(jcs): build the manifest with encoding/json and internal/jcs.Canonicalize.
func manifestDigest(files map[string][]byte) (string, error) {
	paths := make([]string, 0, len(files))
	for p := range files {
		if !bundlePathRe.MatchString(p) {
			return "", fmt.Errorf("unsupported file name in policy bundle: %q", p)
		}
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var m bytes.Buffer
	m.WriteByte('{')
	for i, p := range paths {
		if i > 0 {
			m.WriteByte(',')
		}
		sum := sha256.Sum256(files[p])
		m.WriteByte('"')
		m.WriteString(p)
		m.WriteString(`":"`)
		m.WriteString(hex.EncodeToString(sum[:]))
		m.WriteByte('"')
	}
	m.WriteByte('}')
	sum := sha256.Sum256(m.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// errNotLoaded is returned by Evaluate for a Bundle not created by Load.
var errNotLoaded = errors.New("policy: bundle not loaded with Load")
