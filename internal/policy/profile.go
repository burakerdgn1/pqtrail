package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// profileDir is the directory under the policy root that holds the profiles,
// one per directory: profiles/<name>/profile.json, and
// profiles/<name>@<version>/profile.json for later versions, as with packs.
const profileDir = "profiles"

// Profile is a named, versioned set of policy bundles.
type Profile struct {
	Name    string
	Version string
	Digest  string // "sha256:" + hex(sha256(JCS of profile.json))
	Refs    []Ref  // as listed in the file
}

// LoadProfile reads the profile spec, "name" or "name@version", from
// policyRoot. A version that is given must be the one of the file. Without one
// it is the version published first: "name" keeps its meaning.
func LoadProfile(policyRoot, spec string) (*Profile, error) {
	name, version, versioned := strings.Cut(spec, "@")
	if !refNameRe.MatchString(name) || versioned && !refVersionRe.MatchString(version) {
		return nil, fmt.Errorf("profile %q: want name or name@version", spec)
	}
	path := policyRoot
	dir := filepath.Base(versionDir(filepath.Join(policyRoot, profileDir), name, version))
	for _, part := range []string{profileDir, dir, "profile.json"} {
		path = filepath.Join(path, part)
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", spec, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("profile %q: %s is a symlink", spec, path)
		}
	}
	raw, err := readRegularFile(path)
	if err != nil {
		return nil, fmt.Errorf("profile %q: %w", spec, err)
	}
	var doc struct {
		Name     string   `json:"name"`
		Version  string   `json:"version"`
		Policies []string `json:"policies"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("profile %q: %w", spec, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("profile %q: trailing data", spec)
	}
	if doc.Name != name || !refVersionRe.MatchString(doc.Version) || versioned && doc.Version != version {
		return nil, fmt.Errorf("profile %q: the file declares %q version %q", spec, doc.Name, doc.Version)
	}
	if len(doc.Policies) == 0 {
		return nil, fmt.Errorf("profile %q: no policies", spec)
	}
	p := &Profile{Name: doc.Name, Version: doc.Version}
	for _, s := range doc.Policies {
		r, err := ParseRef(s)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", spec, err)
		}
		p.Refs = append(p.Refs, r)
	}
	canon, err := canonicalJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("profile %q: %w", spec, err)
	}
	sum := sha256.Sum256(canon)
	p.Digest = "sha256:" + hex.EncodeToString(sum[:])
	return p, nil
}
