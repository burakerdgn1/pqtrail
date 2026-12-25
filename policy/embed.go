// Package policydata is the policy pack bytes the WASM verifier hashes.
// The browser has no policy root. These are the packs next to this file,
// embedded at build time, so a finding fingerprint matches the CLI's
// fingerprint of the same pack. This package does not run the policy.
package policydata

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

//go:embed tr-02102-1 tr-02102-1@2026-01.1 tr-02102-1@2026-01.2 tr-02102-2 tr-02102-2@2026-01.1
//go:embed ietf-tls-baseline bafin-am-11-2026 bafin-am-11-2026@2026-12-07.1 nis-cg-roadmap
//go:embed pqc-leitlinie-de bsi-ecc-hinweis
//go:embed bafin-am-11-2026@2026-12-07.2 pqc-leitlinie-de@2026-09-11.1 bsi-ecc-hinweis@2026-12-18.1
var files embed.FS

// Files returns one pack the way the CLI reads it: top-level files, keyed
// "<pack>/<filename>". As in internal/policy, the version published first is in
// the directory <name>, every other one in <name>@<version>; the content has to
// declare the version. The caller compares it with the recorded digest.
func Files(name, version string) (map[string][]byte, error) {
	dir := name + "@" + version
	for _, part := range []string{name, dir} {
		if part == "" || part == "." || strings.ContainsAny(part, `/\`) || !fs.ValidPath(part) {
			return nil, fmt.Errorf("policy %s: invalid name", dir)
		}
	}
	entries, err := files.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		dir = name
		entries, err = files.ReadDir(dir)
	}
	if err != nil {
		return nil, fmt.Errorf("policy %s@%s: %w", name, version, err)
	}
	out := map[string][]byte{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := files.ReadFile(dir + "/" + e.Name())
		if err != nil {
			return nil, err
		}
		out[name+"/"+e.Name()] = b
	}
	if err := CheckVersion(out[name+"/data.json"], name, version); err != nil {
		return nil, err
	}
	return out, nil
}

// CheckVersion compares the name and version that a pack's data.json declares
// with those the evidence names.
func CheckVersion(data []byte, name, version string) error {
	var md struct {
		Pqtrail struct {
			Policy struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"policy"`
		} `json:"pqtrail"`
	}
	if err := json.Unmarshal(data, &md); err != nil {
		return fmt.Errorf("policy %s@%s: data.json: %w", name, version, err)
	}
	if got := md.Pqtrail.Policy; got.Name != name || got.Version != version {
		return fmt.Errorf("policy %s@%s: not available, data.json declares %q version %q", name, version, got.Name, got.Version)
	}
	return nil
}
