// Package policydata is the policy pack bytes the WASM verifier hashes.
// The browser has no policy root. These are the packs next to this file,
// embedded at build time, so a finding fingerprint matches the CLI's
// fingerprint of the same pack. This package does not run the policy.
package policydata

import (
	"embed"
	"fmt"
	"io/fs"
	"strings"
)

//go:embed tr-02102-1 tr-02102-2 ietf-tls-baseline bafin-am-11-2026 nis-cg-roadmap
var files embed.FS

// Files returns one pack the way the CLI reads it: top-level files, keyed
// "<pack>/<filename>". name is the policy directory, not a path.
func Files(name string) (map[string][]byte, error) {
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, `\`) || !fs.ValidPath(name) {
		return nil, fmt.Errorf("policy %s: invalid name", name)
	}
	entries, err := files.ReadDir(name)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", name, err)
	}
	out := map[string][]byte{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := files.ReadFile(name + "/" + e.Name())
		if err != nil {
			return nil, err
		}
		out[name+"/"+e.Name()] = b
	}
	return out, nil
}
