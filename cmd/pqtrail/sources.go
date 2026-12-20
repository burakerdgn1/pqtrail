package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"pqtrail/internal/cbom"
	"pqtrail/internal/discover/image"
	"pqtrail/internal/discover/keyfiles"
	"pqtrail/internal/discover/tlsscan"
	"pqtrail/internal/importer"
)

// sourceJSTS marks the assets of the JS/TS scanner, which does not do so itself.
const sourceJSTS = "jsts"

// sourceSet lists what one scan looks at besides the repository.
type sourceSet struct {
	keyfiles bool               // key and certificate files of the repository
	tls      *tlsscan.Allowlist // nil = no network access at all
	tlsOpts  tlsscan.Options
	images   []string
	imports  []string
}

func (s sourceSet) empty() bool {
	return s.tls == nil && len(s.images) == 0 && len(s.imports) == 0
}

// name is the target name of a scan without a repository.
func (s sourceSet) name() string {
	switch {
	case len(s.images) > 0:
		return filepath.Base(s.images[0])
	case len(s.imports) > 0:
		return filepath.Base(s.imports[0])
	}
	return "tls-targets"
}

// loadAllowlist reads the TLS allowlist. It must not come from the scanned
// repository: the target would then choose whom the operator connects to.
func loadAllowlist(path, repo string) (*tlsscan.Allowlist, error) {
	p, err := realAbs(path)
	if err != nil {
		return nil, err
	}
	if repo != "" && inside(p, repo) {
		return nil, fmt.Errorf("--tls-targets %s is inside the scanned repository; the target must not choose what is contacted", path)
	}
	raw, err := readBounded(p, tlsscan.MaxAllowlistBytes)
	if err != nil {
		return nil, fmt.Errorf("--tls-targets: %w", err)
	}
	return tlsscan.ParseAllowlist(raw)
}

// readBounded reads a regular file of at most max bytes.
func readBounded(path string, max int) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New(path + " is not a regular file")
	}
	f, err := os.Open(path) // #nosec G304 -- operator-named input
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return raw, nil
}

// collect returns one CBOM per source other than the JS/TS scanner.
func (s sourceSet) collect(ctx context.Context, repo string) ([]*cbom.BOM, error) {
	var out []*cbom.BOM
	if s.keyfiles {
		b, err := keyfiles.ScanDir(ctx, repo, keyfiles.Options{})
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	// Local inputs first: if one is bad, nothing is contacted.
	for _, p := range s.images {
		b, err := image.Scan(ctx, p, image.Options{})
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	for _, p := range s.imports {
		raw, err := readBounded(p, importer.MaxBytes)
		if err != nil {
			return nil, fmt.Errorf("--import: %w", err)
		}
		b, _, err := importer.Parse(raw, filepath.Base(p))
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if s.tls != nil {
		b, err := tlsscan.Scan(ctx, s.tls, s.tlsOpts)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// scanned says which kinds of source contributed to b. It reads only the CBOM,
// so that verify renders the same report as scan.
// unreadLayers warns about image layers that were skipped, or returns "".
func unreadLayers(b *cbom.BOM) string {
	scans, err := cbom.Scans(b)
	if err != nil {
		return ""
	}
	n := 0
	for _, s := range scans {
		if s.Imported || s.Tool != "pqtrail-scanner-image" {
			continue
		}
		for _, p := range s.Properties {
			if p.Name == "pqtrail:image.skipped.unsupportedLayer" {
				v, _ := strconv.Atoi(p.Value)
				n += v
			}
		}
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("unread container image layers: %d; keys, certificates and libraries in them are missing from this inventory", n)
}

// checkImageNames rejects images with the same file name: locations carry the
// name only, so their content could not be told apart.
func checkImageNames(images []string) error {
	seen := map[string]string{}
	for _, p := range images {
		abs, err := filepath.Abs(p)
		if err != nil {
			return fmt.Errorf("--image: %w", err)
		}
		name := strings.ToValidUTF8(filepath.Base(abs), "\uFFFD")
		if first, ok := seen[name]; ok {
			return usageError{fmt.Sprintf("--image %s and --image %s have the same file name; rename one, their locations could not be told apart", first, p)}
		}
		seen[name] = p
	}
	return nil
}

func scanned(b *cbom.BOM) map[string]bool {
	kinds := map[string]string{
		"pqtrail-scanner-jsts": sourceJSTS, "pqtrail-scanner-keyfiles": "keyfile",
		"pqtrail-scanner-image": "image", "pqtrail-scanner-tls": "tls",
	}
	out := map[string]bool{}
	scans, err := cbom.Scans(b)
	if err != nil {
		return out
	}
	for _, s := range scans {
		if k := kinds[s.Tool]; k != "" && !s.Imported {
			out[k] = true
		}
		if s.Imported {
			out["import"] = true
		}
	}
	// An imported CBOM need not name a tool.
	for _, c := range cbom.CryptoAssets(b) {
		if slices.ContainsFunc(c.Properties, func(p cbom.Property) bool { return p.Name == cbom.PropSource && p.Value == "import" }) {
			out["import"] = true
		}
	}
	return out
}

// limits says what the sources of this scan can and cannot see.
func limits(from map[string]bool) []string {
	var out []string
	if from[sourceJSTS] {
		out = append(out,
			"Commit is the target's HEAD. pqtrail does not run git on the target, so uncommitted and untracked files in the scanned directory are included and not distinguished.",
			"JS/TS sources are analysed statically (TypeScript Compiler API). Values computed at run time (environment, parameters, user input) are reported as unresolved, never guessed.",
			"node_modules, dist, build, out, coverage, vendor, *.min.js and *.d.ts are skipped by default; third-party dependency code is not analysed.",
			"Calls through wrappers or dynamic dispatch the scanner does not model may be missed (false negatives). Corpus precision/recall: see docs/notes/f1-rapor.md.")
	}
	var absent []string
	for _, k := range []struct{ kind, limit, missing string }{
		{"keyfile", "Key and certificate files: no password is tried, so the content of encrypted containers is unknown; JWK and base64-wrapped PEM are not recognised.", "key-file"},
		{"image", "Container images are read from local archives only. Libraries come from the dpkg and apk databases; no algorithms are inferred from them. zstd, bzip2 and xz layers are not read: such layers and their whiteouts are skipped, so files of lower layers that they delete are reported as present.", "container"},
		{"tls", "TLS: only the allowlisted targets were contacted, and only what Go crypto/tls can offer is visible (see the tls entries under scan coverage).", "network or TLS"},
		{"import", "Imported CBOMs are taken as their tools wrote them; pqtrail did not verify their statements.", ""},
	} {
		switch {
		case from[k.kind]:
			out = append(out, k.limit)
		case k.missing != "":
			absent = append(absent, k.missing)
		}
	}
	if len(absent) > 0 {
		out = append(out, "Not scanned in this run: "+strings.Join(absent, ", ")+".")
	}
	return append(out, "Each policy bundle covers part of its source document; points the source does not state explicitly are listed in the bundle's UNVERIFIED.md.")
}
