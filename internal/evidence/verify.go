package evidence

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"pqtrail/internal/verify"
)

// VerifyBundle verifies a bundle completely and offline against the log in logDir.
// Verification itself runs in internal/verify; this wrapper only reads the directory.
func VerifyBundle(ctx context.Context, bundleBytes []byte, logDir string, v *Verifier) (*Verified, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil verifier", ErrInvalidKey)
	}
	if logDir == "" {
		return nil, fmt.Errorf("%w: no log directory given", ErrLogRead)
	}
	return verify.Verify(ctx, bundleBytes, dirFetcher{root: logDir}, v)
}

// ReportBundle verifies the bundle and returns the same per-check report as WASM.
func ReportBundle(ctx context.Context, bundleBytes []byte, logDir string, v *Verifier) (*Verified, []verify.Check, []verify.InclusionPath, error) {
	if v == nil {
		return nil, nil, nil, fmt.Errorf("%w: nil verifier", ErrInvalidKey)
	}
	if logDir == "" {
		return nil, nil, nil, fmt.Errorf("%w: no log directory given", ErrLogRead)
	}
	return verify.ReportBundle(ctx, bundleBytes, dirFetcher{root: logDir}, v)
}

// VerifyLoggedEnvelope checks a DSSE envelope's hybrid signature, predicate
// type, and inclusion in the log directory. It returns the statement payload.
func VerifyLoggedEnvelope(ctx context.Context, envelopeBytes []byte, logDir string, v *Verifier, predicateType string) ([]byte, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil verifier", ErrInvalidKey)
	}
	if logDir == "" {
		return nil, fmt.Errorf("%w: no log directory given", ErrLogRead)
	}
	return verify.VerifyLoggedEnvelope(ctx, envelopeBytes, dirFetcher{root: logDir}, v, predicateType)
}

// dirFetcher reads log-relative paths. A missing file is os.ErrNotExist.
type dirFetcher struct{ root string }

func (d dirFetcher) Read(_ context.Context, p string) ([]byte, error) {
	if p == "" || strings.Contains(p, "..") || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) {
		return nil, fmt.Errorf("%w: path %q", ErrLogRead, p)
	}
	clean := filepath.Clean(filepath.FromSlash(p))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("%w: path %q", ErrLogRead, p)
	}
	return os.ReadFile(filepath.Join(d.root, clean)) // #nosec G304 -- path is a log-relative tile, not caller free-form.
}
