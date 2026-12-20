package verify

import (
	"bytes"
	"fmt"

	"pqtrail/internal/rescan"
)

// PredicateRescanDiff is the in-toto predicate of a rescan comparison.
const PredicateRescanDiff = rescan.PredicateType

// ErrRescanDiff is returned when a rescan-diff statement does not match the
// two scans it claims to describe.
var ErrRescanDiff = errRescanDiff{}

type errRescanDiff struct{}

func (errRescanDiff) Error() string { return "evidence: rescan diff mismatch" }

// VerifyDiffScans recomputes the diff of prev and next and checks that
// statement is the deterministic payload of that comparison.
func VerifyDiffScans(prev, next rescan.Scan, statement []byte) error {
	got, err := rescan.Diff(prev, next)
	if err != nil {
		return err
	}
	parsed, err := rescan.ParseStatement(statement)
	if err != nil {
		return err
	}
	want, err := rescan.StatementBytes(got)
	if err != nil {
		return err
	}
	have, err := rescan.StatementBytes(parsed)
	if err != nil {
		return err
	}
	if !bytes.Equal(want, have) {
		return fmt.Errorf("%w", ErrRescanDiff)
	}
	return nil
}

// VerifyDiff checks two evidence packages and a rescan-diff statement
// offline. Package signatures are not re-checked here; the auditor verifies
// each package with the existing bundle verifier. Scan identity is the
// SHA-256 of the package bytes.
func VerifyDiff(prevPackage, newPackage, statement []byte) (err error) {
	defer func() {
		if rec := recover(); rec != nil {
			err = fmt.Errorf("%w: panic", ErrMalformedBundle)
		}
	}()
	if bytes.Equal(prevPackage, newPackage) {
		return rescan.ErrSamePackage
	}
	prev, err := scanFromPackage(prevPackage)
	if err != nil {
		return err
	}
	next, err := scanFromPackage(newPackage)
	if err != nil {
		return err
	}
	return VerifyDiffScans(prev, next, statement)
}

func scanFromPackage(pkg []byte) (rescan.Scan, error) {
	p, err := ParsePackage(pkg)
	if err != nil {
		return rescan.Scan{}, err
	}
	b, err := ParseBundle([]byte(p.Bundle))
	if err != nil {
		return rescan.Scan{}, err
	}
	cbomRaw, ok := b.Artifacts[EntryCBOM]
	if !ok || len(cbomRaw) == 0 {
		return rescan.Scan{}, fmt.Errorf("%w: package has no CBOM artifact", ErrMalformedBundle)
	}
	evalRaw, ok := b.Artifacts[EntryEvaluation]
	if !ok || len(evalRaw) == 0 {
		return rescan.Scan{}, fmt.Errorf("%w: package has no evaluation artifact", ErrMalformedBundle)
	}
	return rescan.Scan{
		ID:         rescan.ScanIDFromPackage(pkg),
		CBOM:       cbomRaw,
		Evaluation: evalRaw,
		Package:    pkg,
	}, nil
}
