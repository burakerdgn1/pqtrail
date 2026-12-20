package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"

	"pqtrail/internal/httpapi"
	"pqtrail/internal/rbac"
	"pqtrail/internal/store"
	"pqtrail/internal/verify"
)

var trustRootRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// postgresInventory is the application-role store behind serve.
type postgresInventory struct {
	*store.Store
}

// The store methods are the approval routes' persistence.
var _ httpapi.ApprovalStore = (*store.Store)(nil)

func (p postgresInventory) ProjectForApprovalRequest(ctx context.Context, requestID string) (string, bool) {
	projectID, ok, err := p.Store.ProjectForApprovalRequest(ctx, requestID)
	if err != nil || !ok {
		return "", false
	}
	return projectID, true
}

func (p postgresInventory) ProjectForApproval(ctx context.Context, approvalID string) (string, bool) {
	projectID, ok, err := p.Store.ProjectForApproval(ctx, approvalID)
	if err != nil || !ok {
		return "", false
	}
	return projectID, true
}

func (p postgresInventory) ProjectForScan(ctx context.Context, scanID string) (string, bool) {
	projectID, ok, err := p.Store.ProjectForScan(ctx, scanID)
	if err != nil || !ok {
		return "", false
	}
	return projectID, true
}

func (p postgresInventory) Bindings(ctx context.Context, issuer, subject string) ([]rbac.Binding, error) {
	return p.Store.Bindings(ctx, issuer, subject)
}

func scanKeys(edPath, mlPath, cpPath, trustRoot string, witnessFiles []string) (httpapi.ScanKeys, error) {
	if trustRoot != "" && !trustRootRE.MatchString(trustRoot) {
		return httpapi.ScanKeys{}, usageError{"--trust-root must be sha256:<64 hex>"}
	}
	ed, err := readPublicKey(edPath)
	if err != nil {
		return httpapi.ScanKeys{}, err
	}
	ml, err := readPublicKey(mlPath)
	if err != nil {
		return httpapi.ScanKeys{}, err
	}
	cp, err := readPublicKey(cpPath)
	if err != nil {
		return httpapi.ScanKeys{}, err
	}
	witnesses := make([]string, 0, len(witnessFiles))
	for _, path := range witnessFiles {
		vkey, err := readVKey(path)
		if err != nil {
			return httpapi.ScanKeys{}, err
		}
		witnesses = append(witnesses, vkey)
	}
	return httpapi.ScanKeys{
		Ed25519PEM:            ed,
		MLDSA65PEM:            ml,
		CheckpointVerifierKey: cp,
		TrustRoot:             trustRoot,
		Witnesses:             witnesses,
	}, nil
}

// checkServeWitnesses rejects a witness key the log verifier will not trust.
// An empty list leaves witness-less packages acceptable.
func checkServeWitnesses(keys httpapi.ScanKeys) error {
	v, err := verify.VerifierFromPEM(keys.Ed25519PEM, keys.MLDSA65PEM, keys.CheckpointVerifierKey)
	if err != nil {
		return err
	}
	for _, w := range keys.Witnesses {
		if _, err := v.WithWitness(w); err != nil {
			return fmt.Errorf("--witness: %w", err)
		}
	}
	return nil
}

func readPublicKey(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > 1<<20 {
		return "", fmt.Errorf("pqtrail server: key file %s", path)
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- the operator named this public key file.
	if err != nil {
		return "", err
	}
	if len(b) == 0 {
		return "", errors.New("pqtrail server: empty key file")
	}
	return string(b), nil
}
