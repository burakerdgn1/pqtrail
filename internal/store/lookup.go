package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// ProjectForScan returns the project that owns a scan.
// ok is false when this store has no such scan.
func (s *Store) ProjectForScan(ctx context.Context, scanID string) (string, bool, error) {
	if scanID == "" {
		return "", false, errors.New("store: empty scan id")
	}
	var projectID string
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		return conn.QueryRow(ctx, `SELECT project_id FROM scans WHERE id = $1`, scanID).Scan(&projectID)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: scan: %w", err)
	}
	return projectID, true, nil
}

// EvidencePackage returns a copy of the package stored for a scan.
// ok is false when this store has no such scan.
func (s *Store) EvidencePackage(ctx context.Context, scanID string) ([]byte, bool, error) {
	if scanID == "" {
		return nil, false, errors.New("store: empty scan id")
	}
	var pkg []byte
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		return conn.QueryRow(ctx, `SELECT evidence_package FROM scans WHERE id = $1`, scanID).Scan(&pkg)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("store: scan: %w", err)
	}
	return bytes.Clone(pkg), true, nil
}
