package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/cbom"
)

// ProjectRecord is one stored project.
type ProjectRecord struct {
	ID   string
	Name string
}

// ScanRecord is one stored scan.
type ScanRecord struct {
	ID         string
	Commit     string
	CBOMDigest string
	ScannedAt  time.Time
}

// OccurrenceRecord is one usage of an asset in the latest scan.
type OccurrenceRecord struct {
	Location      string
	Line          int
	SnippetDigest string
}

// AssetRecord is one cryptographic asset from the latest scan.
type AssetRecord struct {
	ID          string
	StableID    string
	Name        string
	Primitive   string
	Source      string
	Resolution  string
	Occurrences []OccurrenceRecord
}

// FindingRecord is one finding and the status the server shows.
type FindingRecord struct {
	ID          string
	Fingerprint string
	RuleID      string
	AssetID     string
	Severity    string
	Deadline    string
	Status      string
}

// HistoryRecord is one finding whose presence changed between the latest two scans.
type HistoryRecord struct {
	ID          string
	Fingerprint string
	RuleID      string
	Change      string
}

// ListProjects returns every project, ordered by id.
func (s *Store) ListProjects(ctx context.Context) ([]ProjectRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := []ProjectRecord{}
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, `SELECT id, name FROM projects ORDER BY id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rec ProjectRecord
			if err := rows.Scan(&rec.ID, &rec.Name); err != nil {
				return err
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list projects: %w", err)
	}
	return out, nil
}

// ListScanRecords returns scans for the project, ordered by id.
func (s *Store) ListScanRecords(ctx context.Context, projectID, cursor string, limit int) ([]ScanRecord, string, error) {
	ids, next, err := s.ListScans(ctx, projectID, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	out := make([]ScanRecord, 0, len(ids))
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		for _, id := range ids {
			var rec ScanRecord
			var digest []byte
			if err := conn.QueryRow(ctx, `
SELECT id, commit_sha, cbom_digest, scanned_at FROM scans WHERE id = $1`, id).Scan(&rec.ID, &rec.Commit, &digest, &rec.ScannedAt); err != nil {
				return err
			}
			rec.CBOMDigest = "sha256:" + hex.EncodeToString(digest)
			rec.ScannedAt = rec.ScannedAt.UTC()
			out = append(out, rec)
		}
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("store: list scans: %w", err)
	}
	return out, next, nil
}

// ListAssetRecords returns assets from the project's latest scan, ordered by id.
func (s *Store) ListAssetRecords(ctx context.Context, projectID, cursor string, limit int) ([]AssetRecord, string, error) {
	if err := checkPage(projectID, limit); err != nil {
		return nil, "", err
	}
	var out []AssetRecord
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, `
SELECT a.id, a.stable_id, sa.component, sa.occurrences
FROM scan_assets sa
JOIN assets a ON a.id = sa.asset_id
WHERE a.project_id = $1
  AND sa.scan_id = (
    SELECT id FROM scans WHERE project_id = $1
    ORDER BY scanned_at DESC, id DESC LIMIT 1
  )
  AND sa.component->>'type' = 'cryptographic-asset'
  AND ($2 = '' OR a.id > $2)
ORDER BY a.id
LIMIT $3`, projectID, cursor, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rec AssetRecord
			var component, occurrences []byte
			if err := rows.Scan(&rec.ID, &rec.StableID, &component, &occurrences); err != nil {
				return err
			}
			if err := fillAsset(&rec, component, occurrences); err != nil {
				return err
			}
			out = append(out, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, "", fmt.Errorf("store: list assets: %w", err)
	}
	return pageRecords(out, limit, func(r AssetRecord) string { return r.ID })
}

// ListFindingRecords returns findings for the project, ordered by id.
func (s *Store) ListFindingRecords(ctx context.Context, projectID, cursor string, limit int) ([]FindingRecord, string, error) {
	ids, next, err := s.ListFindings(ctx, projectID, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	out := make([]FindingRecord, 0, len(ids))
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		for _, id := range ids {
			var rec FindingRecord
			var severity *string
			var deadline *time.Time
			if err := conn.QueryRow(ctx, `
SELECT f.id, f.fingerprint, f.rule_id, f.asset_id, o.severity, o.deadline
FROM findings f
LEFT JOIN LATERAL (
    SELECT o.severity, o.deadline
    FROM finding_observations o
    JOIN scans s ON s.id = o.scan_id
    WHERE o.finding_id = f.id
    ORDER BY s.scanned_at DESC, s.id DESC
    LIMIT 1
) o ON true
WHERE f.id = $1`, id).Scan(&rec.ID, &rec.Fingerprint, &rec.RuleID, &rec.AssetID, &severity, &deadline); err != nil {
				return err
			}
			if severity != nil {
				rec.Severity = *severity
			}
			if deadline != nil {
				rec.Deadline = deadline.UTC().Format(time.DateOnly)
			}
			out = append(out, rec)
		}
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("store: list findings: %w", err)
	}
	for i := range out {
		status, err := s.FindingStatus(ctx, out[i].ID)
		if err != nil {
			return nil, "", err
		}
		out[i].Status = status
	}
	return out, next, nil
}

// ListHistoryRecords returns findings whose presence differs between the latest two scans.
func (s *Store) ListHistoryRecords(ctx context.Context, projectID, cursor string, limit int) ([]HistoryRecord, string, error) {
	ids, next, err := s.ListHistory(ctx, projectID, cursor, limit)
	if err != nil {
		return nil, "", err
	}
	out := make([]HistoryRecord, 0, len(ids))
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		incomplete, err := latestScanIncomplete(ctx, conn, projectID)
		if err != nil {
			return err
		}
		for _, id := range ids {
			var rec HistoryRecord
			var inLatest bool
			if err := conn.QueryRow(ctx, `
SELECT f.id, f.fingerprint, f.rule_id,
  EXISTS (
    SELECT 1 FROM finding_observations o
    WHERE o.finding_id = f.id
      AND o.scan_id = (
        SELECT id FROM scans WHERE project_id = $2
        ORDER BY scanned_at DESC, id DESC LIMIT 1
      )
  )
FROM findings f
WHERE f.id = $1`, id, projectID).Scan(&rec.ID, &rec.Fingerprint, &rec.RuleID, &inLatest); err != nil {
				return err
			}
			if inLatest {
				rec.Change = "new"
			} else if incomplete {
				rec.Change = "unverified"
			} else {
				rec.Change = "resolved"
			}
			out = append(out, rec)
		}
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("store: list history: %w", err)
	}
	return out, next, nil
}

func fillAsset(rec *AssetRecord, component, occurrences []byte) error {
	var c cbom.Component
	if err := json.Unmarshal(component, &c); err != nil {
		return fmt.Errorf("store: asset component: %w", err)
	}
	rec.Name = c.Name
	rec.Source = c.Prop(cbom.PropSource)
	rec.Resolution = c.Prop(cbom.PropResolution)
	if rec.Resolution == "" && c.Type == cbom.TypeCryptoAsset {
		rec.Resolution = "unresolved"
	}
	if c.CryptoProperties != nil {
		if c.CryptoProperties.AlgorithmProperties != nil && c.CryptoProperties.AlgorithmProperties.Primitive != "" {
			rec.Primitive = c.CryptoProperties.AlgorithmProperties.Primitive
		} else {
			rec.Primitive = c.CryptoProperties.AssetType
		}
	}
	var occ []cbom.Occurrence
	if len(occurrences) > 0 {
		if err := json.Unmarshal(occurrences, &occ); err != nil {
			return fmt.Errorf("store: asset occurrences: %w", err)
		}
	}
	rec.Occurrences = make([]OccurrenceRecord, 0, len(occ))
	for _, o := range occ {
		item := OccurrenceRecord{Location: o.Location, SnippetDigest: snippetFromContext(o.AdditionalContext)}
		if o.Line != nil {
			item.Line = *o.Line
		}
		rec.Occurrences = append(rec.Occurrences, item)
	}
	return nil
}

func snippetFromContext(s string) string {
	const mark = "pqtrail:snippet="
	i := strings.Index(s, mark)
	if i < 0 {
		return ""
	}
	rest := s[i+len(mark):]
	if j := strings.IndexByte(rest, ' '); j >= 0 {
		rest = rest[:j]
	}
	if !digestOK(rest) {
		return ""
	}
	return rest
}

type componentQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// latestScanIncomplete reports whether the project's latest scan has any
// cryptographic-asset whose pqtrail:resolution is not exactly "resolved".
// File and other non-crypto components are not crypto uses. A missing or
// empty property on a cryptographic asset counts as incomplete. A scan with
// no stored cryptographic assets is complete.
func latestScanIncomplete(ctx context.Context, q componentQuerier, projectID string) (bool, error) {
	rows, err := q.Query(ctx, `
SELECT sa.component
FROM scan_assets sa
WHERE sa.scan_id = (
    SELECT id FROM scans WHERE project_id = $1
    ORDER BY scanned_at DESC, id DESC LIMIT 1
)
  AND sa.component->>'type' = 'cryptographic-asset'`, projectID)
	if err != nil {
		return false, fmt.Errorf("store: scan resolution: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var component []byte
		if err := rows.Scan(&component); err != nil {
			return false, fmt.Errorf("store: scan resolution: %w", err)
		}
		var c cbom.Component
		if err := json.Unmarshal(component, &c); err != nil {
			return false, fmt.Errorf("store: asset component: %w", err)
		}
		if c.Prop(cbom.PropResolution) != "resolved" {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("store: scan resolution: %w", err)
	}
	return false, nil
}

func checkPage(projectID string, limit int) error {
	if projectID == "" {
		return errors.New("store: empty project id")
	}
	if limit < 1 || limit > 1000 {
		return fmt.Errorf("store: page limit %d", limit)
	}
	return nil
}

func pageRecords[T any](got []T, limit int, id func(T) string) ([]T, string, error) {
	next := ""
	if len(got) > limit {
		got = got[:limit]
		next = id(got[len(got)-1])
	}
	if got == nil {
		got = []T{}
	}
	return got, next, nil
}
