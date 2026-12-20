package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
)

// ErrUnknownFinding is returned when findingID is not stored.
var ErrUnknownFinding = errors.New("store: unknown finding")

// FindingStatus is the status the server shows for one finding.
// Accepted and expired come from approval.Evaluate at the project's latest
// scan witness time, using the latest trust document. The wall clock and a
// single approvals row are not enough. A risk-acceptance consumption does
// not clear acceptance. Action approvals are not a finding status.
func (s *Store) FindingStatus(ctx context.Context, findingID string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if findingID == "" {
		return "", errors.New("store: empty finding id")
	}
	var status string
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		var project, fp string
		err = tx.QueryRow(ctx, `SELECT project_id, fingerprint FROM findings WHERE id = $1`, findingID).Scan(&project, &fp)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnknownFinding
		}
		if err != nil {
			return fmt.Errorf("store: finding status: %w", err)
		}
		observed, when, ref, haveObs, err := loadFindingView(ctx, tx, findingID, project, fp)
		if err != nil {
			return err
		}
		reqs, apprs, revs, err := loadRiskEnvelopes(ctx, tx, project, fp)
		if err != nil {
			return err
		}
		// Loaded so a consumption row is part of the read. It is not an
		// Evaluate input: consumption applies to kind action only, and a
		// risk-acceptance consumption makes Evaluate fail the whole call.
		if err := discardRiskConsumptions(ctx, tx, project, fp); err != nil {
			return err
		}
		if len(reqs) == 0 {
			status = foldRiskStatus(nil, fp, observed)
			return applyIncompleteScan(ctx, tx, project, &status)
		}
		if !haveObs {
			sev, err := strictestSeverity(reqs)
			if err != nil {
				return err
			}
			ref = approval.FindingRef{Fingerprint: fp, Severity: sev}
		}
		doc, digest, err := currentTrust(ctx, tx)
		if err != nil {
			return fmt.Errorf("store: finding status: %w", err)
		}
		outcomes, err := approval.Evaluate(approval.Input{
			Trust:       doc,
			TrustDigest: digest,
			Time:        when,
			Findings:    []approval.FindingRef{ref},
			Requests:    reqs,
			Approvals:   apprs,
			Revocations: revs,
		})
		if err != nil {
			return fmt.Errorf("store: finding status: %w", err)
		}
		status = foldRiskStatus(outcomes, fp, observed)
		return applyIncompleteScan(ctx, tx, project, &status)
	})
	if err != nil {
		return "", err
	}
	return status, nil
}

func loadFindingView(ctx context.Context, tx pgx.Tx, findingID, project, fp string) (observed bool, when time.Time, ref approval.FindingRef, haveObs bool, err error) {
	var witness *time.Time
	scanErr := tx.QueryRow(ctx, `
SELECT witness_time FROM scans
WHERE project_id = $1
ORDER BY scanned_at DESC, id DESC
LIMIT 1`, project).Scan(&witness)
	if scanErr != nil && !errors.Is(scanErr, pgx.ErrNoRows) {
		return false, time.Time{}, approval.FindingRef{}, false, fmt.Errorf("store: finding status: %w", scanErr)
	}
	if witness != nil {
		when = witness.UTC()
	}
	err = tx.QueryRow(ctx, `
SELECT EXISTS (
    SELECT 1 FROM finding_observations o
    WHERE o.finding_id = $1
      AND o.scan_id = (
          SELECT s.id FROM scans s
          WHERE s.project_id = $2
          ORDER BY s.scanned_at DESC, s.id DESC
          LIMIT 1
      )
)`, findingID, project).Scan(&observed)
	if err != nil {
		return false, time.Time{}, approval.FindingRef{}, false, fmt.Errorf("store: finding status: %w", err)
	}
	var sev string
	var deadline *time.Time
	err = tx.QueryRow(ctx, `
SELECT o.severity, o.deadline
FROM finding_observations o
JOIN scans s ON s.id = o.scan_id
WHERE o.finding_id = $1
ORDER BY s.scanned_at DESC, s.id DESC
LIMIT 1`, findingID).Scan(&sev, &deadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return observed, when, approval.FindingRef{}, false, nil
	}
	if err != nil {
		return false, time.Time{}, approval.FindingRef{}, false, fmt.Errorf("store: finding status: %w", err)
	}
	ref = approval.FindingRef{Fingerprint: fp, Severity: sev}
	if deadline != nil {
		ref.Deadline = deadline.UTC().Format(time.DateOnly)
	}
	return observed, when, ref, true, nil
}

func loadRiskEnvelopes(ctx context.Context, tx pgx.Tx, project, fp string) (reqs, apprs, revs []*evidence.Envelope, err error) {
	reqRaw, err := loadByteColumn(ctx, tx, `
SELECT envelope FROM approval_requests
WHERE project_id = $1 AND fingerprint = $2 AND envelope IS NOT NULL
ORDER BY id`, project, fp)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("store: finding status: %w", err)
	}
	reqs, err = parseEnvelopes(reqRaw)
	if err != nil || len(reqs) == 0 {
		return reqs, nil, nil, err
	}
	apRaw, err := loadByteColumn(ctx, tx, `
SELECT a.envelope
FROM approvals a
JOIN approval_requests r ON r.id = a.request_id
WHERE r.project_id = $1 AND r.fingerprint = $2 AND a.envelope IS NOT NULL
ORDER BY a.id`, project, fp)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("store: finding status: %w", err)
	}
	revRaw, err := loadByteColumn(ctx, tx, `
SELECT v.leaf
FROM revocations v
JOIN approval_requests r ON r.id = v.request_id
WHERE r.project_id = $1 AND r.fingerprint = $2
ORDER BY v.request_id`, project, fp)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("store: finding status: %w", err)
	}
	apprs, err = parseEnvelopes(apRaw)
	if err != nil {
		return nil, nil, nil, err
	}
	revs, err = parseEnvelopes(revRaw)
	if err != nil {
		return nil, nil, nil, err
	}
	return reqs, apprs, revs, nil
}

func discardRiskConsumptions(ctx context.Context, tx pgx.Tx, project, fp string) error {
	_, err := loadByteColumn(ctx, tx, `
SELECT c.leaf
FROM consumptions c
JOIN approval_requests r ON r.id = c.request_id
WHERE r.project_id = $1 AND r.fingerprint = $2`, project, fp)
	if err != nil {
		return fmt.Errorf("store: finding status: %w", err)
	}
	return nil
}

func loadByteColumn(ctx context.Context, tx pgx.Tx, query string, args ...any) ([][]byte, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][]byte
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		if len(b) == 0 {
			continue
		}
		out = append(out, append([]byte(nil), b...))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseEnvelopes(raws [][]byte) ([]*evidence.Envelope, error) {
	out := make([]*evidence.Envelope, 0, len(raws))
	for _, raw := range raws {
		env, err := evidence.ParseEnvelope(raw)
		if err != nil {
			return nil, fmt.Errorf("store: finding status: %w", err)
		}
		out = append(out, env)
	}
	return out, nil
}

func strictestSeverity(envs []*evidence.Envelope) (string, error) {
	rank := map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	best := ""
	for _, env := range envs {
		st, err := evidence.ParseStatement(env.Payload)
		if err != nil {
			return "", fmt.Errorf("store: finding status: %w", err)
		}
		var req approval.Request
		if err := st.DecodePredicate(&req); err != nil {
			return "", fmt.Errorf("store: finding status: %w", err)
		}
		r, ok := rank[req.Severity]
		if !ok {
			return "", fmt.Errorf("store: finding status: severity %q", req.Severity)
		}
		if best == "" || r > rank[best] {
			best = req.Severity
		}
	}
	if best == "" {
		return "", errors.New("store: finding status: no request severity")
	}
	return best, nil
}

// foldRiskStatus maps risk-acceptance outcomes for fingerprint.
// Accepted wins. An in-window revocation keeps an older expiry from
// reporting expired. Anything else is resolved when the latest scan has
// no observation, and open when it does.
func foldRiskStatus(outcomes []approval.Outcome, fingerprint string, observed bool) string {
	accepted, expired, revoked := false, false, false
	for _, o := range outcomes {
		if o.Kind != approval.KindRiskAcceptance || o.Fingerprint != fingerprint {
			continue
		}
		switch o.Status {
		case approval.StatusAccepted:
			accepted = true
		case approval.StatusExpired:
			expired = true
		case approval.StatusRevoked:
			revoked = true
		}
	}
	if accepted {
		return string(approval.StatusAccepted)
	}
	if expired && !revoked {
		return string(approval.StatusExpired)
	}
	if !observed {
		return "resolved"
	}
	return "open"
}

// applyIncompleteScan keeps accepted and expired. A finding that would be
// resolved becomes unverified when the latest scan is incomplete.
func applyIncompleteScan(ctx context.Context, tx pgx.Tx, project string, status *string) error {
	if *status != "resolved" {
		return nil
	}
	incomplete, err := latestScanIncomplete(ctx, tx, project)
	if err != nil {
		return err
	}
	if incomplete {
		*status = "unverified"
	}
	return nil
}
