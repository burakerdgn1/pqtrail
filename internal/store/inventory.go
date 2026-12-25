package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/transparency-dev/tessera/api/layout"

	"pqtrail/internal/cbom"
	"pqtrail/internal/fingerprint"
	"pqtrail/internal/policy"
	"pqtrail/internal/rbac"
	"pqtrail/internal/verify"
)

// Properties carried on a CBOM component. A finding fingerprint is the
// pqtrail:findingFingerprint value for that rule when the component has one.
// Otherwise it is fingerprint.Fingerprint of the bom-ref, the rule id, the
// pqtrail:ruleContent digest (or pqtrail:ruleContent.<ruleID>), and the
// locations FromComponent reads from the same component.
const (
	propFindingFingerprint = "pqtrail:findingFingerprint"
	propRuleContent        = "pqtrail:ruleContent"
)

// Sentinels callers can classify with errors.Is. The text stays stable
// because existing tests match these phrases.
var (
	ErrUnknownProject = errors.New("store: unknown project")
	ErrVerify         = errors.New("store: verify")
	ErrConflict       = errors.New("store: conflict")
)

// IngestScan is one evidence package for a project. The PEM texts and the
// checkpoint verifier key are the caller's trusted keys. TrustRoot is empty
// unless the package carries decisions.
type IngestScan struct {
	ProjectID             string
	Uploader              string
	Package               []byte
	Ed25519PEM            string
	MLDSA65PEM            string
	CheckpointVerifierKey string
	TrustRoot             string
	// Witnesses are witness.vkey lines the operator configured. Empty accepts
	// a checkpoint with no witness line and rejects one that has any.
	Witnesses []string
	Now       time.Time
}

// CreateProject inserts a project. The id and the name are both unique.
func (s *Store) CreateProject(ctx context.Context, id, name string) error {
	if id == "" || name == "" {
		return errors.New("store: empty project id or name")
	}
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `INSERT INTO projects (id, name) VALUES ($1, $2)`, id, name)
		return err
	})
	if err != nil {
		if isUnique(err) {
			return fmt.Errorf("%w: name", ErrConflict)
		}
		return fmt.Errorf("store: project: %w", err)
	}
	return nil
}

// IngestScan verifies the package, then inserts the scan, its assets and its
// findings. A package that fails verification is not stored. The scan id is
// the hex SHA-256 of the package bytes. The same package returns that id and
// does not add a second scans row. findings.last_scan_id is set only on the
// first insert of a fingerprint.
func (s *Store) IngestScan(ctx context.Context, in IngestScan) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if in.ProjectID == "" || in.Uploader == "" || len(in.Package) == 0 {
		return "", errors.New("store: incomplete scan")
	}
	verified, err := verifyIngest(ctx, in)
	if err != nil {
		return "", err
	}
	plan, err := buildPlan(in, verified)
	if err != nil {
		return "", err
	}
	err = s.withConn(ctx, func(conn *pgx.Conn) error {
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := insertPlan(ctx, tx, in, plan); err != nil {
			return err
		}
		return tx.Commit(ctx)
	})
	if err != nil {
		return "", err
	}
	return plan.id, nil
}

// ListScans returns scan ids for the project, ordered by id.
// cursor is the last id of the previous page, or empty for the first page.
// The next cursor is empty when the page is not full.
func (s *Store) ListScans(ctx context.Context, projectID, cursor string, limit int) ([]string, string, error) {
	return s.listPage(ctx, projectID, cursor, limit, `
SELECT id FROM scans
WHERE project_id = $1 AND ($2 = '' OR id > $2)
ORDER BY id
LIMIT $3`)
}

// ListAssets returns asset ids for the project, ordered by id.
func (s *Store) ListAssets(ctx context.Context, projectID, cursor string, limit int) ([]string, string, error) {
	return s.listPage(ctx, projectID, cursor, limit, `
SELECT id FROM assets
WHERE project_id = $1 AND ($2 = '' OR id > $2)
ORDER BY id
LIMIT $3`)
}

// ListFindings returns finding ids for the project, ordered by id.
func (s *Store) ListFindings(ctx context.Context, projectID, cursor string, limit int) ([]string, string, error) {
	return s.listPage(ctx, projectID, cursor, limit, `
SELECT id FROM findings
WHERE project_id = $1 AND ($2 = '' OR id > $2)
ORDER BY id
LIMIT $3`)
}

// ListHistory returns finding ids whose presence differs between the latest
// two scans of the project, ordered by finding id. One scan, or none, is an
// empty page. The cursor is the last id of the previous page.
func (s *Store) ListHistory(ctx context.Context, projectID, cursor string, limit int) ([]string, string, error) {
	return s.listPage(ctx, projectID, cursor, limit, `
WITH latest AS (
    SELECT id, scanned_at
    FROM scans
    WHERE project_id = $1
    ORDER BY scanned_at DESC, id DESC
    LIMIT 2
),
ranked AS (
    SELECT id, row_number() OVER (ORDER BY scanned_at DESC, id DESC) AS n
    FROM latest
)
SELECT f.id
FROM findings f
WHERE (SELECT count(*) FROM ranked) = 2
  AND f.project_id = $1
  AND (
    EXISTS (
        SELECT 1 FROM finding_observations o
        WHERE o.finding_id = f.id AND o.scan_id = (SELECT id FROM ranked WHERE n = 1)
    ) <> EXISTS (
        SELECT 1 FROM finding_observations o
        WHERE o.finding_id = f.id AND o.scan_id = (SELECT id FROM ranked WHERE n = 2)
    )
  )
  AND ($2 = '' OR f.id > $2)
ORDER BY f.id
LIMIT $3`)
}

// Bindings returns the role bindings of the principal identified by issuer
// and subject. An unknown principal is an empty slice and a nil error.
func (s *Store) Bindings(ctx context.Context, issuer, subject string) ([]rbac.Binding, error) {
	out := []rbac.Binding{}
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, `
SELECT b.project_id, b.role_name
FROM principals p
JOIN role_bindings b ON b.principal_id = p.id
WHERE p.issuer = $1 AND p.subject = $2
ORDER BY b.id`, issuer, subject)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var projectID, role string
			if err := rows.Scan(&projectID, &role); err != nil {
				return err
			}
			out = append(out, rbac.Binding{ProjectID: projectID, Role: rbac.Role(role)})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: bindings: %w", err)
	}
	return out, nil
}

func (s *Store) listPage(ctx context.Context, projectID, cursor string, limit int, query string) ([]string, string, error) {
	if projectID == "" {
		return nil, "", errors.New("store: empty project id")
	}
	if limit < 1 || limit > 1000 {
		return nil, "", fmt.Errorf("store: page limit %d", limit)
	}
	var got []string
	err := s.withConn(ctx, func(conn *pgx.Conn) error {
		rows, err := conn.Query(ctx, query, projectID, cursor, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			got = append(got, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, "", fmt.Errorf("store: list: %w", err)
	}
	next := ""
	if len(got) > limit {
		got = got[:limit]
		next = got[len(got)-1]
	}
	if got == nil {
		got = []string{}
	}
	return got, next, nil
}

type packageFetcher struct{ pkg *verify.Package }

func (p packageFetcher) Read(_ context.Context, path string) ([]byte, error) {
	if p.pkg == nil {
		return nil, os.ErrNotExist
	}
	if path == layout.CheckpointPath {
		return []byte(p.pkg.Checkpoint), nil
	}
	for i := range p.pkg.Tiles {
		if p.pkg.Tiles[i].Path == path {
			return p.pkg.Tiles[i].Bytes, nil
		}
	}
	return nil, os.ErrNotExist
}

func witnessLines(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func verifyIngest(ctx context.Context, in IngestScan) (*verify.Verified, error) {
	req, err := json.Marshal(struct {
		Package     string   `json:"package"`
		Ed25519     string   `json:"ed25519"`
		MLDSA65     string   `json:"mldsa65"`
		Checkpoint  string   `json:"checkpoint"`
		Witnesses   []string `json:"witnesses"`
		TrustRoot   string   `json:"trustRoot"`
		AllowLegacy bool     `json:"allowLegacy"`
	}{
		Package:    string(in.Package),
		Ed25519:    in.Ed25519PEM,
		MLDSA65:    in.MLDSA65PEM,
		Checkpoint: in.CheckpointVerifierKey,
		Witnesses:  witnessLines(in.Witnesses),
		TrustRoot:  in.TrustRoot,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerify, err)
	}
	raw := verify.VerifyJSON(req)
	var head struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerify, err)
	}
	if !head.OK {
		msg := head.Error
		if msg == "" {
			msg = "rejected"
		}
		return nil, fmt.Errorf("%w: %s", ErrVerify, msg)
	}
	pkg, err := verify.ParsePackage(in.Package)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerify, err)
	}
	v, err := verify.VerifierFromPEM(in.Ed25519PEM, in.MLDSA65PEM, in.CheckpointVerifierKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerify, err)
	}
	for _, w := range in.Witnesses {
		v, err = v.WithWitness(w)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrVerify, err)
		}
	}
	out, err := verify.Verify(ctx, []byte(pkg.Bundle), packageFetcher{pkg: pkg}, v)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerify, err)
	}
	return out, nil
}

type artifactRow struct {
	digest []byte
	body   []byte
}

type assetRow struct {
	id          string
	stable      string
	component   string
	occurrences string
}

type findingRow struct {
	id           string
	fingerprint  string
	ruleID       string
	stable       string
	severity     string
	deadline     any
	policyDigest []byte
}

type scanPlan struct {
	id         string
	commit     string
	cbomDigest []byte
	when       time.Time
	verified   *verify.Verified
	pkg        []byte
	artifacts  []artifactRow
	assets     []assetRow
	findings   []findingRow
}

// scanDecisionTime is the time at which the server evaluates decisions about
// this scan: the earliest cosignature by a witness in timeSources, under the
// same rule and default skew as the CLI (ADR 0010). It is nil when there is no
// such time, and a scan without one accepts nothing.
func scanDecisionTime(v *verify.Verified, timeSources []string) *time.Time {
	t, err := verify.DecisionTimeFrom(v, verify.DefaultMaxEvidenceSkew, timeSources)
	if err != nil {
		return nil
	}
	return &t
}

// currentTimeSources returns the witness keys of the stored trust file, or
// none if no trust file is stored yet.
func currentTimeSources(ctx context.Context, tx pgx.Tx) ([]string, error) {
	stored, err := trustEnvelopes(ctx, tx)
	if err != nil || len(stored) == 0 {
		return nil, err
	}
	_, doc, err := parseTrustEnvelope(stored[len(stored)-1])
	if err != nil {
		return nil, err
	}
	return doc.WitnessPolicy().Eligible, nil
}

func buildPlan(in IngestScan, v *verify.Verified) (*scanPlan, error) {
	pkg := bytes.Clone(in.Package)
	sum := sha256.Sum256(pkg)
	scanID := hex.EncodeToString(sum[:])
	cbomRaw, ok := v.Artifacts[verify.EntryCBOM]
	if !ok {
		return nil, errors.New("store: evidence package has no CBOM artifact")
	}
	evalRaw, ok := v.Artifacts[verify.EntryEvaluation]
	if !ok {
		return nil, errors.New("store: evidence package has no evaluation artifact")
	}
	st := v.Statements[verify.EntryCBOM]
	if st == nil {
		return nil, errors.New("store: evidence package has no CBOM statement")
	}
	var pred verify.CBOMPredicate
	if err := st.DecodePredicate(&pred); err != nil {
		return nil, fmt.Errorf("store: cbom predicate: %w", err)
	}
	commit := pred.Commit
	if commit == "" {
		commit = scanID
	}
	when := v.Time
	if when.IsZero() {
		when = in.Now
	}
	if when.IsZero() {
		return nil, errors.New("store: scan time is zero")
	}
	cbomDig, err := rawDigest(v.CBOMDigest)
	if err != nil {
		return nil, fmt.Errorf("store: cbom digest: %w", err)
	}
	bom, err := cbom.Parse(cbomRaw)
	if err != nil {
		return nil, fmt.Errorf("store: cbom: %w", err)
	}
	results, err := policyResults(evalRaw)
	if err != nil {
		return nil, err
	}
	byRef, err := componentsByRef(bom)
	if err != nil {
		return nil, err
	}
	plan := &scanPlan{
		id: scanID, commit: commit, cbomDigest: cbomDig, when: when.UTC(), pkg: pkg, verified: v,
	}
	if err := plan.addArtifact(v.CBOMDigest, cbomRaw); err != nil {
		return nil, err
	}
	if err := plan.addArtifact(v.ResultDigest, evalRaw); err != nil {
		return nil, err
	}
	if rep, ok := v.Artifacts[verify.EntryReport]; ok {
		if err := plan.addArtifact(v.ReportDigest, rep); err != nil {
			return nil, err
		}
	}
	for ref, c := range byRef {
		comp, err := c.MarshalJSON()
		if err != nil {
			return nil, fmt.Errorf("store: component %s: %w", ref, err)
		}
		occ, err := occurrenceJSON(c)
		if err != nil {
			return nil, fmt.Errorf("store: occurrences %s: %w", ref, err)
		}
		plan.assets = append(plan.assets, assetRow{
			id: keyedID(in.ProjectID, ref), stable: ref,
			component: string(comp), occurrences: string(occ),
		})
	}
	seen := map[string]struct{}{}
	for _, res := range results {
		if res == nil {
			return nil, errors.New("store: evaluation result is null")
		}
		if len(res.Findings) == 0 {
			continue
		}
		dig, err := rawDigest(res.PolicyDigest)
		if err != nil {
			return nil, fmt.Errorf("store: policy digest: %w", err)
		}
		for _, f := range res.Findings {
			row, err := findingFrom(in.ProjectID, f, byRef, dig)
			if errors.Is(err, errUnstamped) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if _, ok := seen[row.fingerprint]; ok {
				return nil, fmt.Errorf("store: fingerprint %s repeated in one scan", row.fingerprint)
			}
			seen[row.fingerprint] = struct{}{}
			plan.findings = append(plan.findings, row)
		}
	}
	return plan, nil
}

func (p *scanPlan) addArtifact(digest string, body []byte) error {
	raw, err := rawDigest(digest)
	if err != nil {
		return fmt.Errorf("store: artifact digest: %w", err)
	}
	p.artifacts = append(p.artifacts, artifactRow{digest: raw, body: bytes.Clone(body)})
	return nil
}

func componentsByRef(bom *cbom.BOM) (map[string]cbom.Component, error) {
	out := map[string]cbom.Component{}
	if bom == nil {
		return out, nil
	}
	for _, c := range bom.Components {
		if c.BOMRef == "" {
			continue
		}
		if _, ok := out[c.BOMRef]; ok {
			return nil, fmt.Errorf("store: duplicate bom-ref %q", c.BOMRef)
		}
		out[c.BOMRef] = c
	}
	return out, nil
}

func findingFrom(projectID string, f policy.Finding, byRef map[string]cbom.Component, policyDigest []byte) (findingRow, error) {
	if f.RuleID == "" || f.AssetRef == "" || f.Severity == "" {
		return findingRow{}, fmt.Errorf("store: finding %q on %q is incomplete", f.RuleID, f.AssetRef)
	}
	c, ok := byRef[f.AssetRef]
	if !ok {
		return findingRow{}, fmt.Errorf("store: asset %s is not in the CBOM", f.AssetRef)
	}
	fp, err := fingerprintOf(c, f.RuleID)
	if err != nil {
		return findingRow{}, err
	}
	deadline, err := deadlineValue(f.Deadline)
	if err != nil {
		return findingRow{}, err
	}
	return findingRow{
		id: keyedID(projectID, fp), fingerprint: fp, ruleID: f.RuleID, stable: f.AssetRef,
		severity: f.Severity, deadline: deadline, policyDigest: policyDigest,
	}, nil
}

// errUnstamped is a finding the scan left without a fingerprint because the
// component has no stable location. Inventory does not invent an id for it.
var errUnstamped = errors.New("store: finding has no stable location")

// fingerprintOf uses the fingerprint already stored on the component for this
// rule. Without that property it calls fingerprint.Fingerprint. It does not
// hash a different tuple. A component FromComponent cannot hash, and which
// the scan therefore did not stamp, returns errUnstamped.
func fingerprintOf(c cbom.Component, ruleID string) (string, error) {
	if fp, ok, err := fingerprintOnComponent(c, ruleID); err != nil || ok {
		return fp, err
	}
	if _, err := fingerprint.FromComponent(c); err != nil {
		if errors.Is(err, fingerprint.ErrUnhashable) && !strings.Contains(err.Error(), "malformed") {
			return "", errUnstamped
		}
		return "", fmt.Errorf("store: fingerprint %s: %w", ruleID, err)
	}
	content, ok, err := ruleContentOf(c, ruleID)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", fmt.Errorf("store: finding %s on %s has no fingerprint", ruleID, c.BOMRef)
	}
	locs, err := fingerprint.FromComponent(c)
	if err != nil {
		return "", fmt.Errorf("store: fingerprint %s: %w", ruleID, err)
	}
	fp, err := fingerprint.Fingerprint(c.BOMRef, ruleID, content, locs)
	if err != nil {
		return "", fmt.Errorf("store: fingerprint %s: %w", ruleID, err)
	}
	return fp, nil
}

func fingerprintOnComponent(c cbom.Component, ruleID string) (string, bool, error) {
	found := ""
	have := false
	for _, p := range c.Properties {
		if p.Name != propFindingFingerprint {
			continue
		}
		rule, fp, ok := strings.Cut(p.Value, " ")
		if !ok || rule != ruleID {
			continue
		}
		if !digestOK(fp) {
			return "", false, fmt.Errorf("store: malformed fingerprint for %s", ruleID)
		}
		if have && found != fp {
			return "", false, fmt.Errorf("store: two fingerprints for %s", ruleID)
		}
		found, have = fp, true
	}
	return found, have, nil
}

func ruleContentOf(c cbom.Component, ruleID string) (string, bool, error) {
	general, specific := "", ""
	hasGeneral, hasSpecific := false, false
	prefixed := propRuleContent + "." + ruleID
	for _, p := range c.Properties {
		switch p.Name {
		case prefixed:
			if hasSpecific && specific != p.Value {
				return "", false, fmt.Errorf("store: two rule content digests for %s", ruleID)
			}
			specific, hasSpecific = p.Value, true
		case propRuleContent:
			if hasGeneral && general != p.Value {
				return "", false, fmt.Errorf("store: two rule content digests for %s", ruleID)
			}
			general, hasGeneral = p.Value, true
		}
	}
	content := general
	have := hasGeneral
	if hasSpecific {
		content, have = specific, true
	}
	if !have {
		return "", false, nil
	}
	if !digestOK(content) {
		return "", false, fmt.Errorf("store: malformed rule content digest for %s", ruleID)
	}
	return content, true, nil
}

func occurrenceJSON(c cbom.Component) ([]byte, error) {
	if c.Evidence == nil || len(c.Evidence.Occurrences) == 0 {
		return []byte("[]"), nil
	}
	return json.Marshal(c.Evidence.Occurrences)
}

func policyResults(raw []byte) ([]*policy.Result, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var probe map[string]json.RawMessage
	if err := dec.Decode(&probe); err != nil {
		return nil, fmt.Errorf("store: evaluation result: %w", err)
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("store: evaluation result: trailing data")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("store: evaluation result: %w", err)
	}
	if rawResults, ok := probe["results"]; ok {
		var results []*policy.Result
		if err := json.Unmarshal(rawResults, &results); err != nil {
			return nil, fmt.Errorf("store: evaluation result: %w", err)
		}
		if results == nil {
			return []*policy.Result{}, nil
		}
		return results, nil
	}
	if _, ok := probe["findings"]; ok {
		var one policy.Result
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, fmt.Errorf("store: evaluation result: %w", err)
		}
		return []*policy.Result{&one}, nil
	}
	return nil, errors.New("store: evaluation result has no findings")
}

func deadlineValue(s string) (any, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return nil, fmt.Errorf("store: deadline %q", s)
	}
	return t.UTC(), nil
}

func rawDigest(d string) ([]byte, error) {
	h, err := verify.ParseDigest(d)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("store: digest %q", d)
	}
	return b, nil
}

func digestOK(s string) bool {
	const prefix = "sha256:"
	if !strings.HasPrefix(s, prefix) || len(s) != len(prefix)+sha256.Size*2 {
		return false
	}
	for _, c := range s[len(prefix):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func keyedID(a, b string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(a))
	_, _ = h.Write([]byte{'|'})
	_, _ = h.Write([]byte(b))
	return hex.EncodeToString(h.Sum(nil))
}

func insertPlan(ctx context.Context, tx pgx.Tx, in IngestScan, plan *scanPlan) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1)`, in.ProjectID).Scan(&exists); err != nil {
		return fmt.Errorf("store: project: %w", err)
	}
	if !exists {
		return fmt.Errorf("%w: %s", ErrUnknownProject, in.ProjectID)
	}
	var owner string
	err := tx.QueryRow(ctx, `SELECT project_id FROM scans WHERE id = $1`, plan.id).Scan(&owner)
	if err == nil {
		if owner != in.ProjectID {
			return fmt.Errorf("%w: evidence package already stored", ErrConflict)
		}
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("store: scan: %w", err)
	}
	timeSources, err := currentTimeSources(ctx, tx)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
INSERT INTO scans (id, project_id, commit_sha, cbom_digest, evidence_package, uploader, scanned_at, witness_time)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		plan.id, in.ProjectID, plan.commit, plan.cbomDigest, plan.pkg, in.Uploader, plan.when, scanDecisionTime(plan.verified, timeSources))
	if err != nil {
		return fmt.Errorf("store: scan: %w", err)
	}
	for _, a := range plan.artifacts {
		if _, err := tx.Exec(ctx, `
INSERT INTO artifacts (digest, bytes) VALUES ($1, $2)
ON CONFLICT (digest) DO NOTHING`, a.digest, a.body); err != nil {
			return fmt.Errorf("store: artifact: %w", err)
		}
	}
	assetID := map[string]string{}
	for _, a := range plan.assets {
		if _, err := tx.Exec(ctx, `
INSERT INTO assets (id, project_id, stable_id) VALUES ($1, $2, $3)
ON CONFLICT (project_id, stable_id) DO NOTHING`, a.id, in.ProjectID, a.stable); err != nil {
			return fmt.Errorf("store: asset: %w", err)
		}
		var id string
		if err := tx.QueryRow(ctx, `SELECT id FROM assets WHERE project_id = $1 AND stable_id = $2`, in.ProjectID, a.stable).Scan(&id); err != nil {
			return fmt.Errorf("store: asset: %w", err)
		}
		assetID[a.stable] = id
		if _, err := tx.Exec(ctx, `
INSERT INTO scan_assets (scan_id, asset_id, component, occurrences)
VALUES ($1, $2, $3::jsonb, $4::jsonb)`, plan.id, id, a.component, a.occurrences); err != nil {
			return fmt.Errorf("store: scan asset: %w", err)
		}
	}
	for _, f := range plan.findings {
		aid, ok := assetID[f.stable]
		if !ok {
			return fmt.Errorf("store: asset %s is not in the CBOM", f.stable)
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO findings (id, project_id, fingerprint, rule_id, asset_id, first_scan_id, last_scan_id)
VALUES ($1, $2, $3, $4, $5, $6, $6)
ON CONFLICT (project_id, fingerprint) DO NOTHING`,
			f.id, in.ProjectID, f.fingerprint, f.ruleID, aid, plan.id); err != nil {
			return fmt.Errorf("store: finding: %w", err)
		}
		var findingID string
		if err := tx.QueryRow(ctx, `SELECT id FROM findings WHERE project_id = $1 AND fingerprint = $2`, in.ProjectID, f.fingerprint).Scan(&findingID); err != nil {
			return fmt.Errorf("store: finding: %w", err)
		}
		if _, err := tx.Exec(ctx, `
INSERT INTO finding_observations (id, finding_id, scan_id, severity, deadline, policy_digest)
VALUES ($1, $2, $3, $4, $5, $6)`,
			keyedID(findingID, plan.id), findingID, plan.id, f.severity, f.deadline, f.policyDigest); err != nil {
			return fmt.Errorf("store: observation: %w", err)
		}
	}
	return nil
}
