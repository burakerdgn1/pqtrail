package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	json "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"pqtrail/internal/oidc"
	"pqtrail/internal/rbac"
	"pqtrail/internal/store"
)

const (
	pageLimit    = 100
	maxNameRunes = 200
	maxCursor    = 128
)

// Inventory is the project and scan store behind the F4-7 routes.
// A nil inventory on Server leaves those routes unimplemented.
type Inventory interface {
	CreateProject(ctx context.Context, id, name string) error
	IngestScan(ctx context.Context, in store.IngestScan) (string, error)
	ListProjects(ctx context.Context) ([]store.ProjectRecord, error)
	ListScanRecords(ctx context.Context, projectID, cursor string, limit int) ([]store.ScanRecord, string, error)
	ListAssetRecords(ctx context.Context, projectID, cursor string, limit int) ([]store.AssetRecord, string, error)
	ListFindingRecords(ctx context.Context, projectID, cursor string, limit int) ([]store.FindingRecord, string, error)
	ListHistoryRecords(ctx context.Context, projectID, cursor string, limit int) ([]store.HistoryRecord, string, error)
	EvidencePackage(ctx context.Context, scanID string) ([]byte, bool, error)
}

// ScanKeys are the operator's log public keys. They are not taken from the package.
type ScanKeys struct {
	Ed25519PEM            string
	MLDSA65PEM            string
	CheckpointVerifierKey string
	TrustRoot             string
	Witnesses             []string
}

type principalKey struct{}

func withPrincipal(ctx context.Context, p oidc.Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func principalFrom(r *http.Request) (oidc.Principal, bool) {
	p, ok := r.Context().Value(principalKey{}).(oidc.Principal)
	if !ok || p.Subject == "" || p.Issuer == "" {
		return oidc.Principal{}, false
	}
	return p, true
}

func (s *Server) PostProject(w http.ResponseWriter, r *http.Request, _ PostProjectParams) {
	if s.inventory == nil {
		notImplemented(w)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid body")
		return
	}
	var req CreateProjectRequest
	if err := decodeStrict(body, &req); err != nil || !validName(req.Name) {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid project")
		return
	}
	id, err := newID()
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "store unavailable")
		return
	}
	if err := s.inventory.CreateProject(r.Context(), id, req.Name); err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, Project{Id: id, Name: req.Name})
}

func (s *Server) PostProjectScan(w http.ResponseWriter, r *http.Request, projectID ProjectID, _ PostProjectScanParams) {
	if s.inventory == nil {
		notImplemented(w)
		return
	}
	caller, ok := principalFrom(r)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "Unauthorized", "bearer token required")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid body")
		return
	}
	var req CreateScanRequest
	if err := decodeStrict(body, &req); err != nil || req.EvidencePackage == "" {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid evidence package")
		return
	}
	id, err := s.inventory.IngestScan(r.Context(), store.IngestScan{
		ProjectID:             string(projectID),
		Uploader:              caller.Subject,
		Package:               []byte(req.EvidencePackage),
		Ed25519PEM:            s.keys.Ed25519PEM,
		MLDSA65PEM:            s.keys.MLDSA65PEM,
		CheckpointVerifierKey: s.keys.CheckpointVerifierKey,
		TrustRoot:             s.keys.TrustRoot,
		Witnesses:             s.keys.Witnesses,
		Now:                   s.now(),
	})
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, Accepted{Id: id})
}

func (s *Server) ListProjects(w http.ResponseWriter, r *http.Request) {
	if s.inventory == nil {
		notImplemented(w)
		return
	}
	caller, ok := principalFrom(r)
	if !ok {
		writeProblem(w, http.StatusUnauthorized, "Unauthorized", "bearer token required")
		return
	}
	bindings, err := s.directory.Bindings(r.Context(), caller.Issuer, caller.Subject)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "directory unavailable")
		return
	}
	allowed := map[string]bool{}
	for _, b := range bindings {
		if b.Role == rbac.RoleViewer && b.ProjectID != "" {
			allowed[b.ProjectID] = true
		}
	}
	recs, err := s.inventory.ListProjects(r.Context())
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	items := make([]Project, 0, len(recs))
	for _, rec := range recs {
		if allowed[rec.ID] {
			items = append(items, Project{Id: rec.ID, Name: rec.Name})
		}
	}
	writeJSON(w, http.StatusOK, ProjectPage{Items: items})
}

func (s *Server) ListProjectScans(w http.ResponseWriter, r *http.Request, projectID ProjectID, params ListProjectScansParams) {
	s.listRecords(w, r, string(projectID), params.Cursor, func(ctx context.Context, project, cursor string) ([]ScanItem, string, error) {
		recs, next, err := s.inventory.ListScanRecords(ctx, project, cursor, pageLimit)
		if err != nil {
			return nil, "", err
		}
		items := make([]ScanItem, len(recs))
		for i, rec := range recs {
			items[i] = ScanItem{Id: rec.ID, Commit: rec.Commit, CbomDigest: rec.CBOMDigest, ScannedAt: rec.ScannedAt.UTC().Format(time.RFC3339)}
		}
		return items, next, nil
	}, func(items []ScanItem, next *string) any {
		return ScanPage{Items: items, NextCursor: next}
	})
}

func (s *Server) ListProjectAssets(w http.ResponseWriter, r *http.Request, projectID ProjectID, params ListProjectAssetsParams) {
	s.listRecords(w, r, string(projectID), params.Cursor, func(ctx context.Context, project, cursor string) ([]AssetItem, string, error) {
		recs, next, err := s.inventory.ListAssetRecords(ctx, project, cursor, pageLimit)
		if err != nil {
			return nil, "", err
		}
		items := make([]AssetItem, len(recs))
		for i, rec := range recs {
			occ := make([]Occurrence, len(rec.Occurrences))
			for j, o := range rec.Occurrences {
				occ[j] = Occurrence{Location: o.Location, Line: o.Line, SnippetDigest: o.SnippetDigest}
			}
			items[i] = AssetItem{
				Id: rec.ID, StableId: rec.StableID, Name: rec.Name, Primitive: rec.Primitive,
				Source: rec.Source, Resolution: AssetItemResolution(rec.Resolution), Occurrences: occ,
			}
		}
		return items, next, nil
	}, func(items []AssetItem, next *string) any {
		return AssetPage{Items: items, NextCursor: next}
	})
}

func (s *Server) ListProjectFindings(w http.ResponseWriter, r *http.Request, projectID ProjectID, params ListProjectFindingsParams) {
	s.listRecords(w, r, string(projectID), params.Cursor, func(ctx context.Context, project, cursor string) ([]FindingItem, string, error) {
		recs, next, err := s.inventory.ListFindingRecords(ctx, project, cursor, pageLimit)
		if err != nil {
			return nil, "", err
		}
		items := make([]FindingItem, len(recs))
		for i, rec := range recs {
			items[i] = FindingItem{
				Id: rec.ID, Fingerprint: rec.Fingerprint, RuleId: rec.RuleID, AssetId: rec.AssetID,
				Severity: rec.Severity, Deadline: rec.Deadline, Status: FindingItemStatus(rec.Status),
			}
		}
		return items, next, nil
	}, func(items []FindingItem, next *string) any {
		return FindingPage{Items: items, NextCursor: next}
	})
}

func (s *Server) ListProjectHistory(w http.ResponseWriter, r *http.Request, projectID ProjectID, params ListProjectHistoryParams) {
	s.listRecords(w, r, string(projectID), params.Cursor, func(ctx context.Context, project, cursor string) ([]HistoryItem, string, error) {
		recs, next, err := s.inventory.ListHistoryRecords(ctx, project, cursor, pageLimit)
		if err != nil {
			return nil, "", err
		}
		items := make([]HistoryItem, len(recs))
		for i, rec := range recs {
			items[i] = HistoryItem{Id: rec.ID, Fingerprint: rec.Fingerprint, RuleId: rec.RuleID, Change: HistoryItemChange(rec.Change)}
		}
		return items, next, nil
	}, func(items []HistoryItem, next *string) any {
		return HistoryPage{Items: items, NextCursor: next}
	})
}

func (s *Server) GetEvidencePackage(w http.ResponseWriter, r *http.Request, scanID ScanID) {
	if s.inventory == nil {
		notImplemented(w)
		return
	}
	pkg, ok, err := s.inventory.EvidencePackage(r.Context(), string(scanID))
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if !ok {
		writeProblem(w, http.StatusNotFound, "Not Found", "resource not found")
		return
	}
	writeJSON(w, http.StatusOK, EvidencePackage{Package: string(pkg)})
}

func (s *Server) listRecords[T any](
	w http.ResponseWriter,
	r *http.Request,
	projectID string,
	cursor *Cursor,
	query func(context.Context, string, string) ([]T, string, error),
	page func([]T, *string) any,
) {
	if s.inventory == nil {
		notImplemented(w)
		return
	}
	cur := ""
	if cursor != nil {
		cur = *cursor
	}
	if !validCursor(cur) {
		writeProblem(w, http.StatusBadRequest, "Bad Request", "invalid cursor")
		return
	}
	items, next, err := query(r.Context(), projectID, cur)
	if err != nil {
		writeInventoryErr(w, err)
		return
	}
	if items == nil {
		items = []T{}
	}
	var nextp *string
	if next != "" {
		nextp = &next
	}
	writeJSON(w, http.StatusOK, page(items, nextp))
}

// decodeStrict is the only decoder for request bodies. encoding/json v1 matches
// names without case and lets the last duplicate win, so two readers of one body
// could see different values. v2 matches names exactly and refuses a repeated
// name (also when one is spelled with escapes), invalid UTF-8, and trailing data.
func decodeStrict(body []byte, dst any) error {
	return json.Unmarshal(body, dst, json.RejectUnknownMembers(true))
}

func validName(name string) bool {
	if !utf8.ValidString(name) || utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > maxNameRunes {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validCursor(cursor string) bool {
	if len(cursor) > maxCursor || !utf8.ValidString(cursor) {
		return false
	}
	for i := 0; i < len(cursor); i++ {
		if cursor[i] < 0x20 || cursor[i] == 0x7f {
			return false
		}
	}
	return true
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func writeInventoryErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrVerify):
		writeProblem(w, http.StatusBadRequest, "Bad Request", verifyDetail(err))
	case errors.Is(err, store.ErrUnknownProject):
		writeProblem(w, http.StatusNotFound, "Not Found", "unknown project")
	case errors.Is(err, store.ErrConflict):
		writeProblem(w, http.StatusConflict, "Conflict", "conflict")
	default:
		writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "store unavailable")
	}
}

func verifyDetail(err error) string {
	msg := strings.ReplaceAll(err.Error(), "\n", " ")
	const mark = "evidence:"
	i := strings.Index(msg, mark)
	if i < 0 {
		return "evidence package rejected"
	}
	msg = msg[i:]
	if len(msg) > 180 {
		msg = msg[:180]
	}
	return msg
}
