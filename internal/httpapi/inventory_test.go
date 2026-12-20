package httpapi

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/rbac"
	"pqtrail/internal/store"
)

type fakeInventory struct {
	names    map[string]string
	scans    map[string][]byte
	uploader string
	project  string
	ingest   error
}

func (f *fakeInventory) CreateProject(_ context.Context, id, name string) error {
	if f.names == nil {
		f.names = map[string]string{}
	}
	for _, have := range f.names {
		if have == name {
			return store.ErrConflict
		}
	}
	f.names[id] = name
	return nil
}

func (f *fakeInventory) IngestScan(_ context.Context, in store.IngestScan) (string, error) {
	if f.ingest != nil {
		return "", f.ingest
	}
	f.uploader = in.Uploader
	f.project = in.ProjectID
	if f.scans == nil {
		f.scans = map[string][]byte{}
	}
	f.scans["scan-1"] = append([]byte(nil), in.Package...)
	return "scan-1", nil
}

func (f *fakeInventory) ListProjects(context.Context) ([]store.ProjectRecord, error) {
	return []store.ProjectRecord{{ID: "p", Name: "demo"}, {ID: "q", Name: "other"}}, nil
}

func (f *fakeInventory) ListScanRecords(context.Context, string, string, int) ([]store.ScanRecord, string, error) {
	return []store.ScanRecord{{ID: "scan-1", Commit: "abc", CBOMDigest: "sha256:00", ScannedAt: time.Date(2026, 12, 18, 22, 42, 52, 0, time.UTC)}}, "", nil
}

func (f *fakeInventory) ListAssetRecords(context.Context, string, string, int) ([]store.AssetRecord, string, error) {
	return []store.AssetRecord{{
		ID: "asset-1", StableID: "crypto:md5", Name: "MD5", Primitive: "hash", Source: "jsts", Resolution: "resolved",
		Occurrences: []store.OccurrenceRecord{{Location: "src/hash.js", Line: 2, SnippetDigest: "sha256:11"}},
	}}, "", nil
}

func (f *fakeInventory) ListFindingRecords(context.Context, string, string, int) ([]store.FindingRecord, string, error) {
	return []store.FindingRecord{{
		ID: "finding-1", Fingerprint: "sha256:aa", RuleID: "RULE-A", AssetID: "asset-1",
		Severity: "critical", Deadline: "2026-12-31", Status: "open",
	}}, "finding-1", nil
}

func (f *fakeInventory) ListHistoryRecords(context.Context, string, string, int) ([]store.HistoryRecord, string, error) {
	return []store.HistoryRecord{{ID: "finding-1", Fingerprint: "sha256:aa", RuleID: "RULE-A", Change: "new"}}, "", nil
}

func (f *fakeInventory) EvidencePackage(_ context.Context, scanID string) ([]byte, bool, error) {
	pkg, ok := f.scans[scanID]
	return pkg, ok, nil
}

func TestInventoryRoutes(t *testing.T) {
	h := newHarness(t)
	fake := &fakeInventory{}
	h.useInventory(fake)
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAdmin}})

	status, ctype, body := h.do("POST", "/v1/projects", "ada", "proj-1", []byte(`{"name":"demo"}`))
	if status != 201 || !strings.Contains(ctype, "application/json") || !strings.Contains(string(body), `"name":"demo"`) || !strings.Contains(string(body), `"id":"`) {
		t.Fatalf("create %d %s %s", status, ctype, body)
	}
	status, _, body = h.do("POST", "/v1/projects", "ada", "proj-2", []byte(`{"name":"demo","extra":1}`))
	if status != 400 || strings.Contains(string(body), "extra") {
		t.Fatalf("extra field %d %s", status, body)
	}
	status, _, _ = h.do("POST", "/v1/projects", "ada", "proj-3", []byte(`{"name":"demo"}`))
	if status != 409 {
		t.Fatalf("duplicate name %d", status)
	}

	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleScanner}})
	const canary = "CANARY-PACKAGE-BYTES"
	fake.ingest = errors.Join(store.ErrVerify, errors.New("evidence: bad signature"))
	status, ctype, body = h.do("POST", "/v1/projects/p/scans", "ada", "scan-bad", []byte(`{"evidencePackage":"`+canary+`"}`))
	if status != 400 || !strings.Contains(ctype, "application/problem+json") || !strings.Contains(string(body), "evidence: bad signature") || strings.Contains(string(body), canary) {
		t.Fatalf("rejected package %d %s", status, body)
	}
	fake.ingest = store.ErrUnknownProject
	status, _, body = h.do("POST", "/v1/projects/p/scans", "ada", "scan-miss", []byte(`{"evidencePackage":"{}"}`))
	if status != 404 || !strings.Contains(string(body), "unknown project") {
		t.Fatalf("unknown project %d %s", status, body)
	}
	fake.ingest = nil
	status, _, body = h.do("POST", "/v1/projects/p/scans", "ada", "scan-ok", []byte(`{"evidencePackage":"{}"}`))
	if status != 202 || !strings.Contains(string(body), `"id":"scan-1"`) || fake.uploader != "ada" || fake.project != "p" {
		t.Fatalf("accepted %d %s uploader %s project %s", status, body, fake.uploader, fake.project)
	}

	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}})
	status, _, body = h.do("GET", "/v1/projects", "ada", "", nil)
	if status != 200 || !strings.Contains(string(body), `"id":"p"`) || strings.Contains(string(body), `"id":"q"`) {
		t.Fatalf("projects %d %s", status, body)
	}
	status, _, body = h.do("GET", "/v1/projects/p/assets", "ada", "", nil)
	if status != 200 || !strings.Contains(string(body), `"name":"MD5"`) || !strings.Contains(string(body), `"location":"src/hash.js"`) {
		t.Fatalf("assets %d %s", status, body)
	}
	status, _, body = h.do("GET", "/v1/projects/p/findings?cursor=finding-0", "ada", "", nil)
	if status != 200 || !strings.Contains(string(body), `"id":"finding-1"`) || !strings.Contains(string(body), `"status":"open"`) || !strings.Contains(string(body), `"nextCursor":"finding-1"`) {
		t.Fatalf("findings %d %s", status, body)
	}
	status, _, body = h.do("GET", "/v1/projects/p/history", "ada", "", nil)
	if status != 200 || !strings.Contains(string(body), `"nextCursor":null`) || !strings.Contains(string(body), `"change":"new"`) {
		t.Fatalf("history %d %s", status, body)
	}
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAdmin}})
	status, _, body = h.do("GET", "/v1/projects", "ada", "", nil)
	if status != 403 {
		t.Fatalf("admin list projects %d %s", status, body)
	}
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}})
	status, _, body = h.do("GET", "/v1/projects/p/scans?cursor="+strings.Repeat("a", 200), "ada", "", nil)
	if status != 400 {
		t.Fatalf("cursor %d %s", status, body)
	}

	h.res.scans["scan-1"] = "p"
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}})
	status, _, body = h.do("GET", "/v1/scans/scan-1/evidence-package", "ada", "", nil)
	if status != 200 || !strings.Contains(string(body), `"package":"{}"`) {
		t.Fatalf("package %d %s", status, body)
	}
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleAuditor}})
	status, _, body = h.do("GET", "/v1/scans/scan-1/evidence-package", "ada", "", nil)
	if status != 200 || !strings.Contains(string(body), `"package":"{}"`) {
		t.Fatalf("auditor package %d %s", status, body)
	}
	h.dir.set("ada", []rbac.Binding{{ProjectID: "q", Role: rbac.RoleViewer}})
	status, _, body = h.do("GET", "/v1/scans/scan-1/evidence-package", "ada", "", nil)
	if status != 403 {
		t.Fatalf("viewer other package %d %s", status, body)
	}
	h.dir.set("ada", []rbac.Binding{{ProjectID: "p", Role: rbac.RoleViewer}})
	status, _, body = h.do("GET", "/v1/scans/missing/evidence-package", "ada", "", nil)
	if status != 404 {
		t.Fatalf("unknown scan %d %s", status, body)
	}
}

func (h *harness) useInventory(inv Inventory) {
	h.t.Helper()
	srv, err := New(Config{
		Issuer:    h.issuer.URL,
		Audience:  "pqtrail",
		Now:       func() time.Time { return h.now },
		Directory: h.dir,
		Resources: h.res,
		Inventory: inv,
		Keys: ScanKeys{
			Ed25519PEM:            "ed",
			MLDSA65PEM:            "ml",
			CheckpointVerifierKey: "cp",
		},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.handler = srv.Handler()
	h.api.Config.Handler = h.handler
}
