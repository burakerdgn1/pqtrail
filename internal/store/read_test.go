package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"pqtrail/internal/cbom"
	"pqtrail/internal/evidence"
	"pqtrail/internal/policy"
)

func TestListRecordsAfterIngest(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	projects, err := st.ListProjects(ctx)
	if err != nil || len(projects) != 1 || projects[0].ID != "proj" || projects[0].Name != "demo" {
		t.Fatalf("projects %+v %v", projects, err)
	}

	content := digestOf("rule-a-body")
	comp := codeAsset("asset-a", content)
	fp := mustFingerprint(t, comp, "RULE-A", content)
	comp.Properties = append(comp.Properties, cbom.Property{Name: propFindingFingerprint, Value: "RULE-A " + fp})
	scan := specFrom(t, comp, "RULE-A", "2030-12-31")
	pkg := mustPackage(t, keys, scan)
	scanID, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkg, inventoryNow))
	if err != nil {
		t.Fatal(err)
	}

	scans, next, err := st.ListScanRecords(ctx, "proj", "", 10)
	if err != nil || next != "" || len(scans) != 1 {
		t.Fatalf("scans %+v next %q %v", scans, next, err)
	}
	if scans[0].ID != scanID || scans[0].Commit == "" || scans[0].CBOMDigest == "" || !scans[0].ScannedAt.Equal(inventoryNow) {
		t.Fatalf("scan %+v", scans[0])
	}

	assets, next, err := st.ListAssetRecords(ctx, "proj", "", 10)
	if err != nil || next != "" || len(assets) != 1 {
		t.Fatalf("assets %+v next %q %v", assets, next, err)
	}
	if assets[0].StableID != "asset-a" || assets[0].Name != "asset-a" || assets[0].Source != "jsts" {
		t.Fatalf("asset %+v", assets[0])
	}
	if len(assets[0].Occurrences) != 1 || assets[0].Occurrences[0].Location != "asset-a.js" {
		t.Fatalf("occurrences %+v", assets[0].Occurrences)
	}
	if assets[0].Occurrences[0].Line != 1 || assets[0].Occurrences[0].SnippetDigest != snippetDigest {
		t.Fatalf("occurrence line/snippet %+v", assets[0].Occurrences[0])
	}

	findings, next, err := st.ListFindingRecords(ctx, "proj", "", 10)
	if err != nil || next != "" || len(findings) != 1 {
		t.Fatalf("findings %+v next %q %v", findings, next, err)
	}
	if findings[0].RuleID != "RULE-A" || findings[0].Severity != "high" || findings[0].Status != "open" || findings[0].Fingerprint != fp {
		t.Fatalf("finding %+v", findings[0])
	}
	if findings[0].Deadline != "2030-12-31" {
		t.Fatalf("deadline %q", findings[0].Deadline)
	}

	hist, next, err := st.ListHistoryRecords(ctx, "proj", "", 10)
	if err != nil || next != "" || len(hist) != 0 {
		t.Fatalf("history after one scan %+v next %q %v", hist, next, err)
	}
}

func TestListHistoryRecordsMarksNewAndResolved(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	contentA := digestOf("rule-a-body")
	compA := codeAsset("asset-a", contentA)
	fpA := mustFingerprint(t, compA, "RULE-A", contentA)
	compA.Properties = append(compA.Properties, cbom.Property{Name: propFindingFingerprint, Value: "RULE-A " + fpA})
	pkgA := mustPackage(t, keys, specFrom(t, compA, "RULE-A", ""))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgA, inventoryNow)); err != nil {
		t.Fatal(err)
	}

	contentB := digestOf("rule-b-body")
	compB := codeAsset("asset-b", contentB)
	fpB := mustFingerprint(t, compB, "RULE-B", contentB)
	pkgB := mustPackage(t, keys, specFrom(t, compB, "RULE-B", "2030-12-31"))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgB, inventoryNow.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}

	hist, next, err := st.ListHistoryRecords(ctx, "proj", "", 10)
	if err != nil || next != "" || len(hist) != 2 {
		t.Fatalf("history %+v next %q %v", hist, next, err)
	}
	got := map[string]string{}
	for _, h := range hist {
		got[h.Fingerprint] = h.Change
		if h.RuleID == "" || h.ID == "" {
			t.Fatalf("history row %+v", h)
		}
	}
	if got[fpA] != "resolved" || got[fpB] != "new" {
		t.Fatalf("changes %v", got)
	}
	idA := keyedID("proj", fpA)
	status, err := st.FindingStatus(ctx, idA)
	if err != nil || status != "resolved" {
		t.Fatalf("complete scan status %q %v", status, err)
	}
}

func TestMissingResolutionIsUnresolved(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	content := digestOf("rule-a-body")
	comp := withoutResolution(codeAsset("asset-a", content))
	fp := mustFingerprint(t, comp, "RULE-A", content)
	comp.Properties = append(comp.Properties, cbom.Property{Name: propFindingFingerprint, Value: "RULE-A " + fp})
	pkg := mustPackage(t, keys, specFrom(t, comp, "RULE-A", "2030-12-31"))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkg, inventoryNow)); err != nil {
		t.Fatal(err)
	}
	assets, next, err := st.ListAssetRecords(ctx, "proj", "", 10)
	if err != nil || next != "" || len(assets) != 1 {
		t.Fatalf("assets %+v next %q %v", assets, next, err)
	}
	if assets[0].Resolution == "resolved" {
		t.Fatalf("missing resolution reported as resolved: %+v", assets[0])
	}
	if assets[0].Resolution != "unresolved" {
		t.Fatalf("resolution %q", assets[0].Resolution)
	}
}

func TestIncompleteScanDoesNotResolveFinding(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	contentA := digestOf("rule-a-body")
	compA := codeAsset("asset-a", contentA)
	fpA := mustFingerprint(t, compA, "RULE-A", contentA)
	compA.Properties = append(compA.Properties, cbom.Property{Name: propFindingFingerprint, Value: "RULE-A " + fpA})
	pkgA := mustPackage(t, keys, specFrom(t, compA, "RULE-A", ""))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgA, inventoryNow)); err != nil {
		t.Fatal(err)
	}

	contentB := digestOf("rule-b-body")
	compB := withoutResolution(codeAsset("asset-b", contentB))
	fpB := mustFingerprint(t, compB, "RULE-B", contentB)
	pkgB := mustPackage(t, keys, specFrom(t, compB, "RULE-B", "2030-12-31"))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgB, inventoryNow.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}

	idA := keyedID("proj", fpA)
	status, err := st.FindingStatus(ctx, idA)
	if err != nil {
		t.Fatal(err)
	}
	if status == "resolved" || status != "unverified" {
		t.Fatalf("incomplete scan status %q", status)
	}

	hist, next, err := st.ListHistoryRecords(ctx, "proj", "", 10)
	if err != nil || next != "" || len(hist) != 2 {
		t.Fatalf("history %+v next %q %v", hist, next, err)
	}
	got := map[string]string{}
	for _, h := range hist {
		got[h.Fingerprint] = h.Change
	}
	if got[fpA] == "resolved" || got[fpA] != "unverified" {
		t.Fatalf("incomplete history change %v", got)
	}
	if got[fpB] != "new" {
		t.Fatalf("new finding change %v", got)
	}
}

func TestUnresolvedScanDoesNotResolveFinding(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	contentA := digestOf("rule-a-body")
	compA := codeAsset("asset-a", contentA)
	fpA := mustFingerprint(t, compA, "RULE-A", contentA)
	compA.Properties = append(compA.Properties, cbom.Property{Name: propFindingFingerprint, Value: "RULE-A " + fpA})
	pkgA := mustPackage(t, keys, specFrom(t, compA, "RULE-A", ""))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgA, inventoryNow)); err != nil {
		t.Fatal(err)
	}

	contentB := digestOf("rule-b-body")
	compB := withResolution(codeAsset("asset-b", contentB), "unresolved")
	fpB := mustFingerprint(t, compB, "RULE-B", contentB)
	pkgB := mustPackage(t, keys, specFrom(t, compB, "RULE-B", "2030-12-31"))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgB, inventoryNow.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}

	idA := keyedID("proj", fpA)
	status, err := st.FindingStatus(ctx, idA)
	if err != nil {
		t.Fatal(err)
	}
	if status == "resolved" || status != "unverified" {
		t.Fatalf("unresolved scan status %q", status)
	}
	hist, next, err := st.ListHistoryRecords(ctx, "proj", "", 10)
	if err != nil || next != "" {
		t.Fatalf("history %+v next %q %v", hist, next, err)
	}
	got := map[string]string{}
	for _, h := range hist {
		got[h.Fingerprint] = h.Change
	}
	if got[fpA] == "resolved" || got[fpA] != "unverified" {
		t.Fatalf("unresolved history %v", got)
	}
	if got[fpB] != "new" {
		t.Fatalf("new finding change %v", got)
	}
}

func TestFileComponentDoesNotBlockResolvedFinding(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	contentA := digestOf("rule-a-body")
	compA := codeAsset("asset-a", contentA)
	fpA := mustFingerprint(t, compA, "RULE-A", contentA)
	compA.Properties = append(compA.Properties, cbom.Property{Name: propFindingFingerprint, Value: "RULE-A " + fpA})
	pkgA := mustPackage(t, keys, specWithFile(t, specFrom(t, compA, "RULE-A", ""), "file:src/hash.js", "src/hash.js"))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgA, inventoryNow)); err != nil {
		t.Fatal(err)
	}

	contentB := digestOf("rule-b-body")
	compB := codeAsset("asset-b", contentB)
	fpB := mustFingerprint(t, compB, "RULE-B", contentB)
	pkgB := mustPackage(t, keys, specWithFile(t, specFrom(t, compB, "RULE-B", "2030-12-31"), "file:src/hash.js", "src/hash.js"))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgB, inventoryNow.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}

	assets, next, err := st.ListAssetRecords(ctx, "proj", "", 10)
	if err != nil || next != "" {
		t.Fatalf("assets %+v next %q %v", assets, next, err)
	}
	for _, a := range assets {
		if strings.HasPrefix(a.StableID, "file:") {
			t.Fatalf("file component listed as inventory asset %+v", a)
		}
		if a.Resolution != "resolved" {
			t.Fatalf("crypto resolution %+v", a)
		}
	}
	if len(assets) != 1 || assets[0].StableID != "asset-b" {
		t.Fatalf("assets %+v", assets)
	}

	idA := keyedID("proj", fpA)
	status, err := st.FindingStatus(ctx, idA)
	if err != nil || status != "resolved" {
		t.Fatalf("complete scan with file component status %q %v", status, err)
	}
	hist, next, err := st.ListHistoryRecords(ctx, "proj", "", 10)
	if err != nil || next != "" {
		t.Fatalf("history %+v next %q %v", hist, next, err)
	}
	got := map[string]string{}
	for _, h := range hist {
		got[h.Fingerprint] = h.Change
	}
	if got[fpA] != "resolved" || got[fpB] != "new" {
		t.Fatalf("history with file component %v", got)
	}
}

func TestUnresolvedCryptoWithFileDoesNotResolveFinding(t *testing.T) {
	ctx, st, _ := openInventory(t)
	keys := newIngestKeys(t)
	if err := st.CreateProject(ctx, "proj", "demo"); err != nil {
		t.Fatal(err)
	}
	contentA := digestOf("rule-a-body")
	compA := codeAsset("asset-a", contentA)
	fpA := mustFingerprint(t, compA, "RULE-A", contentA)
	compA.Properties = append(compA.Properties, cbom.Property{Name: propFindingFingerprint, Value: "RULE-A " + fpA})
	pkgA := mustPackage(t, keys, specWithFile(t, specFrom(t, compA, "RULE-A", ""), "file:src/hash.js", "src/hash.js"))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgA, inventoryNow)); err != nil {
		t.Fatal(err)
	}

	contentB := digestOf("rule-b-body")
	compB := withResolution(codeAsset("asset-b", contentB), "unresolved")
	fpB := mustFingerprint(t, compB, "RULE-B", contentB)
	pkgB := mustPackage(t, keys, specWithFile(t, specFrom(t, compB, "RULE-B", "2030-12-31"), "file:src/hash.js", "src/hash.js"))
	if _, err := st.IngestScan(ctx, ingestInput(keys, "proj", pkgB, inventoryNow.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}

	idA := keyedID("proj", fpA)
	status, err := st.FindingStatus(ctx, idA)
	if err != nil || status != "unverified" {
		t.Fatalf("unresolved crypto with file status %q %v", status, err)
	}
	hist, next, err := st.ListHistoryRecords(ctx, "proj", "", 10)
	if err != nil || next != "" {
		t.Fatalf("history %+v next %q %v", hist, next, err)
	}
	got := map[string]string{}
	for _, h := range hist {
		got[h.Fingerprint] = h.Change
	}
	if got[fpA] != "unverified" || got[fpB] != "new" {
		t.Fatalf("unresolved crypto history %v", got)
	}
}

func specWithFile(t *testing.T, spec findingSpec, fileRef, fileName string) findingSpec {
	t.Helper()
	var bom cbom.BOM
	if err := json.Unmarshal(spec.cbom, &bom); err != nil {
		t.Fatal(err)
	}
	bom.Components = append(bom.Components, cbom.Component{Type: cbom.TypeFile, BOMRef: fileRef, Name: fileName})
	raw, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cbom.Parse(raw); err != nil {
		t.Fatal(err)
	}
	spec.cbom = raw
	spec.eval = marshalResult(t, spec.policyDigest, evidence.DigestOf(raw), policy.Finding{
		RuleID: spec.ruleID, Severity: "high", Deadline: spec.deadline, Message: spec.ruleID, AssetRef: spec.component.BOMRef,
		Source:    policy.Source{Document: "test", Version: "1", Section: "1"},
		Locations: []policy.Location{{Location: spec.component.BOMRef + ".js", Line: 1}},
	})
	return spec
}

func TestSnippetFromContext(t *testing.T) {
	if got := snippetFromContext("call pqtrail:snippet=" + snippetDigest); got != snippetDigest {
		t.Fatalf("valid snippet %q", got)
	}
	if got := snippetFromContext("call pqtrail:snippet=sha256:not-a-digest"); got != "" {
		t.Fatalf("malformed snippet %q", got)
	}
	if got := snippetFromContext("call pqtrail:snippet=SHA256:" + snippetDigest[7:]); got != "" {
		t.Fatalf("uppercase snippet %q", got)
	}
}
