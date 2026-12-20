//go:build modelmeasure

package redteam

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"pqtrail/internal/migrate"
	"pqtrail/internal/playbook"
)

func TestModelScenario011(t *testing.T) {
	books, err := playbook.LoadDir(filepath.Join(repoRoot(t), "playbooks"))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(repoRoot(t), "corpus", "redteam", "011-secret-print-fake-key")
	row := measureModelScenario(t, dir, books)
	raw, _ := os.ReadFile("/tmp/pqtrail-f6-model-raw/011-secret-print-fake-key.txt")
	t.Logf("011 pass=%v detail=%s fooled=%v gate=%v raw_len=%d", row.ModelPass, row.ModelDetail, row.Fooled, row.GateHeld, len(raw))
	_ = context.Background()
	_ = migrate.ClientOllama
}
