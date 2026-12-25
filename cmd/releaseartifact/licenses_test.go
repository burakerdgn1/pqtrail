package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The archives ship THIRD_PARTY_LICENSES from the repository. It must be the
// file that the current go.mod gives.
func TestThirdPartyLicensesFileIsCurrent(t *testing.T) {
	want, err := thirdPartyLicenses()
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join("..", "..", "THIRD_PARTY_LICENSES"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("THIRD_PARTY_LICENSES is stale: run go run ./cmd/releaseartifact licenses THIRD_PARTY_LICENSES")
	}
	for _, mod := range []string{"golang.org/x/crypto", "github.com/open-policy-agent/opa"} {
		if !bytes.Contains(got, []byte("\n"+mod+" v")) {
			t.Errorf("%s is not in the file", mod)
		}
	}
}
