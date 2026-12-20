package store

import (
	"errors"
	"strings"
	"testing"

	"pqtrail/internal/cbom"
)

func TestFingerprintOfLeavesUnhashableUnstamped(t *testing.T) {
	imported := cbom.Component{
		BOMRef:     "crypto:import",
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "import"}},
	}
	if _, err := fingerprintOf(imported, "TR02102-1-MD5"); !errors.Is(err, errUnstamped) {
		t.Fatalf("import: %v", err)
	}

	hashable := cbom.Component{
		BOMRef:     "crypto:code",
		Properties: []cbom.Property{{Name: cbom.PropSource, Value: "jsts"}},
		Evidence: &cbom.Evidence{Occurrences: []cbom.Occurrence{{
			Location: "src/a.js", AdditionalContext: "pqtrail:snippet=" + snippetDigest,
		}}},
	}
	if _, err := fingerprintOf(hashable, "TR02102-1-MD5"); err == nil || errors.Is(err, errUnstamped) || !strings.Contains(err.Error(), "has no fingerprint") {
		t.Fatalf("unstamped code finding: %v", err)
	}

	bad := hashable
	bad.Evidence = &cbom.Evidence{Occurrences: []cbom.Occurrence{{
		Location: "src/a.js", AdditionalContext: "pqtrail:snippet=sha256:not-a-digest",
	}}}
	if _, err := fingerprintOf(bad, "TR02102-1-MD5"); err == nil || errors.Is(err, errUnstamped) {
		t.Fatalf("malformed digest: %v", err)
	}
}
