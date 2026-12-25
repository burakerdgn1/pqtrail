package evalset

import (
	"bytes"
	"os"
	"testing"
)

// The evaluations published under demo/ come out byte for byte: neither later
// pack versions nor Mosca for certificates change them. (demo/npm-2026-12-17
// is older than the pinned pack contents and does not reproduce.)
func TestPublishedEvaluationsReproduce(t *testing.T) {
	for dir, version := range map[string]string{"f4-uctan-uca-2026-12-18/out": Version, "own-cbom-2026-12-19": VersionProfile} {
		raw, err := os.ReadFile("../../demo/" + dir + "/evaluation.json")
		if err != nil {
			t.Fatal(err)
		}
		bom, err := os.ReadFile("../../demo/" + dir + "/cbom.json")
		if err != nil {
			t.Fatal(err)
		}
		s, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		o, err := s.Reproduce(t.Context(), policyRoot, bom, digest(bom))
		if err != nil || s.Version != version || !bytes.Equal(o.JSON, raw) {
			t.Errorf("%s (%s) does not reproduce: %v", dir, s.Version, err)
		}
	}
}
