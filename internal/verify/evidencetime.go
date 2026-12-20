package verify

import (
	"fmt"
	"time"
)

// RecordedEvidenceTime is the T stored in the signed report predicate.
// It is not Verified.Time, the newest witness time on the bundle checkpoint:
// that checkpoint is cosigned again after the report is rendered, and the
// later time can fall on the next UTC day.
func RecordedEvidenceTime(v *Verified) (time.Time, error) {
	if v == nil || v.Statements[EntryReport] == nil {
		return time.Time{}, ErrNoReport
	}
	var rp ReportPredicate
	if err := v.Statements[EntryReport].DecodePredicate(&rp); err != nil {
		return time.Time{}, err
	}
	if rp.EvidenceTime == "" {
		return time.Time{}, ErrNoEvidenceTime
	}
	t, err := time.Parse(time.RFC3339, rp.EvidenceTime)
	if err != nil || t.IsZero() || rp.EvidenceTime != t.UTC().Format(time.RFC3339) {
		return time.Time{}, fmt.Errorf("%w: %q", ErrBadEvidenceTime, rp.EvidenceTime)
	}
	return t.UTC(), nil
}
