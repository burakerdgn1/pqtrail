package verify

import (
	"fmt"
	"time"
)

// RecordedEvidenceTime is the time the producer wrote into the signed report
// predicate. It is the log key holder's own claim, so it does not date a
// decision by itself: DecisionTime checks it against the witness time.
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
