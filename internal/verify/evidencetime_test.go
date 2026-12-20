package verify

import (
	"errors"
	"testing"
	"time"
)

func TestRecordedEvidenceTime(t *testing.T) {
	checkpoint := time.Date(2026, 3, 2, 0, 10, 0, 0, time.UTC)

	t.Run("missing report", func(t *testing.T) {
		_, err := RecordedEvidenceTime(&Verified{
			Time:       checkpoint,
			Statements: map[string]*Statement{},
		})
		if !errors.Is(err, ErrNoReport) {
			t.Fatalf("err = %v, want ErrNoReport", err)
		}
	})

	t.Run("empty evidenceTime", func(t *testing.T) {
		_, err := RecordedEvidenceTime(verifiedWithEvidence(t, "", checkpoint))
		if !errors.Is(err, ErrNoEvidenceTime) {
			t.Fatalf("err = %v, want ErrNoEvidenceTime", err)
		}
	})

	t.Run("numeric offset rejected", func(t *testing.T) {
		_, err := RecordedEvidenceTime(verifiedWithEvidence(t, "2026-03-01T23:50:00+00:00", checkpoint))
		if !errors.Is(err, ErrBadEvidenceTime) {
			t.Fatalf("err = %v, want ErrBadEvidenceTime", err)
		}
	})

	t.Run("zulu ignores checkpoint time", func(t *testing.T) {
		got, err := RecordedEvidenceTime(verifiedWithEvidence(t, "2026-03-01T23:50:00Z", checkpoint))
		if err != nil {
			t.Fatal(err)
		}
		want := time.Date(2026, 3, 1, 23, 50, 0, 0, time.UTC)
		if !got.Equal(want) {
			t.Fatalf("time = %s, want %s", got.Format(time.RFC3339), want.Format(time.RFC3339))
		}
		if got.Equal(checkpoint) {
			t.Fatal("RecordedEvidenceTime returned Verified.Time")
		}
	})
}

func verifiedWithEvidence(t *testing.T, evidence string, checkpoint time.Time) *Verified {
	t.Helper()
	st, err := NewReportStatement(DigestOf([]byte("report")), DigestOf([]byte("result")), ReportPredicate{
		Generator:    Tool{Name: "pqtrail", Version: "0"},
		Format:       "markdown",
		EvidenceTime: evidence,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Verified{
		Time: checkpoint,
		Statements: map[string]*Statement{
			EntryReport: st,
		},
	}
}
