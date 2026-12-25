package verify

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// DefaultMaxEvidenceSkew is how far the report's evidence time may lie before
// the witness time when the caller sets no other limit.
const DefaultMaxEvidenceSkew = time.Hour

// Decision time errors. The texts are shown to the auditor as check codes.
var (
	ErrDecisionNotWitnessed = errors.New("decision time not witnessed")
	ErrEvidenceAfterWitness = errors.New("evidence time after witness time")
	ErrEvidenceTooOld       = errors.New("evidence time older than max skew")
)

// DecisionTime returns the time T at which the decisions of v are evaluated:
// the earliest cosignature on the bundle checkpoint by a witness the verifier
// trusts (ADR 0010). A cosignature added later does not change T.
//
// The report's own evidenceTime is written by the holder of the log key, so it
// only has to agree with T: it must not be after T and must not be more than
// maxSkew before it.
func DecisionTime(v *Verified, maxSkew time.Duration) (time.Time, error) {
	return decisionTime(v, maxSkew, func(WitnessStamp) bool { return true })
}

// DecisionTimeFrom is DecisionTime where only cosignatures by the listed
// witness vkeys count (the trust file's timeSources).
func DecisionTimeFrom(v *Verified, maxSkew time.Duration, vkeys []string) (time.Time, error) {
	return decisionTime(v, maxSkew, func(w WitnessStamp) bool {
		return w.VKey != "" && slices.Contains(vkeys, w.VKey)
	})
}

// EarliestTime is the earliest trusted witness time on the checkpoint, or the
// zero time if no trusted witness cosigned it.
func (c *Checkpoint) EarliestTime() time.Time {
	return c.earliest(func(WitnessStamp) bool { return true })
}

// ConsumptionTimes returns WitnessedAt of every consumption in v.Decisions, in
// order: the time at which that approval is judged.
func (v *Verified) ConsumptionTimes() []time.Time {
	var out []time.Time
	for _, d := range v.Decisions {
		if d.Statement != nil && d.Statement.PredicateType == PredicateConsumption {
			out = append(out, d.WitnessedAt)
		}
	}
	return out
}

// DecisionIndexes returns the log index of every decision of that predicate
// type, in order. The inclusion proofs of the bundle prove them.
func (v *Verified) DecisionIndexes(predicateType string) []uint64 {
	var out []uint64
	for _, d := range v.Decisions {
		if d.Statement != nil && d.Statement.PredicateType == predicateType {
			out = append(out, d.LogIndex)
		}
	}
	return out
}

func (c *Checkpoint) earliest(counts func(WitnessStamp) bool) time.Time {
	var t time.Time
	if c == nil {
		return t
	}
	for _, w := range c.Witnesses {
		if counts(w) && (t.IsZero() || w.Time.Before(t)) {
			t = w.Time
		}
	}
	return t.UTC()
}

func decisionTime(v *Verified, maxSkew time.Duration, counts func(WitnessStamp) bool) (time.Time, error) {
	if v == nil {
		return time.Time{}, ErrDecisionNotWitnessed
	}
	t := v.Checkpoint.earliest(counts)
	if t.IsZero() {
		return time.Time{}, ErrDecisionNotWitnessed
	}
	recorded, err := RecordedEvidenceTime(v)
	if err != nil {
		return time.Time{}, err
	}
	if recorded.After(t) {
		return time.Time{}, fmt.Errorf("%w: report says %s, earliest witness %s",
			ErrEvidenceAfterWitness, recorded.Format(time.RFC3339), t.Format(time.RFC3339))
	}
	if t.Sub(recorded) > maxSkew {
		return time.Time{}, fmt.Errorf("%w: report says %s, earliest witness %s, max skew %s",
			ErrEvidenceTooOld, recorded.Format(time.RFC3339), t.Format(time.RFC3339), maxSkew)
	}
	return t, nil
}
