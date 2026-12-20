package evidence

import (
	"pqtrail/internal/verify"

	"golang.org/x/mod/sumdb/note"
)

// checkpointPolicy says which signature lines a checkpoint must and may carry.
// The parser itself lives in internal/verify.
type checkpointPolicy struct {
	log       note.Verifier
	pq        note.Verifier
	requirePQ bool
	witnesses []note.Verifier
	// ignoreUnknown skips lines of unknown keys instead of rejecting them.
	ignoreUnknown bool
}

// ParseCheckpoint verifies a checkpoint of the current format.
func ParseCheckpoint(raw []byte, v *Verifier) (*Checkpoint, error) {
	return verify.ParseCheckpoint(raw, v)
}

// ParseSubmittedCheckpoint is ParseCheckpoint for a witness: both log
// signatures are required, lines of other keys are ignored.
func ParseSubmittedCheckpoint(raw []byte, v *Verifier) (*Checkpoint, error) {
	return verify.ParseSubmittedCheckpoint(raw, v)
}

func parseCheckpoint(raw []byte, p checkpointPolicy) (*Checkpoint, error) {
	return verify.ParseCheckpointPolicy(raw, p.log, p.pq, p.requirePQ, p.witnesses, p.ignoreUnknown)
}

func checkpointUnverified(raw []byte) (uint64, []byte, error) {
	return verify.CheckpointUnverified(raw)
}

func canonicalSignatureLines(raw []byte) (int, error) {
	return verify.CanonicalSignatureLines(raw)
}
