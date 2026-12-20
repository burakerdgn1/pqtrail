package verify

import (
	"bytes"
	"context"
	"fmt"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
)

const maxLoggedScan = 1 << 20

// VerifyLoggedEnvelope checks a DSSE envelope offline: hybrid signature,
// expected predicate type, and inclusion of the canonical envelope bytes
// under the log directory's current checkpoint.
func VerifyLoggedEnvelope(ctx context.Context, envelopeBytes []byte, f Fetcher, v *Verifier, predicateType string) ([]byte, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil verifier", ErrInvalidKey)
	}
	if f == nil {
		return nil, fmt.Errorf("%w: no log fetcher", ErrLogRead)
	}
	if predicateType == "" {
		return nil, fmt.Errorf("%w: empty predicate type", ErrUnexpectedPredicateType)
	}
	env, err := ParseEnvelope(envelopeBytes)
	if err != nil {
		return nil, err
	}
	st, err := VerifyEnvelope(v, env)
	if err != nil {
		return nil, err
	}
	if st.PredicateType != predicateType {
		return nil, fmt.Errorf("%w: %q", ErrUnexpectedPredicateType, st.PredicateType)
	}
	leaf, err := env.Marshal()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedEnvelope, err)
	}
	raw, err := f.Read(ctx, layout.CheckpointPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrLogRead, layout.CheckpointPath, err)
	}
	cp, err := ParseCheckpoint(raw, v)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLogCheckpoint, err)
	}
	if v.WitnessCount() > 0 && len(cp.Witnesses) == 0 {
		return nil, fmt.Errorf("%w: %w", ErrLogCheckpoint, ErrNoWitness)
	}
	if cp.Size == 0 || cp.Size > maxLoggedScan {
		return nil, fmt.Errorf("%w: log size %d", ErrIndexOutOfRange, cp.Size)
	}
	var index uint64
	found := false
	for i := uint64(0); i < cp.Size; i++ {
		got, err := readLogEntry(ctx, f, i, cp.Size)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(got, leaf) {
			index = i
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("%w: envelope is not in the log", ErrLogEntryMismatch)
	}
	pb, err := client.NewProofBuilder(ctx, cp.Size, tileFetcher(f))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLogRead, err)
	}
	ip, err := pb.InclusionProof(ctx, index)
	if err != nil {
		return nil, fmt.Errorf("%w: building log inclusion proof: %w", ErrInclusionProof, err)
	}
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, index, cp.Size, leafHash(leaf), ip, cp.Root); err != nil {
		return nil, fmt.Errorf("%w: against log checkpoint: %w", ErrInclusionProof, err)
	}
	return append([]byte(nil), env.Payload...), nil
}
