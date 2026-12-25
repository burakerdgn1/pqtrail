//go:build !js

package evidence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	fnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/tessera/client"
	"golang.org/x/mod/sumdb/note"
)

// ProofFunc returns the consistency proof from a tree of size old to the tree
// of the checkpoint being cosigned.
type ProofFunc func(ctx context.Context, old uint64) ([][]byte, error)

// Cosigner obtains a cosignature over a log checkpoint.
type Cosigner interface {
	// Cosign returns one note signature line, ending in a newline, over
	// checkpoint (a signed note of a tree with the given size).
	Cosign(ctx context.Context, checkpoint []byte, size uint64, proof ProofFunc) ([]byte, error)
}

// WitnessAttempt is one witness asked for a cosignature.
// VKey is the key the caller configured. The returned line counts only when
// the key that signed it is in the eligible set.
type WitnessAttempt struct {
	VKey     string
	Cosigner Cosigner
}

// WitnessTime cosigns the log's current checkpoint and returns the newest
// trusted witness time. The log itself is not modified. v must already trust
// the witnesses that cosigners speak for.
func WitnessTime(ctx context.Context, l *Log, v *Verifier, cosigners ...Cosigner) (time.Time, error) {
	if l == nil {
		return time.Time{}, errNilLog
	}
	if v == nil || v.WitnessCount() == 0 || len(cosigners) == 0 {
		return time.Time{}, fmt.Errorf("%w: no witness configured", ErrNoWitness)
	}
	cp, err := l.Checkpoint(ctx)
	if err != nil {
		return time.Time{}, err
	}
	stamped, err := cosign(ctx, client.FileFetcher{Root: l.dir}, cp, cosigners)
	if err != nil {
		return time.Time{}, err
	}
	parsed, err := ParseCheckpoint(stamped, v)
	if err != nil {
		return time.Time{}, err
	}
	if parsed.Time().IsZero() {
		return time.Time{}, fmt.Errorf("%w", ErrNoWitness)
	}
	return parsed.Time(), nil
}

// WitnessTimePolicy cosigns the log checkpoint under an explicit policy.
// required is how many distinct eligible witnesses must succeed. eligible is
// the vkeys that count. A cosign or transport error on one attempt does not
// fail the call when other eligible attempts already satisfy required; when
// they do not, the returned error wraps the attempts' errors.
// A signature line whose key is not in eligible is not counted. On success
// the result is the newest trusted witness time on the accepted lines, using
// the same ParseCheckpoint path as WitnessTime. v must already trust those
// vkeys; the caller adds them. required less than 1 is an error.
func WitnessTimePolicy(ctx context.Context, l *Log, v *Verifier, required int, eligible []string, attempts ...WitnessAttempt) (time.Time, error) {
	cp, err := WitnessCheckpointPolicy(ctx, l, v, required, eligible, attempts...)
	if err != nil {
		return time.Time{}, err
	}
	return cp.Time(), nil
}

// WitnessCheckpointPolicy is WitnessTimePolicy for a caller that also needs
// the log size and root which the witnesses cosigned.
func WitnessCheckpointPolicy(ctx context.Context, l *Log, v *Verifier, required int, eligible []string, attempts ...WitnessAttempt) (*Checkpoint, error) {
	if required <= 0 {
		return nil, fmt.Errorf("witness policy: required %d", required)
	}
	if l == nil {
		return nil, errNilLog
	}
	if v == nil {
		return nil, fmt.Errorf("%w: no witness configured", ErrNoWitness)
	}
	cp, err := l.Checkpoint(ctx)
	if err != nil {
		return nil, err
	}
	size, proof, err := checkpointProof(client.FileFetcher{Root: l.dir}, cp)
	if err != nil {
		return nil, err
	}
	known := eligibleVerifiers(eligible)
	accepted := make([][]byte, 0, required)
	seen := make(map[string]struct{}, len(known))
	var failed error
	for _, attempt := range attempts {
		if attempt.Cosigner == nil {
			continue
		}
		line, err := attempt.Cosigner.Cosign(ctx, cp, size, proof)
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		vkey, signed, ok := eligibleLine(cp, line, known)
		if !ok {
			continue
		}
		if _, dup := seen[vkey]; dup {
			continue
		}
		seen[vkey] = struct{}{}
		accepted = append(accepted, signed)
	}
	if len(accepted) < required {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		err := fmt.Errorf("witness policy: required %d, %d eligible vkeys, got %d", required, len(eligible), len(accepted))
		if failed != nil {
			return nil, fmt.Errorf("%w: %w", err, failed)
		}
		return nil, err
	}
	out := bytes.Clone(cp)
	for _, line := range accepted {
		out = append(out, line...)
	}
	parsed, err := ParseCheckpoint(out, v)
	if err != nil {
		return nil, err
	}
	if parsed.Time().IsZero() {
		return nil, fmt.Errorf("%w", ErrNoWitness)
	}
	return parsed, nil
}

func cosign(ctx context.Context, f client.FileFetcher, cp []byte, cosigners []Cosigner) ([]byte, error) {
	if len(cosigners) == 0 {
		return cp, nil
	}
	size, proof, err := checkpointProof(f, cp)
	if err != nil {
		return nil, err
	}
	out := bytes.Clone(cp)
	for _, c := range cosigners {
		line, err := c.Cosign(ctx, cp, size, proof)
		if err != nil {
			return nil, fmt.Errorf("cosign checkpoint: %w", err)
		}
		out = append(out, line...)
	}
	return out, nil
}

func checkpointProof(f client.FileFetcher, cp []byte) (uint64, ProofFunc, error) {
	size, _, err := checkpointUnverified(cp)
	if err != nil {
		return 0, nil, err
	}
	proof := func(ctx context.Context, old uint64) ([][]byte, error) {
		if old == 0 || old == size {
			return nil, nil
		}
		if old > size {
			return nil, fmt.Errorf("%w: size %d is older than %d", ErrConsistencyProof, size, old)
		}
		pb, err := client.NewProofBuilder(ctx, size, f.ReadTile)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLogRead, err)
		}
		return pb.ConsistencyProof(ctx, old, size)
	}
	return size, proof, nil
}

type eligibleKey struct {
	vkey     string
	verifier note.Verifier
}

func eligibleVerifiers(eligible []string) []eligibleKey {
	out := make([]eligibleKey, 0, len(eligible))
	seen := make(map[string]struct{}, len(eligible))
	for _, vkey := range eligible {
		if _, ok := seen[vkey]; ok {
			continue
		}
		seen[vkey] = struct{}{}
		verifier, err := fnote.NewVerifierForCosignatureV1(vkey)
		if err != nil {
			continue
		}
		out = append(out, eligibleKey{vkey: vkey, verifier: verifier})
	}
	return out
}

// eligibleLine returns the vkey of a single signature line when that key is eligible.
func eligibleLine(checkpoint, line []byte, known []eligibleKey) (string, []byte, bool) {
	if len(known) == 0 {
		return "", nil, false
	}
	signed := normalizeSignatureLine(line)
	if signed == nil {
		return "", nil, false
	}
	i := bytes.LastIndex(checkpoint, []byte("\n\n"))
	if i < 0 {
		return "", nil, false
	}
	msg := append(bytes.Clone(checkpoint[:i+2]), signed...)
	for _, key := range known {
		n, err := note.Open(msg, note.VerifierList(key.verifier))
		if err != nil || len(n.Sigs) != 1 {
			continue
		}
		return key.vkey, signed, true
	}
	return "", nil, false
}

func normalizeSignatureLine(line []byte) []byte {
	if len(line) == 0 || bytes.IndexByte(line, 0) >= 0 {
		return nil
	}
	if line[len(line)-1] != '\n' {
		line = append(append([]byte(nil), line...), '\n')
	} else {
		line = append([]byte(nil), line...)
	}
	if bytes.Count(line, []byte("\n")) != 1 || len(bytes.TrimSpace(line)) == 0 {
		return nil
	}
	return line
}
