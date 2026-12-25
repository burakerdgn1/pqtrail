//go:build !js

package evidence

import (
	"bytes"
	"context"
	"fmt"

	"github.com/transparency-dev/tessera/client"

	"pqtrail/internal/verify"
)

// BuildBundle reads the log's current checkpoint once and builds a bundle
// with inclusion proofs for every input against that checkpoint. artifacts
// (optional) maps entry name -> raw artifact bytes (JCS CBOM, JCS evaluation
// result, report) so verify --reevaluate can work offline. It returns the
// canonical bundle bytes.
//
// Each cosigner (a witness) adds its cosignature line to the bundle's
// checkpoint; any failure fails the build.
func BuildBundle(ctx context.Context, l *Log, inputs []BundleInput, artifacts map[string][]byte, cosigners ...Cosigner) ([]byte, error) {
	return buildBundle(ctx, l, inputs, nil, nil, artifacts, BundleVersion, cosigners...)
}

// BuildDecisionBundle builds a v0.3 bundle, or v0.4 when a consumption among
// the decisions has a use id: the same checkpoint and inclusion
// behaviour as BuildBundle for inputs and for decisions, then the trust blobs
// stored as given. Decision entries are named decision-0, decision-1, ... in
// slice order. decisions and trust must be non-empty. The report statement is
// not modified; the caller puts decisionsDigest into it before signing. The
// Checkpoint of a decision is stored with an inclusion proof; VerifyBundle
// checks it.
func BuildDecisionBundle(ctx context.Context, l *Log, inputs []BundleInput, artifacts map[string][]byte, decisions []DecisionInput, trust [][]byte, cosigners ...Cosigner) ([]byte, error) {
	if len(decisions) == 0 {
		return nil, fmt.Errorf("%w: no decision entries", ErrMalformedBundle)
	}
	if len(trust) == 0 {
		return nil, fmt.Errorf("%w: no trust envelopes", ErrMalformedBundle)
	}
	all := make([]BundleInput, 0, len(inputs)+len(decisions))
	all = append(all, inputs...)
	older := map[string][]byte{}
	envs := make([]*Envelope, len(decisions))
	for i, d := range decisions {
		envs[i] = d.Envelope
		if d.Checkpoint != nil {
			older[fmt.Sprintf("decision-%d", i)] = d.Checkpoint
		}
		if d.Envelope == nil {
			return nil, fmt.Errorf("%w: decision %d has no envelope", ErrMalformedBundle, i)
		}
		all = append(all, BundleInput{
			Name:     fmt.Sprintf("decision-%d", i),
			Envelope: d.Envelope,
			LogIndex: d.LogIndex,
		})
	}
	stored := make([][]byte, len(trust))
	copy(stored, trust)
	return buildBundle(ctx, l, all, older, stored, artifacts, verify.DecisionBundleVersion(envs), cosigners...)
}

func buildBundle(ctx context.Context, l *Log, inputs []BundleInput, older map[string][]byte, trust [][]byte, artifacts map[string][]byte, version string, cosigners ...Cosigner) ([]byte, error) {
	if l == nil {
		return nil, errNilLog
	}
	cp, err := l.Checkpoint(ctx)
	if err != nil {
		return nil, err
	}
	f := client.FileFetcher{Root: l.dir}
	stamped, err := cosign(ctx, f, cp, cosigners)
	if err != nil {
		return nil, err
	}
	b := Bundle{Version: version, Checkpoint: string(stamped), Trust: trust}
	for _, in := range inputs {
		if in.Envelope == nil {
			return nil, fmt.Errorf("%w: entry %q has no envelope", ErrMalformedBundle, in.Name)
		}
		p, err := proofAt(ctx, f, in.LogIndex, cp)
		if err != nil {
			return nil, err
		}
		envBytes, err := in.Envelope.Marshal()
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(p.LeafHash, leafHash(envBytes)) {
			return nil, fmt.Errorf("%w: entry %q is not the envelope at log index %d", ErrLogEntryMismatch, in.Name, in.LogIndex)
		}
		b.Entries = append(b.Entries, BundleEntry{
			Name:           in.Name,
			Envelope:       *in.Envelope,
			LogIndex:       in.LogIndex,
			InclusionProof: p.Hashes,
			LeafHash:       p.LeafHash,
		})
		if cp, ok := older[in.Name]; ok {
			p, err := proofAt(ctx, f, in.LogIndex, cp)
			if err != nil {
				return nil, fmt.Errorf("entry checkpoint %q: %w", in.Name, err)
			}
			b.EntryCheckpoints = append(b.EntryCheckpoints, EntryCheckpoint{
				Name: in.Name, Checkpoint: string(cp), InclusionProof: p.Hashes,
			})
		}
	}
	if len(artifacts) > 0 {
		b.Artifacts = artifacts
	}
	if err := b.ValidShape(); err != nil {
		return nil, err
	}
	out, err := b.Marshal()
	if err != nil {
		return nil, err
	}
	if len(out) > maxBundleBytes {
		return nil, fmt.Errorf("%w: bundle is %d bytes", ErrTooLarge, len(out))
	}
	return out, nil
}
