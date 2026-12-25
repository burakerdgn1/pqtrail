package verify

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"fmt"
)

// Bundle versions. v0.2 checkpoints carry an ML-DSA-65 log signature next to
// the Ed25519 one; v0.1 (before F4) has Ed25519 only and is verified only by a
// verifier built with AllowLegacy. v0.3 adds decision entries and the raw
// trust chain; it is not a legacy bundle. v0.4 is v0.3 with at least one
// consumption that has a use id.
const (
	BundleVersion          = "pqtrail-bundle/v0.2"
	LegacyBundleVersion    = "pqtrail-bundle/v0.1"
	BundleVersionDecisions = "pqtrail-bundle/v0.3"
	BundleVersionUseID     = "pqtrail-bundle/v0.4"
)

// Entry names, in the order they must appear in a bundle.
const (
	EntryCBOM       = "cbom"
	EntryEvaluation = "evaluation"
	EntryReport     = "report"
)

var entryOrder = []string{EntryCBOM, EntryEvaluation, EntryReport}

var entryPredicate = map[string]string{
	EntryCBOM:       PredicateCBOM,
	EntryEvaluation: PredicateEvaluation,
	EntryReport:     PredicateReport,
}

const (
	// MaxBundleBytes is the largest canonical bundle ParseBundle accepts.
	MaxBundleBytes        = 64 << 20
	maxBundleBytes        = MaxBundleBytes
	maxProofHashes        = 64
	maxArtifactCount      = 3
	MaxDecisionEntries    = 256
	MaxTrustEnvelopes     = 32
	MaxTrustEnvelopeBytes = 4 << 20
	maxDecisionEntries    = MaxDecisionEntries
	maxTrustEnvelopes     = MaxTrustEnvelopes
	maxTrustEnvelopeBytes = MaxTrustEnvelopeBytes
)

// Bundle is the bundle.json document. Its canonical encoding (compact JSON,
// map keys sorted, trailing newline) is the only accepted encoding.
type Bundle struct {
	Version    string            `json:"version"`
	Entries    []BundleEntry     `json:"entries"`
	Checkpoint string            `json:"checkpoint"`
	Artifacts  map[string][]byte `json:"artifacts,omitempty"`
	// Trust is the raw DSSE bytes of the trust chain, in version order.
	// Only v0.3 and v0.4 bundles carry it. The blobs are not parsed as evidence
	// envelopes: a trust envelope may have more than maxSignatures.
	Trust [][]byte `json:"trust,omitempty"`
	// EntryCheckpoints are older checkpoints of the log that date single
	// decision entries. Only v0.3 and v0.4 bundles may carry them.
	EntryCheckpoints []EntryCheckpoint `json:"entry_checkpoints,omitempty"`
}

// EntryCheckpoint is a cosigned checkpoint, not newer than the bundle's, that
// already holds the consumption entry Name. It shows that the consumption was
// logged before the witness signed. Nothing else signs it: both log signatures
// and the witness are checked like those of the bundle checkpoint.
type EntryCheckpoint struct {
	Name           string   `json:"name"`
	Checkpoint     string   `json:"checkpoint"`
	InclusionProof [][]byte `json:"inclusion_proof"`
}

// BundleEntry is one signed, logged statement.
type BundleEntry struct {
	Name           string   `json:"name"`
	Envelope       Envelope `json:"envelope"`
	LogIndex       uint64   `json:"log_index"`
	InclusionProof [][]byte `json:"inclusion_proof"`
	LeafHash       []byte   `json:"leaf_hash"`
}

// BundleInput names an envelope already appended to the log at LogIndex.
type BundleInput struct {
	Name     string
	Envelope *Envelope
	LogIndex uint64
}

// EnvelopeLeafHash is the RFC 6962 leaf hash of the envelope's canonical bytes.
func EnvelopeLeafHash(e *Envelope) ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrMalformedEnvelope)
	}
	b, err := e.Marshal()
	if err != nil {
		return nil, err
	}
	return leafHash(b), nil
}

// DecisionInput is one approver-signed envelope already appended to the log.
// BuildDecisionBundle does not verify the approver signatures.
type DecisionInput struct {
	Envelope *Envelope
	LogIndex uint64
	// Checkpoint, if set, is an older cosigned checkpoint that holds the
	// entry. It becomes an EntryCheckpoint of the bundle.
	Checkpoint []byte
}

// ValidShape checks the bundle structure without parsing a log.
func (b *Bundle) ValidShape() error { return b.validateShape() }

// Marshal returns the canonical bundle encoding.
func (b *Bundle) Marshal() ([]byte, error) {
	out, err := json.Marshal(b, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedBundle, err)
	}
	return append(out, '\n'), nil
}

// ParseBundle strictly parses bundle.json: size limit, unknown or duplicate
// members rejected, structure checked, and the input must be byte-identical
// to the canonical re-encoding (so no byte can change without detection).
func ParseBundle(data []byte) (*Bundle, error) {
	if len(data) > maxBundleBytes {
		return nil, fmt.Errorf("%w: bundle is %d bytes", ErrTooLarge, len(data))
	}
	var b Bundle
	if err := json.Unmarshal(data, &b, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedBundle, err)
	}
	if err := b.validateShape(); err != nil {
		return nil, err
	}
	canon, err := b.Marshal()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, data) {
		return nil, fmt.Errorf("%w: re-encoding differs from input", ErrNonCanonicalBundle)
	}
	return &b, nil
}

func (b *Bundle) validateShape() error {
	decisions, err := b.decisionCount()
	if err != nil {
		return err
	}
	if err := b.validateEntryList(decisions); err != nil {
		return err
	}
	if b.Checkpoint == "" {
		return fmt.Errorf("%w: missing checkpoint", ErrMalformedBundle)
	}
	if len(b.Artifacts) > maxArtifactCount {
		return fmt.Errorf("%w: too many artifacts", ErrMalformedBundle)
	}
	for name := range b.Artifacts {
		if _, ok := entryPredicate[name]; !ok {
			return fmt.Errorf("%w: unknown artifact %q", ErrMalformedBundle, name)
		}
	}
	if err := b.validateEntryCheckpoints(); err != nil {
		return err
	}
	return b.validateTrust(decisions > 0)
}

// validateEntryCheckpoints requires at most one checkpoint per decision entry,
// in entry order. Verify checks that the entry is a consumption.
func (b *Bundle) validateEntryCheckpoints() error {
	next := len(entryOrder)
	for _, c := range b.EntryCheckpoints {
		for next < len(b.Entries) && b.Entries[next].Name != c.Name {
			next++
		}
		if next >= len(b.Entries) {
			return fmt.Errorf("%w: entry checkpoint %q names no further decision entry", ErrMalformedBundle, c.Name)
		}
		next++
		if c.Checkpoint == "" {
			return fmt.Errorf("%w: entry checkpoint %q is empty", ErrMalformedBundle, c.Name)
		}
		if err := validProof(c.InclusionProof); err != nil {
			return fmt.Errorf("%w: entry checkpoint %q %w", ErrMalformedBundle, c.Name, err)
		}
	}
	return nil
}

func validProof(hashes [][]byte) error {
	if len(hashes) > maxProofHashes {
		return errors.New("inclusion proof too long")
	}
	for _, h := range hashes {
		if len(h) != 32 {
			return errors.New("inclusion proof hash must be 32 bytes")
		}
	}
	return nil
}

// decisionCount is 0 for v0.1 and v0.2. For v0.3 and v0.4 it is how many
// decision entries must follow the three fixed ones.
func (b *Bundle) decisionCount() (int, error) {
	switch b.Version {
	case BundleVersion, LegacyBundleVersion:
		return 0, nil
	case BundleVersionDecisions, BundleVersionUseID:
		n := len(b.Entries) - len(entryOrder)
		if n < 1 || n > maxDecisionEntries {
			return 0, fmt.Errorf("%w: need %d..%d entries, got %d", ErrMalformedBundle, len(entryOrder)+1, len(entryOrder)+maxDecisionEntries, len(b.Entries))
		}
		return n, nil
	default:
		return 0, fmt.Errorf("%w: version %q, want %q", ErrMalformedBundle, b.Version, BundleVersion)
	}
}

func (b *Bundle) validateEntryList(decisions int) error {
	wantN := len(entryOrder) + decisions
	if decisions == 0 && len(b.Entries) != wantN {
		return fmt.Errorf("%w: need %d entries (%v), got %d", ErrMalformedBundle, len(entryOrder), entryOrder, len(b.Entries))
	}
	if decisions > 0 && len(b.Entries) != wantN {
		return fmt.Errorf("%w: need %d entries, got %d", ErrMalformedBundle, wantN, len(b.Entries))
	}
	seenIdx := map[uint64]string{}
	for i := range b.Entries {
		e := &b.Entries[i]
		var want string
		if i < len(entryOrder) {
			want = entryOrder[i]
		} else {
			want = fmt.Sprintf("decision-%d", i-len(entryOrder))
		}
		if e.Name != want {
			return fmt.Errorf("%w: entry %d is %q, want %q", ErrMalformedBundle, i, e.Name, want)
		}
		if prev, ok := seenIdx[e.LogIndex]; ok {
			return fmt.Errorf("%w: entries %q and %q share log index %d", ErrMalformedBundle, prev, e.Name, e.LogIndex)
		}
		seenIdx[e.LogIndex] = e.Name
		if len(e.LeafHash) != 32 {
			return fmt.Errorf("%w: entry %q leaf_hash must be 32 bytes", ErrMalformedBundle, e.Name)
		}
		if err := validProof(e.InclusionProof); err != nil {
			return fmt.Errorf("%w: entry %q %w", ErrMalformedBundle, e.Name, err)
		}
		if err := e.Envelope.validateShape(); err != nil {
			return fmt.Errorf("entry %q: %w", e.Name, err)
		}
	}
	return nil
}

func (b *Bundle) validateTrust(v3 bool) error {
	if !v3 {
		if b.Trust != nil {
			return fmt.Errorf("%w: trust is not valid in %s", ErrMalformedBundle, b.Version)
		}
		return nil
	}
	if len(b.Trust) == 0 || len(b.Trust) > maxTrustEnvelopes {
		return fmt.Errorf("%w: need 1..%d trust envelopes, got %d", ErrMalformedBundle, maxTrustEnvelopes, len(b.Trust))
	}
	for i, blob := range b.Trust {
		if len(blob) == 0 || len(blob) > maxTrustEnvelopeBytes {
			return fmt.Errorf("%w: trust envelope %d is %d bytes", ErrMalformedBundle, i, len(blob))
		}
	}
	return nil
}
