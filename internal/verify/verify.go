package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
)

// Fetcher reads one log-relative tile or checkpoint path.
// A missing path returns an error that unwraps to os.ErrNotExist so a partial
// tile can fall back to the full tile.
type Fetcher interface {
	Read(ctx context.Context, path string) ([]byte, error)
}

// LeafHash is the RFC 6962 leaf hash of a log entry.
func LeafHash(entry []byte) []byte { return leafHash(entry) }

// VerifiedEntry is a bundle entry that passed all checks.
type VerifiedEntry struct {
	Name      string
	LogIndex  uint64
	Statement *Statement
	Envelope  *Envelope
	// WitnessedAt is the earliest time at which a trusted witness cosigned a
	// checkpoint of the bundle that holds this entry, or zero. The entry was
	// logged no later than that. It may have been logged earlier.
	WitnessedAt time.Time
}

// Verified is the result of a successful VerifyBundle.
type Verified struct {
	// Entries are cbom, evaluation, report, then decision-N for a v0.3 bundle.
	Entries []VerifiedEntry
	// Statements by entry name ("cbom", "evaluation", "report").
	// Decision statements are not in this map.
	Statements map[string]*Statement
	// Decisions are the decision-N entries of a v0.3 bundle, in order.
	Decisions []VerifiedEntry
	// Artifacts by entry name; only those present in the bundle. Each one
	// hashes to the corresponding subject digest.
	Artifacts map[string][]byte

	CBOMDigest   string // "sha256:<hex>"
	ResultDigest string // "sha256:<hex>"
	ReportDigest string // "sha256:<hex>"
	// DecisionsDigest is the report predicate's decisions digest for a v0.3
	// bundle ("sha256:<hex>"). Empty for v0.1 and v0.2.
	DecisionsDigest string

	Checkpoint    *Checkpoint // checkpoint carried by the bundle
	LogCheckpoint *Checkpoint // current checkpoint of the log directory

	Legacy bool // v0.1 bundle: Ed25519-only checkpoint, no time
	// Time is the newest trusted witness time on the bundle checkpoint: the
	// evidence is valid as of Time. Zero without a trusted witness.
	Time time.Time
	// Trust is a copy of the v0.3 bundle's raw trust-chain envelopes.
	Trust [][]byte
}

func leafHash(entry []byte) []byte { return rfc6962.DefaultHasher.HashLeaf(entry) }

// VerifyBundle verifies a bundle completely and offline:
//
//  1. strict, canonical parse of bundle.json;
//  2. the bundle checkpoint's origin and signature lines: Ed25519 and
//     ML-DSA-65 log signatures, cosignatures of trusted witnesses (at least one
//     if the verifier has any), and no other line;
//  3. per entry: leaf hash of the canonical envelope bytes and the inclusion
//     proof against the bundle checkpoint root. cbom, evaluation and report
//     also require both DSSE signatures under the log key and their predicate
//     type. v0.3 decision entries are not verified with the log key (approver
//     keys sign them); their payload type and predicate type are checked, and
//     the envelope bytes must still be the log entry;
//  4. the subject chain cbom -> evaluation -> report and artifact digests;
//  5. entry checkpoints of consumptions, if any: signed like the bundle
//     checkpoint, cosigned, not newer than it, and holding the entry;
//  6. the log directory: its current checkpoint verifies, is not smaller than
//     the bundle checkpoint and is consistent with it and with the entry
//     checkpoints (proofs computed from the tiles); each entry in the log at log_index equals the envelope bytes and
//     is included under the current root.
//
// f supplies the log checkpoint and tiles. Verify does not open directories.
func Verify(ctx context.Context, bundleBytes []byte, f Fetcher, v *Verifier) (*Verified, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil verifier", ErrInvalidKey)
	}
	if f == nil {
		return nil, fmt.Errorf("%w: no log fetcher", ErrLogRead)
	}
	b, err := ParseBundle(bundleBytes)
	if err != nil {
		return nil, err
	}
	legacy := b.Version == LegacyBundleVersion
	if legacy && !v.allowLegacy {
		return nil, fmt.Errorf("%w: %s", ErrLegacyBundle, b.Version)
	}
	policy := checkpointPolicy{log: v.note, pq: v.pq, requirePQ: true, witnesses: v.witnesses}
	if legacy {
		policy = checkpointPolicy{log: v.note}
	}
	cp, err := parseCheckpoint([]byte(b.Checkpoint), policy)
	if err != nil {
		return nil, fmt.Errorf("bundle checkpoint: %w", err)
	}
	if len(v.witnesses) > 0 && len(cp.Witnesses) == 0 {
		return nil, fmt.Errorf("bundle checkpoint: %w", ErrNoWitness)
	}

	out := &Verified{
		Statements: map[string]*Statement{},
		Artifacts:  map[string][]byte{},
		Checkpoint: cp,
		Legacy:     legacy,
		Time:       cp.Time(),
	}
	if decisionVersion(b.Version) {
		out.Trust = make([][]byte, len(b.Trust))
		for i, blob := range b.Trust {
			out.Trust[i] = bytes.Clone(blob)
		}
	}
	leaves := make([][]byte, len(b.Entries))
	for i := range b.Entries {
		e := &b.Entries[i]
		var st *Statement
		if decisionEntry(b.Version, e.Name) {
			var err error
			st, err = parseDecisionEntry(&e.Envelope)
			if err != nil {
				return nil, fmt.Errorf("entry %q: %w", e.Name, err)
			}
		} else {
			var err error
			st, err = VerifyEnvelope(v, &e.Envelope)
			if err != nil {
				return nil, fmt.Errorf("entry %q: %w", e.Name, err)
			}
			if st.PredicateType != entryPredicate[e.Name] {
				return nil, fmt.Errorf("entry %q: %w: %q", e.Name, ErrUnexpectedPredicateType, st.PredicateType)
			}
		}
		envBytes, err := e.Envelope.Marshal()
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w: %w", e.Name, ErrMalformedEnvelope, err)
		}
		lh := leafHash(envBytes)
		if !bytes.Equal(lh, e.LeafHash) {
			return nil, fmt.Errorf("entry %q: %w", e.Name, ErrLeafHashMismatch)
		}
		if e.LogIndex >= cp.Size {
			return nil, fmt.Errorf("entry %q: %w: index %d, checkpoint size %d", e.Name, ErrIndexOutOfRange, e.LogIndex, cp.Size)
		}
		if err := proof.VerifyInclusion(rfc6962.DefaultHasher, e.LogIndex, cp.Size, lh, e.InclusionProof, cp.Root); err != nil {
			return nil, fmt.Errorf("entry %q: %w: %w", e.Name, ErrInclusionProof, err)
		}
		leaves[i] = envBytes
		env := e.Envelope
		ve := VerifiedEntry{Name: e.Name, LogIndex: e.LogIndex, Statement: st, Envelope: &env, WitnessedAt: cp.EarliestTime()}
		out.Entries = append(out.Entries, ve)
		if decisionEntry(b.Version, e.Name) {
			out.Decisions = append(out.Decisions, ve)
		} else {
			out.Statements[e.Name] = st
		}
	}

	if err := checkDecisionVersion(b.Version, out); err != nil {
		return nil, err
	}
	older, err := verifyEntryCheckpoints(b, policy, out)
	if err != nil {
		return nil, err
	}
	if err := verifyChain(out, b.Version); err != nil {
		return nil, err
	}
	if err := verifyArtifacts(out, b.Artifacts); err != nil {
		return nil, err
	}

	// A log appended to after an upgrade has hybrid checkpoints even when the
	// bundle is a legacy one, so the ML-DSA line is verified if present.
	logPolicy := checkpointPolicy{log: v.note, pq: v.pq, requirePQ: !legacy}
	logCP, err := verifyLog(ctx, f, logPolicy, cp, older, b.Entries, leaves)
	if err != nil {
		return nil, err
	}
	out.LogCheckpoint = logCP
	return out, nil
}

// verifyEntryCheckpoints checks the older checkpoints of b and moves
// WitnessedAt of their decisions back. The returned checkpoints still have to
// be checked for consistency with the log.
func verifyEntryCheckpoints(b *Bundle, policy checkpointPolicy, out *Verified) ([]*Checkpoint, error) {
	var older []*Checkpoint
	for _, c := range b.EntryCheckpoints {
		i := slices.IndexFunc(out.Decisions, func(d VerifiedEntry) bool { return d.Name == c.Name })
		if i < 0 || out.Decisions[i].Statement.PredicateType != PredicateConsumption {
			return nil, fmt.Errorf("%w: entry checkpoint %q is not for a consumption", ErrMalformedBundle, c.Name)
		}
		d := &out.Decisions[i]
		cp, err := parseCheckpoint([]byte(c.Checkpoint), policy)
		if err != nil {
			return nil, fmt.Errorf("entry checkpoint %q: %w", c.Name, err)
		}
		if len(cp.Witnesses) == 0 {
			return nil, fmt.Errorf("entry checkpoint %q: %w", c.Name, ErrNoWitness)
		}
		if cp.Size > out.Checkpoint.Size {
			return nil, fmt.Errorf("%w: entry checkpoint %q has size %d, the bundle checkpoint %d", ErrMalformedBundle, c.Name, cp.Size, out.Checkpoint.Size)
		}
		if d.LogIndex >= cp.Size {
			return nil, fmt.Errorf("entry checkpoint %q: %w: index %d, checkpoint size %d", c.Name, ErrIndexOutOfRange, d.LogIndex, cp.Size)
		}
		lh, err := EnvelopeLeafHash(d.Envelope)
		if err != nil {
			return nil, fmt.Errorf("entry checkpoint %q: %w", c.Name, err)
		}
		if err := proof.VerifyInclusion(rfc6962.DefaultHasher, d.LogIndex, cp.Size, lh, c.InclusionProof, cp.Root); err != nil {
			return nil, fmt.Errorf("entry checkpoint %q: %w: %w", c.Name, ErrInclusionProof, err)
		}
		if t := cp.EarliestTime(); d.WitnessedAt.IsZero() || t.Before(d.WitnessedAt) {
			d.WitnessedAt = t
		}
		older = append(older, cp)
	}
	return older, nil
}

func requireSubject(st *Statement, entry, subject string) (string, error) {
	d, ok := st.SubjectDigest(subject)
	if !ok {
		return "", fmt.Errorf("%w: %s statement has no %q subject", ErrSubjectChain, entry, subject)
	}
	return d, nil
}

func decisionEntry(version, name string) bool {
	if !decisionVersion(version) {
		return false
	}
	_, fixed := entryPredicate[name]
	return !fixed
}

func parseDecisionEntry(e *Envelope) (*Statement, error) {
	if e.PayloadType != PayloadType {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedPayloadType, e.PayloadType)
	}
	st, err := ParseStatement(e.Payload)
	if err != nil {
		return nil, err
	}
	switch st.PredicateType {
	case PredicateApprovalRequest, PredicateApproval, PredicateConsumption, PredicateRevocation:
		return st, nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnexpectedPredicateType, st.PredicateType)
	}
}

func verifyChain(out *Verified, version string) error {
	cbomSt := out.Statements[EntryCBOM]
	evalSt := out.Statements[EntryEvaluation]
	repSt := out.Statements[EntryReport]

	cbomD, err := requireSubject(cbomSt, EntryCBOM, SubjectCBOM)
	if err != nil {
		return err
	}
	evalCBOM, err := requireSubject(evalSt, EntryEvaluation, SubjectCBOM)
	if err != nil {
		return err
	}
	resD, err := requireSubject(evalSt, EntryEvaluation, SubjectResult)
	if err != nil {
		return err
	}
	repRes, err := requireSubject(repSt, EntryReport, SubjectResult)
	if err != nil {
		return err
	}
	repD, err := requireSubject(repSt, EntryReport, SubjectReport)
	if err != nil {
		return err
	}
	if evalCBOM != cbomD {
		return fmt.Errorf("%w: evaluation refers to CBOM sha256:%s, cbom statement is sha256:%s", ErrSubjectChain, evalCBOM, cbomD)
	}
	if repRes != resD {
		return fmt.Errorf("%w: report refers to result sha256:%s, evaluation statement is sha256:%s", ErrSubjectChain, repRes, resD)
	}

	var cp CBOMPredicate
	if err := cbomSt.DecodePredicate(&cp); err != nil {
		return fmt.Errorf("cbom: %w", err)
	}
	var ep EvaluationPredicate
	if err := evalSt.DecodePredicate(&ep); err != nil {
		return fmt.Errorf("evaluation: %w", err)
	}
	var rp ReportPredicate
	if err := repSt.DecodePredicate(&rp); err != nil {
		return fmt.Errorf("report: %w", err)
	}
	checks := []struct{ what, got, want string }{
		{"cbom predicate cbomDigest", cp.CBOMDigest, cbomD},
		{"evaluation predicate cbomDigest", ep.CBOMDigest, cbomD},
		{"evaluation predicate resultDigest", ep.ResultDigest, resD},
		{"report predicate resultDigest", rp.ResultDigest, resD},
		{"report predicate reportDigest", rp.ReportDigest, repD},
	}
	for _, c := range checks {
		if c.got != "sha256:"+c.want {
			return fmt.Errorf("%w: %s is %q, subject is sha256:%s", ErrSubjectChain, c.what, c.got, c.want)
		}
	}
	out.CBOMDigest = "sha256:" + cbomD
	out.ResultDigest = "sha256:" + resD
	out.ReportDigest = "sha256:" + repD
	return checkDecisionsDigest(out, version, &rp)
}

func checkDecisionsDigest(out *Verified, version string, rp *ReportPredicate) error {
	if !decisionVersion(version) {
		if rp.DecisionsDigest != "" {
			return fmt.Errorf("%w: report decisionsDigest is set", ErrSubjectChain)
		}
		return nil
	}
	hashes := make([][]byte, len(out.Decisions))
	for i, d := range out.Decisions {
		raw, err := d.Envelope.Marshal()
		if err != nil {
			return fmt.Errorf("%w: decision %q: %w", ErrSubjectChain, d.Name, err)
		}
		hashes[i] = leafHash(raw)
	}
	got, err := DecisionsDigest(hashes)
	if err != nil {
		return fmt.Errorf("%w: decisions digest: %w", ErrSubjectChain, err)
	}
	if got != rp.DecisionsDigest {
		return fmt.Errorf("%w: decisions digest is %q, entries hash to %s", ErrSubjectChain, rp.DecisionsDigest, got)
	}
	out.DecisionsDigest = rp.DecisionsDigest
	return nil
}

func verifyArtifacts(out *Verified, artifacts map[string][]byte) error {
	want := map[string]string{
		EntryCBOM:       out.CBOMDigest,
		EntryEvaluation: out.ResultDigest,
		EntryReport:     out.ReportDigest,
	}
	for name, data := range artifacts {
		w, ok := want[name]
		if !ok {
			return fmt.Errorf("%w: unknown artifact %q", ErrMalformedBundle, name)
		}
		h := sha256.Sum256(data)
		if "sha256:"+hex.EncodeToString(h[:]) != w {
			return fmt.Errorf("%w: artifact %q hashes to sha256:%x, subject is %s", ErrArtifactDigest, name, h, w)
		}
		out.Artifacts[name] = data
	}
	return nil
}

// verifyLog cross-checks the bundle against tiles from f. older are the
// verified entry checkpoints; like the bundle checkpoint bcp, each one must be
// an earlier state of this log.
func verifyLog(ctx context.Context, f Fetcher, policy checkpointPolicy, bcp *Checkpoint, older []*Checkpoint, entries []BundleEntry, leaves [][]byte) (*Checkpoint, error) {
	raw, err := f.Read(ctx, layout.CheckpointPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrLogRead, layout.CheckpointPath, err)
	}
	lcp, err := parseCheckpoint(raw, policy)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLogCheckpoint, err)
	}
	if lcp.Size < bcp.Size {
		return nil, fmt.Errorf("%w: log size %d < bundle checkpoint size %d", ErrLogRollback, lcp.Size, bcp.Size)
	}
	pb, err := client.NewProofBuilder(ctx, lcp.Size, tileFetcher(f))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLogRead, err)
	}
	for _, cp := range append([]*Checkpoint{bcp}, older...) {
		var cproof [][]byte
		if cp.Size != lcp.Size {
			if cproof, err = pb.ConsistencyProof(ctx, cp.Size, lcp.Size); err != nil {
				return nil, fmt.Errorf("%w: building consistency proof %d -> %d: %w", ErrConsistencyProof, cp.Size, lcp.Size, err)
			}
		}
		if err := proof.VerifyConsistency(rfc6962.DefaultHasher, cp.Size, lcp.Size, cproof, cp.Root, lcp.Root); err != nil {
			return nil, fmt.Errorf("%w: %d -> %d: %w", ErrConsistencyProof, cp.Size, lcp.Size, err)
		}
	}
	for i, e := range entries {
		got, err := readLogEntry(ctx, f, e.LogIndex, lcp.Size)
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w", e.Name, err)
		}
		if !bytes.Equal(got, leaves[i]) {
			return nil, fmt.Errorf("entry %q: %w: log index %d", e.Name, ErrLogEntryMismatch, e.LogIndex)
		}
		ip, err := pb.InclusionProof(ctx, e.LogIndex)
		if err != nil {
			return nil, fmt.Errorf("entry %q: %w: building log inclusion proof: %w", e.Name, ErrInclusionProof, err)
		}
		if err := proof.VerifyInclusion(rfc6962.DefaultHasher, e.LogIndex, lcp.Size, leafHash(got), ip, lcp.Root); err != nil {
			return nil, fmt.Errorf("entry %q: %w: against log checkpoint: %w", e.Name, ErrInclusionProof, err)
		}
	}
	return lcp, nil
}

func tileFetcher(f Fetcher) client.TileFetcherFunc {
	return func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
		return readPartial(ctx, f, layout.TilePath(level, index, p), layout.TilePath(level, index, 0), p)
	}
}

func entryFetcher(f Fetcher) client.EntryBundleFetcherFunc {
	return func(ctx context.Context, index uint64, p uint8) ([]byte, error) {
		return readPartial(ctx, f, layout.EntriesPath(index, p), layout.EntriesPath(index, 0), p)
	}
}

func readPartial(ctx context.Context, f Fetcher, partial, full string, p uint8) ([]byte, error) {
	path := full
	if p > 0 {
		path = partial
	}
	b, err := f.Read(ctx, path)
	if err != nil && p > 0 && os.IsNotExist(err) {
		b, err = f.Read(ctx, full)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLogRead, err)
	}
	return b, nil
}

func readLogEntry(ctx context.Context, f Fetcher, index, size uint64) ([]byte, error) {
	if index >= size {
		return nil, fmt.Errorf("%w: index %d, tree size %d", ErrIndexOutOfRange, index, size)
	}
	bundleIdx := index / layout.EntryBundleWidth
	b, err := client.GetEntryBundle(ctx, entryFetcher(f), bundleIdx, size)
	if err != nil {
		return nil, fmt.Errorf("%w: entry bundle %d: %w", ErrLogRead, bundleIdx, err)
	}
	want := uint64(layout.EntryBundleWidth)
	if p := layout.PartialTileSize(0, bundleIdx, size); p != 0 {
		want = uint64(p)
	}
	if uint64(len(b.Entries)) != want {
		return nil, fmt.Errorf("%w: entry bundle %d has %d entries, want %d", ErrLogEntryMismatch, bundleIdx, len(b.Entries), want)
	}
	return b.Entries[index%layout.EntryBundleWidth], nil
}
