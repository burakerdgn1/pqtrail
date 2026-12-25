package verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
)

// ErrRevokedInLog reports a revocation that is in the log but not in the
// bundle. The text is shown to the auditor as a check code.
var ErrRevokedInLog = errors.New("revoked in log")

// Errors about consumptions in the log, whether in the bundle or not. The texts
// are shown to the auditor as check codes.
var (
	ErrConsumedBeforeApproval = errors.New("consumed before approval")
	ErrMultipleConsumptions   = errors.New("multiple consumptions")
)

// Warnings of a verifier that has no log to search.
const (
	WarnRevocationNotChecked  = "revocation not checked: no log"
	WarnConsumptionNotChecked = "consumption history not checked: no log"
)

// LoggedDecision is a log entry about the request RequestDigest names. Its
// signature is not checked.
type LoggedDecision struct {
	Index         uint64
	RequestDigest string
	// UseID is what a consumption states, "" without one.
	UseID    string
	Envelope *Envelope
}

// LoggedRevocations reads every log entry below the bundle checkpoint's size
// and returns the revocation envelopes that name a request in v and are not in
// the bundle. It does not check who signed them: a caller must not take an
// envelope for harmless because its signature is bad.
func LoggedRevocations(ctx context.Context, f Fetcher, v *Verified) ([]*Envelope, error) {
	found, err := loggedDecisions(ctx, f, v, PredicateRevocation)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	packaged := map[string]struct{}{}
	for _, d := range v.Decisions {
		canon, err := d.Envelope.Marshal()
		if err != nil {
			return nil, err
		}
		packaged[string(canon)] = struct{}{}
	}
	var out []*Envelope
	for _, d := range found {
		canon, err := d.Envelope.Marshal()
		if err != nil {
			return nil, err
		}
		if _, ok := packaged[string(canon)]; !ok {
			out = append(out, d.Envelope)
		}
	}
	return out, nil
}

// LoggedConsumptions reads every log entry below the bundle checkpoint's size
// and returns the consumptions that name a request in v, in log order. Unlike
// LoggedRevocations it includes those of the bundle: how many there are, and
// where the first one stands, is the question. The same warning about
// signatures applies.
func LoggedConsumptions(ctx context.Context, f Fetcher, v *Verified) ([]LoggedDecision, error) {
	return loggedDecisions(ctx, f, v, PredicateConsumption)
}

func loggedDecisions(ctx context.Context, f Fetcher, v *Verified, predicateType string) ([]LoggedDecision, error) {
	if v == nil || v.Checkpoint == nil {
		return nil, fmt.Errorf("%w: no bundle checkpoint", ErrLogRead)
	}
	if f == nil {
		return nil, fmt.Errorf("%w: no log fetcher", ErrLogRead)
	}
	requests := map[string]struct{}{}
	for _, d := range v.Decisions {
		if d.Statement == nil || d.Envelope == nil {
			return nil, fmt.Errorf("%w: decision without a statement", ErrMalformedBundle)
		}
		if d.Statement.PredicateType == PredicateApprovalRequest {
			requests[DigestOf(d.Envelope.Payload)] = struct{}{}
		}
	}
	if len(requests) == 0 {
		return nil, nil
	}
	if v.Checkpoint.Size == 0 {
		return nil, fmt.Errorf("%w: log size 0", ErrIndexOutOfRange)
	}
	return decisionsBelow(ctx, f, v.Checkpoint, requests, predicateType)
}

// RevocationsOf returns every logged revocation of one request below cp's
// size. It is LoggedRevocations for a caller without a bundle: cp must come
// from a verified checkpoint of the log that f reads, and the same warning
// about signatures applies.
func RevocationsOf(ctx context.Context, f Fetcher, cp *Checkpoint, requestDigest string) ([]*Envelope, error) {
	if cp == nil {
		return nil, fmt.Errorf("%w: no checkpoint", ErrLogRead)
	}
	if f == nil {
		return nil, fmt.Errorf("%w: no log fetcher", ErrLogRead)
	}
	found, err := decisionsBelow(ctx, f, cp, map[string]struct{}{requestDigest: {}}, PredicateRevocation)
	if err != nil {
		return nil, err
	}
	var out []*Envelope
	for _, d := range found {
		out = append(out, d.Envelope)
	}
	return out, nil
}

// decisionsBelow reads every log entry below cp's size and returns the
// statements of predicateType about requests, in log order. The entries come from an untrusted directory, so
// they are hashed again and must produce cp's root; a changed entry is an error.
func decisionsBelow(ctx context.Context, f Fetcher, cp *Checkpoint, requests map[string]struct{}, predicateType string) ([]LoggedDecision, error) {
	size := cp.Size
	if size > maxLoggedScan {
		return nil, fmt.Errorf("%w: log size %d", ErrIndexOutOfRange, size)
	}
	if size == 0 {
		if !bytes.Equal(cp.Root, rfc6962.DefaultHasher.EmptyRoot()) {
			return nil, fmt.Errorf("%w: an empty log has another root", ErrLogEntryMismatch)
		}
		return nil, nil
	}
	ranges := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
	tree := ranges.NewEmptyRange(0)
	var out []LoggedDecision
	for bundleIdx := uint64(0); bundleIdx*layout.EntryBundleWidth < size; bundleIdx++ {
		b, err := client.GetEntryBundle(ctx, entryFetcher(f), bundleIdx, size)
		if err != nil {
			return nil, fmt.Errorf("%w: entry bundle %d: %w", ErrLogRead, bundleIdx, err)
		}
		// A full tile may stand in for a partial one; only entries below size count.
		want := min(size-bundleIdx*layout.EntryBundleWidth, layout.EntryBundleWidth)
		if uint64(len(b.Entries)) < want {
			return nil, fmt.Errorf("%w: entry bundle %d has %d entries, want %d", ErrLogEntryMismatch, bundleIdx, len(b.Entries), want)
		}
		for i, entry := range b.Entries[:want] {
			if err := tree.Append(leafHash(entry), nil); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrLogEntryMismatch, err)
			}
			if d, ok := decisionAbout(entry, requests, predicateType); ok {
				d.Index = bundleIdx*layout.EntryBundleWidth + uint64(i) // #nosec G115 -- i is below the bundle width.
				out = append(out, d)
			}
		}
	}
	root, err := tree.GetRootHash(nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLogEntryMismatch, err)
	}
	if !bytes.Equal(root, cp.Root) {
		return nil, fmt.Errorf("%w: the %d log entries do not hash to the checkpoint root", ErrLogEntryMismatch, size)
	}
	return out, nil
}

// decisionAbout reads entry as a statement of predicateType about one of the
// requests, and returns false for every other log entry.
func decisionAbout(entry []byte, requests map[string]struct{}, predicateType string) (LoggedDecision, bool) {
	env, err := ParseEnvelope(entry)
	if err != nil {
		return LoggedDecision{}, false
	}
	st, err := parseDecisionEntry(env)
	if err != nil || st.PredicateType != predicateType {
		return LoggedDecision{}, false
	}
	var p struct {
		RequestDigest string `json:"requestDigest"`
	}
	if err := st.DecodePredicate(&p); err != nil {
		return LoggedDecision{}, false
	}
	if _, ok := requests[p.RequestDigest]; !ok {
		return LoggedDecision{}, false
	}
	return LoggedDecision{RequestDigest: p.RequestDigest, UseID: useIDOf(st), Envelope: env}, true
}
