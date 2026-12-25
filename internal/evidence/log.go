//go:build !js

package evidence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
	"github.com/transparency-dev/tessera/storage/posix"
)

// Log timing. Tessera's POSIX driver enforces a 100ms minimum checkpoint
// interval; entries are sequenced one per batch so Append returns as soon
// as a checkpoint covering the entry has been published.
const (
	checkpointInterval = 100 * time.Millisecond
	awaitPollPeriod    = 10 * time.Millisecond
	batchMaxAge        = 5 * time.Millisecond
)

// Log is a local Tessera (C2SP tlog-tiles) log backed by the POSIX driver.
// Append is synchronous: it returns once the entry is integrated and a signed
// checkpoint committing to it has been written.
type Log struct {
	dir      string
	appender *tessera.Appender
	shutdown func(context.Context) error
	reader   tessera.LogReader
	awaiter  *tessera.PublicationAwaiter
	cancel   context.CancelFunc

	mu     sync.Mutex
	closed bool
}

// LogOption changes how OpenLog opens a log.
type LogOption func(*tessera.AppendOptions)

// WithDedup makes a second Append of the same bytes return the index of the
// first, also when the first gave up waiting or still waits. Recent entries are
// kept in memory: a reopened Log does not know them, see Contains.
func WithDedup() LogOption {
	return func(o *tessera.AppendOptions) { o.WithAntispam(tessera.DefaultAntispamInMemorySize, nil) }
}

// OpenLog opens (or creates) a log in dir whose checkpoints are signed by both
// checkpoint keys of s (Ed25519 and ML-DSA-65).
// The log's background goroutines are detached from ctx cancellation and
// stopped by Close.
func OpenLog(ctx context.Context, dir string, s *Signer, options ...LogOption) (*Log, error) {
	if s == nil {
		return nil, fmt.Errorf("%w: nil checkpoint signer", ErrInvalidKey)
	}
	bg, cancel := context.WithCancel(context.WithoutCancel(ctx))
	driver, err := posix.New(bg, posix.Config{Path: dir})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("open log: %w", err)
	}
	opts := tessera.NewAppendOptions().
		WithCheckpointSigner(s.note, s.pqNote).
		WithCheckpointInterval(checkpointInterval).
		WithCheckpointRepublishInterval(0).
		WithBatching(1, batchMaxAge).
		WithGarbageCollectionInterval(0)
	for _, apply := range options {
		apply(opts)
	}
	app, shutdown, reader, err := tessera.NewAppender(bg, driver, opts)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("open log: %w", err)
	}
	return &Log{
		dir:      dir,
		appender: app,
		shutdown: shutdown,
		reader:   reader,
		awaiter:  tessera.NewPublicationAwaiter(bg, reader.ReadCheckpoint, awaitPollPeriod),
		cancel:   cancel,
	}, nil
}

// Dir returns the log directory.
func (l *Log) Dir() string { return l.dir }

// Append adds data as a new log entry and waits for a checkpoint covering it.
func (l *Log) Append(ctx context.Context, data []byte) (uint64, error) {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return 0, ErrLogClosed
	}
	idx, _, err := l.awaiter.Await(ctx, l.appender.Add(ctx, tessera.NewEntry(data)))
	if err != nil {
		return 0, fmt.Errorf("append to log: %w", err)
	}
	return idx.Index, nil
}

// AppendEnvelope appends the canonical encoding of e.
func (l *Log) AppendEnvelope(ctx context.Context, e *Envelope) (uint64, error) {
	b, err := e.Marshal()
	if err != nil {
		return 0, err
	}
	return l.Append(ctx, b)
}

// Checkpoint returns the current signed checkpoint note.
func (l *Log) Checkpoint(ctx context.Context) ([]byte, error) {
	cp, err := l.reader.ReadCheckpoint(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: checkpoint: %w", ErrLogRead, err)
	}
	return cp, nil
}

// InclusionProof is an RFC 6962 inclusion proof against a signed checkpoint.
type InclusionProof struct {
	Index      uint64
	TreeSize   uint64
	LeafHash   []byte
	Hashes     [][]byte
	Checkpoint []byte
}

// Proof returns the inclusion proof of the entry at index against the log's
// current checkpoint.
func (l *Log) Proof(ctx context.Context, index uint64) (*InclusionProof, error) {
	cp, err := l.Checkpoint(ctx)
	if err != nil {
		return nil, err
	}
	return proofAt(ctx, client.FileFetcher{Root: l.dir}, index, cp)
}

// Close waits for pending entries to be published and stops the log.
func (l *Log) Close(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	err := l.shutdown(ctx)
	l.cancel()
	return err
}

// proofAt computes an inclusion proof for index from tiles at the size of cp.
func proofAt(ctx context.Context, f client.FileFetcher, index uint64, cp []byte) (*InclusionProof, error) {
	size, _, err := checkpointUnverified(cp)
	if err != nil {
		return nil, err
	}
	if index >= size {
		return nil, fmt.Errorf("%w: index %d, tree size %d", ErrIndexOutOfRange, index, size)
	}
	pb, err := client.NewProofBuilder(ctx, size, f.ReadTile)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLogRead, err)
	}
	hashes, err := pb.InclusionProof(ctx, index)
	if err != nil {
		return nil, fmt.Errorf("%w: inclusion proof: %w", ErrLogRead, err)
	}
	entry, err := readEntry(ctx, f, index, size)
	if err != nil {
		return nil, err
	}
	return &InclusionProof{
		Index:      index,
		TreeSize:   size,
		LeafHash:   rfc6962.DefaultHasher.HashLeaf(entry),
		Hashes:     hashes,
		Checkpoint: cp,
	}, nil
}

// readEntry reads the raw entry at index from the entry bundle tiles of a
// tree of the given size.
func readEntry(ctx context.Context, f client.FileFetcher, index, size uint64) ([]byte, error) {
	if index >= size {
		return nil, fmt.Errorf("%w: index %d, tree size %d", ErrIndexOutOfRange, index, size)
	}
	entries, err := readBundle(ctx, f, index/layout.EntryBundleWidth, size)
	if err != nil {
		return nil, err
	}
	return entries[index%layout.EntryBundleWidth], nil
}

// readBundle returns every entry of one bundle of a log of the given size.
func readBundle(ctx context.Context, f client.FileFetcher, bundleIdx, size uint64) ([][]byte, error) {
	b, err := client.GetEntryBundle(ctx, f.ReadEntryBundle, bundleIdx, size)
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
	return b.Entries, nil
}

// maxFindEntries bounds a linear search of a local log. A larger tree is
// refused rather than read without a limit.
const maxFindEntries = 100000

// Contains reports whether entry is integrated in this log. It waits for a
// checkpoint that covers every integrated entry: one whose append gave up, or
// whose process ended, before the checkpoint is not absent.
// ok is false when the entry is absent. A non-nil error means the log could
// not be read or ctx ended first; the caller must not treat that as absence.
func (l *Log) Contains(ctx context.Context, entry []byte) (uint64, bool, error) {
	if l == nil || len(entry) == 0 {
		return 0, false, fmt.Errorf("%w: entry lookup", ErrMalformedBundle)
	}
	size, err := l.publishedSize(ctx)
	if err != nil {
		return 0, false, err
	}
	return findIntegrated(ctx, l.dir, size, entry)
}

// publishedSize returns the size of a checkpoint that covers every entry
// integrated when it was called.
func (l *Log) publishedSize(ctx context.Context) (uint64, error) {
	integrated, err := l.reader.IntegratedSize(ctx)
	if err != nil {
		return 0, fmt.Errorf("%w: integrated size: %w", ErrLogRead, err)
	}
	for {
		cp, err := l.Checkpoint(ctx)
		if err != nil {
			return 0, err
		}
		size, _, err := checkpointUnverified(cp)
		if err != nil {
			return 0, err
		}
		if size >= integrated {
			return size, nil
		}
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("%w: checkpoint covers %d of %d entries: %w", ErrLogRead, size, integrated, ctx.Err())
		case <-time.After(awaitPollPeriod):
		}
	}
}

// FindEntry returns the index of entry in a log of the given checkpoint
// size. entry is the canonical envelope bytes. The entry must already be
// integrated at that size.
func FindEntry(ctx context.Context, logDir string, size uint64, entry []byte) (uint64, error) {
	index, ok, err := findIntegrated(ctx, logDir, size, entry)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("%w: entry is not in the log", ErrLogEntryMismatch)
	}
	return index, nil
}

// HasEntry reports whether entry is at index in a log of the given checkpoint
// size. It does not check the log's hashes.
func HasEntry(ctx context.Context, logDir string, index, size uint64, entry []byte) (bool, error) {
	if logDir == "" || len(entry) == 0 {
		return false, fmt.Errorf("%w: entry lookup", ErrMalformedBundle)
	}
	if index >= size {
		return false, nil
	}
	got, err := readEntry(ctx, client.FileFetcher{Root: logDir}, index, size)
	if err != nil {
		return false, err
	}
	return bytes.Equal(got, entry), nil
}

func findIntegrated(ctx context.Context, logDir string, size uint64, entry []byte) (uint64, bool, error) {
	if logDir == "" || len(entry) == 0 {
		return 0, false, fmt.Errorf("%w: entry lookup", ErrMalformedBundle)
	}
	if size > maxFindEntries {
		return 0, false, fmt.Errorf("%w: log has %d entries", ErrTooLarge, size)
	}
	f := client.FileFetcher{Root: logDir}
	for bundleIdx := uint64(0); bundleIdx*layout.EntryBundleWidth < size; bundleIdx++ {
		if err := ctx.Err(); err != nil {
			return 0, false, fmt.Errorf("%w: entry lookup: %w", ErrLogRead, err)
		}
		entries, err := readBundle(ctx, f, bundleIdx, size)
		if err != nil {
			return 0, false, err
		}
		for i, got := range entries {
			if bytes.Equal(got, entry) {
				return bundleIdx*layout.EntryBundleWidth + uint64(i), true, nil // #nosec G115 -- i is below the bundle width.
			}
		}
	}
	return 0, false, nil
}

var errNilLog = errors.New("evidence: nil log")
