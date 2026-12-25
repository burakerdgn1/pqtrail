//go:build !js

package evidence

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/client"
)

// WitnessedDir is the directory below a log that keeps cosigned checkpoints of
// it, one file per cosignature, named <size>-<unix time>-<key hash>. The
// log's own checkpoint file never carries a cosignature. The files are not
// trusted: every reader verifies the log's and the witness's signatures.
const WitnessedDir = "witnessed"

const maxWitnessedBytes = 64 << 10

var witnessedName = regexp.MustCompile(`^[0-9]{1,20}-[0-9]{1,20}-[0-9a-f]{16}$`)

// KeepWitnessed stores cp, a verified checkpoint of the log in logDir with
// exactly one cosignature. With one line per file, a reader needs to trust only
// that witness; a checkpoint with a line of an unknown key is rejected.
func KeepWitnessed(logDir string, cp *Checkpoint) (err error) {
	if cp == nil || len(cp.Witnesses) != 1 || cp.Witnesses[0].VKey == "" {
		return fmt.Errorf("%w: need a checkpoint with one cosignature", ErrNoWitness)
	}
	w := cp.Witnesses[0]
	dir := filepath.Join(logDir, WitnessedDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()
	_, werr := tmp.Write(cp.Raw)
	if err := errors.Join(werr, tmp.Chmod(0o644), tmp.Sync(), tmp.Close()); err != nil { // public evidence, like the tiles
		return err
	}
	key := sha256.Sum256([]byte(w.VKey))
	return os.Rename(tmp.Name(), filepath.Join(dir, fmt.Sprintf("%d-%d-%x", cp.Size, w.Time.Unix(), key[:8])))
}

// WitnessedCheckpoints returns the kept checkpoints of the log in logDir that a
// witness of v cosigned, by size and then by time. Files that do not verify are
// left out: without them a consumption is dated later. It does not check that the checkpoints are consistent with the log.
func WitnessedCheckpoints(logDir string, v *Verifier) ([]*Checkpoint, error) {
	dir := filepath.Join(logDir, WitnessedDir)
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLogRead, err)
	}
	var out []*Checkpoint
	for _, f := range files {
		if !f.Type().IsRegular() || !witnessedName.MatchString(f.Name()) {
			continue
		}
		raw, err := readAtMost(filepath.Join(dir, f.Name()), maxWitnessedBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrLogRead, err)
		}
		cp, err := ParseCheckpoint(raw, v)
		if err != nil || len(cp.Witnesses) == 0 {
			continue
		}
		out = append(out, cp)
	}
	slices.SortFunc(out, func(a, b *Checkpoint) int {
		return cmp.Or(cmp.Compare(a.Size, b.Size), a.EarliestTime().Compare(b.EarliestTime()))
	})
	return out, nil
}

// CheckConsistency proves from the tiles in logDir that old is an earlier state
// of the log at now, or the same one. Both are verified checkpoints.
func CheckConsistency(ctx context.Context, logDir string, old, now *Checkpoint) error {
	if old.Size > now.Size {
		return fmt.Errorf("%w: %d -> %d", ErrConsistencyProof, old.Size, now.Size)
	}
	var hashes [][]byte
	if old.Size != now.Size {
		pb, err := client.NewProofBuilder(ctx, now.Size, client.FileFetcher{Root: logDir}.ReadTile)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrLogRead, err)
		}
		if hashes, err = pb.ConsistencyProof(ctx, old.Size, now.Size); err != nil {
			return fmt.Errorf("%w: %w", ErrConsistencyProof, err)
		}
	}
	if err := proof.VerifyConsistency(rfc6962.DefaultHasher, old.Size, now.Size, hashes, old.Root, now.Root); err != nil {
		return fmt.Errorf("%w: %d -> %d: %w", ErrConsistencyProof, old.Size, now.Size, err)
	}
	return nil
}

// readAtMost reads limit+1 bytes at most; the parser rejects what is too long.
func readAtMost(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a file of the operator's log directory.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit+1))
}
