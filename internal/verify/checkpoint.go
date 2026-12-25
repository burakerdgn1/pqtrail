package verify

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

const (
	maxCheckpointBytes = 64 << 10
	maxWitnessTime     = 1 << 36 // ~ year 4147; larger values are nonsense
)

// Checkpoint is a verified C2SP tlog-checkpoint.
type Checkpoint struct {
	Origin string
	Size   uint64
	Root   []byte // 32-byte RFC 6962 root hash
	Raw    []byte // full signed note
	// Witnesses lists the verified cosignatures by trusted witnesses.
	Witnesses []WitnessStamp
}

// WitnessStamp is one verified witness cosignature (C2SP cosignature/v1).
type WitnessStamp struct {
	Name string
	// VKey is the trusted key that verified the line, as the caller gave it.
	VKey string
	Time time.Time
}

// Time returns the newest trusted witness time, or the zero time if no
// trusted witness cosigned the checkpoint. It says how recent the checkpoint
// is; decisions are evaluated at DecisionTime, the earliest one.
func (c *Checkpoint) Time() time.Time {
	var t time.Time
	for _, w := range c.Witnesses {
		if w.Time.After(t) {
			t = w.Time
		}
	}
	return t
}

// witnessKey is a trusted witness with the vkey text it was configured by. The
// note key hash is only 32 bits, so the vkey is what identifies the witness.
type witnessKey struct {
	note.Verifier
	vkey string
}

// checkpointPolicy says which signature lines a checkpoint must and may carry.
type checkpointPolicy struct {
	log       note.Verifier   // Ed25519 log signature, required
	pq        note.Verifier   // ML-DSA-65 log signature; nil: not accepted
	requirePQ bool            // the ML-DSA-65 line is required
	witnesses []note.Verifier // trusted witnesses, each optional
	// ignoreUnknown skips lines of unknown keys instead of rejecting them.
	// Only the witness server sets it (C2SP tlog-witness requires it).
	ignoreUnknown bool
}

// ParseCheckpoint verifies a checkpoint of the current format: the Ed25519 and
// the ML-DSA-65 log signature are both required, cosignatures of the
// verifier's witnesses are accepted, and any other signature line is rejected.
// The body is parsed strictly (origin, decimal size, base64 32-byte root, no
// extension lines).
func ParseCheckpoint(raw []byte, v *Verifier) (*Checkpoint, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil verifier", ErrInvalidKey)
	}
	return parseCheckpoint(raw, checkpointPolicy{log: v.note, pq: v.pq, requirePQ: true, witnesses: v.witnesses})
}

// ParseCheckpointPolicy is parseCheckpoint for the log writer and its tests.
func ParseCheckpointPolicy(raw []byte, log, pq note.Verifier, requirePQ bool, witnesses []note.Verifier, ignoreUnknown bool) (*Checkpoint, error) {
	return parseCheckpoint(raw, checkpointPolicy{log: log, pq: pq, requirePQ: requirePQ, witnesses: witnesses, ignoreUnknown: ignoreUnknown})
}

// CanonicalSignatureLines is canonicalSignatureLines for the evidence tests.
func CanonicalSignatureLines(raw []byte) (int, error) { return canonicalSignatureLines(raw) }

// CheckpointUnverified is checkpointUnverified for the log writer.
func CheckpointUnverified(raw []byte) (uint64, []byte, error) { return checkpointUnverified(raw) }

// ParseSubmittedCheckpoint is ParseCheckpoint for a witness: both log
// signatures are required, lines of other keys are ignored.
func ParseSubmittedCheckpoint(raw []byte, v *Verifier) (*Checkpoint, error) {
	return parseCheckpoint(raw, checkpointPolicy{log: v.note, pq: v.pq, requirePQ: true, ignoreUnknown: true})
}

func parseCheckpoint(raw []byte, p checkpointPolicy) (*Checkpoint, error) {
	if len(raw) > maxCheckpointBytes {
		return nil, fmt.Errorf("%w: checkpoint is %d bytes", ErrTooLarge, len(raw))
	}
	lines, err := canonicalSignatureLines(raw)
	if err != nil {
		return nil, err
	}
	known := []note.Verifier{p.log}
	if p.pq != nil {
		known = append(known, p.pq)
	}
	known = append(known, p.witnesses...)
	n, err := note.Open(raw, note.VerifierList(known...))
	if err != nil {
		var unverified *note.UnverifiedNoteError
		var invalid *note.InvalidSignatureError
		switch {
		case errors.As(err, &unverified), errors.As(err, &invalid):
			return nil, fmt.Errorf("%w: %w", ErrCheckpointSignature, err)
		default:
			return nil, fmt.Errorf("%w: %w", ErrMalformedCheckpoint, err)
		}
	}
	signedBy := func(v note.Verifier) (note.Signature, bool) {
		for _, s := range n.Sigs {
			if s.Name == v.Name() && s.Hash == v.KeyHash() {
				return s, true
			}
		}
		return note.Signature{}, false
	}
	if _, ok := signedBy(p.log); !ok {
		return nil, fmt.Errorf("%w: no Ed25519 signature by %s", ErrCheckpointSignature, p.log.Name())
	}
	if p.requirePQ {
		if _, ok := signedBy(p.pq); !ok {
			return nil, fmt.Errorf("%w: no ML-DSA-65 signature by %s", ErrCheckpointSignature, p.log.Name())
		}
	}
	// note.Open silently skips unknown and repeated lines; a line that was not
	// verified could be replaced without notice.
	if !p.ignoreUnknown && lines != len(n.Sigs) {
		return nil, fmt.Errorf("%w: %d signature lines, %d verified (unknown or repeated signer)", ErrUnknownSignature, lines, len(n.Sigs))
	}
	origin, size, root, err := parseCheckpointBody(n.Text)
	if err != nil {
		return nil, err
	}
	if origin != p.log.Name() {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrCheckpointOrigin, origin, p.log.Name())
	}
	cp := &Checkpoint{Origin: origin, Size: size, Root: root, Raw: append([]byte(nil), raw...)}
	for _, w := range p.witnesses {
		s, ok := signedBy(w)
		if !ok {
			continue
		}
		t, err := fnote.CoSigV1Timestamp(s)
		if err != nil || t.Unix() <= 0 || t.Unix() >= maxWitnessTime {
			return nil, fmt.Errorf("%w: witness %s: unusable timestamp", ErrMalformedCheckpoint, w.Name())
		}
		stamp := WitnessStamp{Name: w.Name(), Time: t.UTC()}
		if k, ok := w.(witnessKey); ok {
			stamp.VKey = k.vkey
		}
		cp.Witnesses = append(cp.Witnesses, stamp)
	}
	return cp, nil
}

// parseCheckpointBody parses "<origin>\n<size>\n<base64 root>\n".
func parseCheckpointBody(text string) (string, uint64, []byte, error) {
	lines := strings.Split(text, "\n")
	if len(lines) != 4 || lines[3] != "" {
		return "", 0, nil, fmt.Errorf("%w: expected exactly 3 lines", ErrMalformedCheckpoint)
	}
	if lines[0] == "" {
		return "", 0, nil, fmt.Errorf("%w: empty origin", ErrMalformedCheckpoint)
	}
	if lines[1] == "" || (len(lines[1]) > 1 && lines[1][0] == '0') {
		return "", 0, nil, fmt.Errorf("%w: non-canonical size %q", ErrMalformedCheckpoint, lines[1])
	}
	size, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil {
		return "", 0, nil, fmt.Errorf("%w: size: %w", ErrMalformedCheckpoint, err)
	}
	root, err := base64Std.DecodeString(lines[2])
	if err != nil || len(root) != sha256.Size {
		return "", 0, nil, fmt.Errorf("%w: root hash must be base64 of 32 bytes", ErrMalformedCheckpoint)
	}
	return lines[0], size, root, nil
}

// checkpointUnverified extracts size from a note without checking the
// signature. Used only by the log writer on its own freshly read checkpoint.
func checkpointUnverified(raw []byte) (uint64, []byte, error) {
	i := bytes.Index(raw, []byte("\n\n"))
	if i < 0 {
		return 0, nil, fmt.Errorf("%w: no signature block", ErrMalformedCheckpoint)
	}
	_, size, root, err := parseCheckpointBody(string(raw[:i+1]))
	return size, root, err
}

// canonicalSignatureLines rejects signature lines whose base64 is not in
// canonical form. note.Open decodes leniently, so without this check the
// unused padding bits of a signature could be flipped while the signature
// still verifies (a malleable checkpoint; found by TestBundleSingleByteChanges).
// It returns the number of signature lines.
func canonicalSignatureLines(raw []byte) (int, error) {
	i := bytes.LastIndex(raw, []byte("\n\n"))
	if i < 0 {
		return 0, fmt.Errorf("%w: no signature block", ErrMalformedCheckpoint)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw[i+2:]), "\n"), "\n")
	for _, line := range lines {
		rest, ok := strings.CutPrefix(line, "\u2014 ")
		if !ok {
			return 0, fmt.Errorf("%w: malformed signature line", ErrMalformedCheckpoint)
		}
		sp := strings.LastIndexByte(rest, ' ')
		if sp < 0 {
			return 0, fmt.Errorf("%w: malformed signature line", ErrMalformedCheckpoint)
		}
		b64 := rest[sp+1:]
		dec, err := base64Std.DecodeString(b64)
		if err != nil || base64Std.EncodeToString(dec) != b64 {
			return 0, fmt.Errorf("%w: non-canonical base64 in signature line", ErrMalformedCheckpoint)
		}
	}
	return len(lines), nil
}
