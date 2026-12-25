package evidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	fnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/tessera/client"
)

// fixedWitness cosigns everything at one time. It keeps no state.
type fixedWitness struct {
	name string
	vkey string
	priv ed25519.PrivateKey
	at   time.Time
}

func newFixedWitness(t *testing.T, name string, at time.Time) *fixedWitness {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := append([]byte{4}, pub...)
	h := sha256.Sum256(append([]byte(name+"\n"), key...))
	vkey := fmt.Sprintf("%s+%08x+%s", name, binary.BigEndian.Uint32(h[:4]), base64.StdEncoding.EncodeToString(key))
	if _, err := fnote.NewVerifierForCosignatureV1(vkey); err != nil {
		t.Fatal(err)
	}
	return &fixedWitness{name: name, vkey: vkey, priv: priv, at: at}
}

func (w *fixedWitness) Cosign(_ context.Context, checkpoint []byte, _ uint64, _ ProofFunc) ([]byte, error) {
	text := checkpoint[:bytes.Index(checkpoint, []byte("\n\n"))+1]
	ts := uint64(w.at.Unix())
	h := sha256.Sum256(append([]byte(w.name+"\n\x04"), w.priv.Public().(ed25519.PublicKey)...))
	sig := binary.BigEndian.AppendUint64(slices.Clone(h[:4]), ts)
	sig = append(sig, ed25519.Sign(w.priv, fmt.Appendf(nil, "cosignature/v1\ntime %d\n%s", ts, text))...)
	return []byte("\u2014 " + w.name + " " + base64.StdEncoding.EncodeToString(sig) + "\n"), nil
}

// stamp cosigns the log as it is now.
func (w *fixedWitness) stamp(t *testing.T, l *Log, v *Verifier, at time.Time) *Checkpoint {
	t.Helper()
	w.at = at
	v, err := v.WithWitness(w.vkey)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := WitnessCheckpointPolicy(t.Context(), l, v, 1, []string{w.vkey}, WitnessAttempt{VKey: w.vkey, Cosigner: w})
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

func appendRandom(t *testing.T, l *Log, s *Signer) *Envelope {
	t.Helper()
	env := newSignedDecision(t, s, PredicateApprovalRequest+"/"+string(randomArtifact(t, "filler")))
	if _, err := l.AppendEnvelope(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	return env
}

func TestEntryCheckpoint(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 3, d, 12, 0, 0, 0, time.UTC) }
	e := newTestEnv(t)
	approver, _ := testSigner(t)
	w := newFixedWitness(t, "witness.example/w1", day(1))
	ver, err := e.ver.WithWitness(w.vkey)
	if err != nil {
		t.Fatal(err)
	}

	filler := appendRandom(t, e.log, approver)
	before := w.stamp(t, e.log, e.ver, day(2)) // does not hold the consumption
	built := buildDecisions(t, e, approver, []string{PredicateApprovalRequest, PredicateApproval, PredicateConsumption}, realDigest(t))
	const cons = 2
	older := w.stamp(t, e.log, e.ver, day(5))
	unsigned, err := e.log.Checkpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	other := newFixedWitness(t, "witness.example/w2", day(5))
	foreign := other.stamp(t, e.log, e.ver, day(5))
	appendRandom(t, e.log, approver)

	build := func(at int, cp []byte) ([]byte, error) {
		decisions := slices.Clone(built.decisions)
		decisions[at].Checkpoint = cp
		w.at = day(15)
		return BuildDecisionBundle(t.Context(), e.log, built.inputs, built.arts, decisions, [][]byte{[]byte("trust")}, w)
	}
	mustBuild := func(at int, cp []byte) []byte {
		t.Helper()
		raw, err := build(at, cp)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	good := mustBuild(cons, older.Raw)

	v, err := VerifyBundle(t.Context(), good, e.logDir, ver)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.Decisions[cons].WitnessedAt; !got.Equal(day(5)) {
		t.Errorf("consumption witnessed at %s, want %s", got, day(5))
	}
	if got := v.Decisions[0].WitnessedAt; !got.Equal(day(15)) {
		t.Errorf("request witnessed at %s, want %s", got, day(15))
	}
	if got := v.ConsumptionTimes(); len(got) != 1 || !got[0].Equal(day(5)) {
		t.Errorf("consumption times %v", got)
	}

	// A checkpoint that claims a later time than the bundle does not move the
	// consumption forward.
	late := w.stamp(t, e.log, e.ver, day(20))
	if v, err = VerifyBundle(t.Context(), mustBuild(cons, late.Raw), e.logDir, ver); err != nil {
		t.Fatal(err)
	}
	if got := v.Decisions[cons].WitnessedAt; !got.Equal(day(15)) {
		t.Errorf("consumption witnessed at %s, want %s", got, day(15))
	}

	if _, err := build(cons, before.Raw); err == nil {
		t.Error("built a bundle with a checkpoint that does not hold the entry")
	}

	// The log owner shows the witness another log with the same consumption.
	fork, err := OpenLog(t.Context(), filepath.Join(t.TempDir(), "fork"), e.signer)
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []*Envelope{filler, built.decisions[0].Envelope, built.decisions[1].Envelope, built.decisions[2].Envelope} {
		if _, err := fork.AppendEnvelope(t.Context(), env); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		appendRandom(t, fork, approver)
	}
	split := w.stamp(t, fork, e.ver, day(4))
	splitProof := entryProof(t, fork, built.decisions[cons].LogIndex, split)
	if err := fork.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	appendRandom(t, e.log, approver)
	newer := w.stamp(t, e.log, e.ver, day(16))

	head := w.stamp(t, e.log, e.ver, day(17))
	for name, tc := range map[string]struct {
		old, now *Checkpoint
		want     error
	}{
		"earlier state":        {older, head, nil},
		"same state":           {newer, head, nil},
		"later state":          {head, older, ErrConsistencyProof},
		"other log":            {split, head, ErrConsistencyProof},
		"other log, same size": {&Checkpoint{Size: head.Size, Root: split.Root}, head, ErrConsistencyProof},
	} {
		if err := CheckConsistency(t.Context(), e.logDir, tc.old, tc.now); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}

	edit := func(f func(c *EntryCheckpoint)) []byte {
		return rewriteBundle(t, good, func(b *Bundle) { f(&b.EntryCheckpoints[0]) })
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		want error
		text string
	}{
		{"not a consumption", mustBuild(1, older.Raw), ErrMalformedBundle, "not for a consumption"},
		{"no cosignature", mustBuild(cons, unsigned), ErrNoWitness, "decision-2"},
		{"unknown witness", mustBuild(cons, foreign.Raw), ErrUnknownSignature, "decision-2"},
		{"chain entry", edit(func(c *EntryCheckpoint) { c.Name = EntryReport }), ErrMalformedBundle, "names no further decision entry"},
		{"missing entry", edit(func(c *EntryCheckpoint) { c.Name = "decision-3" }), ErrMalformedBundle, "names no further decision entry"},
		{"empty checkpoint", edit(func(c *EntryCheckpoint) { c.Checkpoint = "" }), ErrMalformedBundle, "is empty"},
		{"changed proof", edit(func(c *EntryCheckpoint) { c.InclusionProof[0][0] ^= 1 }), ErrInclusionProof, "decision-2"},
		{"short hash", edit(func(c *EntryCheckpoint) { c.InclusionProof[0] = c.InclusionProof[0][1:] }), ErrMalformedBundle, "32 bytes"},
		{"long proof", edit(func(c *EntryCheckpoint) { c.InclusionProof = slices.Repeat(c.InclusionProof[:1], 65) }), ErrMalformedBundle, "too long"},
		{"changed size", edit(func(c *EntryCheckpoint) {
			c.Checkpoint = string(bytes.Replace(older.Raw, []byte("\n7\n"), []byte("\n6\n"), 1))
		}), ErrCheckpointSignature, "decision-2"},
		{"before the consumption", edit(func(c *EntryCheckpoint) { c.Checkpoint = string(before.Raw) }), ErrIndexOutOfRange, "decision-2"},
		{"newer than the bundle", edit(func(c *EntryCheckpoint) { c.Checkpoint = string(newer.Raw) }), ErrMalformedBundle, "the bundle checkpoint"},
		{"split view", edit(func(c *EntryCheckpoint) {
			c.Checkpoint, c.InclusionProof = string(split.Raw), splitProof
		}), ErrConsistencyProof, "7 ->"},
		{"two for one entry", rewriteBundle(t, good, func(b *Bundle) {
			b.EntryCheckpoints = append(b.EntryCheckpoints, b.EntryCheckpoints[0])
		}), ErrMalformedBundle, "names no further decision entry"},
		{"bundle without decisions", rewriteBundle(t, e.run(t).bundle, func(b *Bundle) {
			b.EntryCheckpoints = []EntryCheckpoint{{Name: EntryReport, Checkpoint: string(older.Raw)}}
		}), ErrMalformedBundle, "names no further decision entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyBundle(t.Context(), tc.raw, e.logDir, ver)
			wantErr(t, err, tc.want, tc.text)
		})
	}
}

func entryProof(t *testing.T, l *Log, index uint64, cp *Checkpoint) [][]byte {
	t.Helper()
	p, err := proofAt(t.Context(), client.FileFetcher{Root: l.Dir()}, index, cp.Raw)
	if err != nil {
		t.Fatal(err)
	}
	return p.Hashes
}

func TestWitnessedCheckpoints(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 3, d, 12, 0, 0, 0, time.UTC) }
	e := newTestEnv(t)
	approver, _ := testSigner(t)
	w := newFixedWitness(t, "witness.example/w1", day(1))
	other := newFixedWitness(t, "witness.example/w2", day(1))
	ver, err := e.ver.WithWitness(w.vkey)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := WitnessedCheckpoints(e.logDir, ver); err != nil || got != nil {
		t.Fatalf("log without kept checkpoints: %v %v", got, err)
	}
	keep := func(cp *Checkpoint) {
		t.Helper()
		if err := KeepWitnessed(e.logDir, cp); err != nil {
			t.Fatal(err)
		}
	}
	appendRandom(t, e.log, approver)
	keep(w.stamp(t, e.log, e.ver, day(9)))
	keep(w.stamp(t, e.log, e.ver, day(3)))
	keep(other.stamp(t, e.log, e.ver, day(1)))
	for range 10 { // size 11 sorts after size 1 by number, and not by name
		appendRandom(t, e.log, approver)
	}
	keep(w.stamp(t, e.log, e.ver, day(2)))

	dir := filepath.Join(e.logDir, WitnessedDir)
	unsigned, err := e.log.Checkpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"11-1-00000000000000aa": unsigned,
		"11-2-00000000000000aa": []byte("garbage"),
		"11-3-00000000000000aa": bytes.Repeat([]byte("x"), 1<<20),
		".tmp-1":                w.stamp(t, e.log, e.ver, day(1)).Raw,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := WitnessedCheckpoints(e.logDir, ver)
	if err != nil {
		t.Fatal(err)
	}
	var have []string
	for _, cp := range got {
		have = append(have, fmt.Sprintf("%d@%d", cp.Size, cp.Time().Day()))
	}
	if want := []string{"1@3", "1@9", "11@2"}; !slices.Equal(have, want) {
		t.Errorf("kept %v, want %v", have, want)
	}

	plain, err := ParseCheckpoint(unsigned, e.ver)
	if err != nil {
		t.Fatal(err)
	}
	wantErr(t, KeepWitnessed(e.logDir, plain), ErrNoWitness, "one cosignature")
	wantErr(t, KeepWitnessed(e.logDir, nil), ErrNoWitness, "one cosignature")
}
