package evidence

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/transparency-dev/tessera/api/layout"
	"golang.org/x/mod/sumdb/note"
)

func rewriteBundle(t *testing.T, raw []byte, f func(b *Bundle)) []byte {
	t.Helper()
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	f(&b)
	out, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mustVerify(t *testing.T, e *testEnv, bundle []byte) *Verified {
	t.Helper()
	v, err := VerifyBundle(context.Background(), bundle, e.logDir, e.ver)
	if err != nil {
		t.Fatalf("VerifyBundle: %v", err)
	}
	return v
}

func wantErr(t *testing.T, err error, target error, substr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %v, got nil", target)
	}
	if !errors.Is(err, target) {
		t.Fatalf("got error %q, want %v", err, target)
	}
	if substr != "" && !strings.Contains(err.Error(), substr) {
		t.Fatalf("error %q does not mention %q", err, substr)
	}
}

func TestBundleRoundTrip(t *testing.T) {
	e := newTestEnv(t)
	r := e.run(t)
	v := mustVerify(t, e, r.bundle)
	if len(v.Entries) != 3 || v.Entries[0].Name != EntryCBOM || v.Entries[2].Name != EntryReport {
		t.Fatalf("entries %+v", v.Entries)
	}
	if v.CBOMDigest != DigestOf(r.artifacts[EntryCBOM]) || v.ResultDigest != DigestOf(r.artifacts[EntryEvaluation]) || v.ReportDigest != DigestOf(r.artifacts[EntryReport]) {
		t.Fatal("digests not reported")
	}
	for name, a := range r.artifacts {
		if !bytes.Equal(v.Artifacts[name], a) {
			t.Fatalf("artifact %s not returned", name)
		}
	}
	if v.Checkpoint.Size != 3 || v.LogCheckpoint.Size != 3 || v.Checkpoint.Origin != DefaultOrigin {
		t.Fatalf("checkpoints %+v %+v", v.Checkpoint, v.LogCheckpoint)
	}
	if v.Statements[EntryEvaluation].PredicateType != PredicateEvaluation {
		t.Fatal("statement map")
	}
	// Proof API agrees with the bundle.
	p, err := e.log.Proof(context.Background(), r.indices[EntryReport])
	if err != nil {
		t.Fatal(err)
	}
	if p.TreeSize != 3 || p.Index != 2 {
		t.Fatalf("proof %+v", p)
	}
	if _, err := e.log.Proof(context.Background(), 3); !errors.Is(err, ErrIndexOutOfRange) {
		t.Fatalf("Proof(3): %v", err)
	}

	// Without artifacts the bundle is still valid.
	noArt := rewriteBundle(t, r.bundle, func(b *Bundle) { b.Artifacts = nil })
	if v := mustVerify(t, e, noArt); len(v.Artifacts) != 0 {
		t.Fatal("artifacts appeared")
	}
}

func TestBundleSingleByteChanges(t *testing.T) {
	e := newTestEnv(t)
	r := e.run(t)
	ctx := context.Background()
	n := len(r.bundle)
	step := max(1, n/400)
	positions := 0
	idx := map[int]bool{}
	for i := 0; i < n; i += step {
		idx[i] = true
	}
	// Every byte of the checkpoint and around each log index / leaf hash.
	cpStart := bytes.Index(r.bundle, []byte(`"checkpoint":"`))
	cpEnd := cpStart + bytes.Index(r.bundle[cpStart+14:], []byte(`"`)) + 15
	for i := cpStart; i < cpEnd; i++ {
		idx[i] = true
	}
	for _, key := range []string{`"log_index":`, `"leaf_hash":`, `"name":`, `"version":`} {
		for off := 0; ; {
			j := bytes.Index(r.bundle[off:], []byte(key))
			if j < 0 {
				break
			}
			for k := off + j - 2; k < off+j+len(key)+4 && k < n; k++ {
				idx[max(k, 0)] = true
			}
			off += j + 1
		}
	}
	for i := range idx {
		for _, mask := range []byte{0x01, 0x20} {
			mut := bytes.Clone(r.bundle)
			mut[i] ^= mask
			if _, err := VerifyBundle(ctx, mut, e.logDir, e.ver); err == nil {
				t.Fatalf("byte %d (^%#x, %q -> %q) changed without detection", i, mask, r.bundle[i], mut[i])
			}
			positions++
		}
	}
	// Truncation and appended bytes.
	for _, mut := range [][]byte{r.bundle[:n-1], append(bytes.Clone(r.bundle), '\n'), append(bytes.Clone(r.bundle), ' ')} {
		if _, err := VerifyBundle(ctx, mut, e.logDir, e.ver); err == nil {
			t.Fatal("truncated/extended bundle accepted")
		}
	}
	t.Logf("checked %d mutations over %d bytes", positions, n)
}

func TestBundleNonCanonicalRejected(t *testing.T) {
	e := newTestEnv(t)
	r := e.run(t)
	v := jsontext.Value(bytes.Clone(r.bundle))
	if err := v.Indent(); err != nil {
		t.Fatal(err)
	}
	_, err := VerifyBundle(context.Background(), v, e.logDir, e.ver)
	wantErr(t, err, ErrNonCanonicalBundle, "")

	unknown := bytes.Replace(r.bundle, []byte(`{"version"`), []byte(`{"x":1,"version"`), 1)
	_, err = VerifyBundle(context.Background(), unknown, e.logDir, e.ver)
	wantErr(t, err, ErrMalformedBundle, "")
}

func TestBundleSignatureTampering(t *testing.T) {
	e := newTestEnv(t)
	r := e.run(t)
	ctx := context.Background()
	cases := []struct {
		name   string
		f      func(b *Bundle)
		want   error
		substr string
	}{
		{"removed ed25519", func(b *Bundle) { b.Entries[1].Envelope.Signatures = b.Entries[1].Envelope.Signatures[1:] }, ErrMissingSignature, "Ed25519"},
		{"removed ml-dsa", func(b *Bundle) { b.Entries[0].Envelope.Signatures = b.Entries[0].Envelope.Signatures[:1] }, ErrMissingSignature, "ML-DSA-65"},
		{"corrupted ml-dsa", func(b *Bundle) { b.Entries[2].Envelope.Signatures[1].Sig[7] ^= 0x04 }, ErrBadSignature, "ML-DSA-65"},
		{"corrupted ed25519", func(b *Bundle) { b.Entries[2].Envelope.Signatures[0].Sig[7] ^= 0x04 }, ErrBadSignature, "Ed25519"},
		{"unknown extra signature", func(b *Bundle) {
			b.Entries[0].Envelope.Signatures = append(b.Entries[0].Envelope.Signatures, Signature{KeyID: "x:1", Sig: []byte{1}})
		}, ErrLeafHashMismatch, ""}, // signatures OK, but no longer the logged envelope
		{"artifact changed", func(b *Bundle) { b.Artifacts[EntryReport] = append(b.Artifacts[EntryReport], ' ') }, ErrArtifactDigest, "report"},
		{"unknown artifact", func(b *Bundle) { delete(b.Artifacts, EntryReport); b.Artifacts["other"] = []byte("x") }, ErrMalformedBundle, "other"},
		{"entries reordered", func(b *Bundle) { b.Entries[0], b.Entries[1] = b.Entries[1], b.Entries[0] }, ErrMalformedBundle, ""},
		{"entry removed", func(b *Bundle) { b.Entries = b.Entries[:2] }, ErrMalformedBundle, ""},
		{"wrong name/predicate", func(b *Bundle) {
			b.Entries[0].Envelope, b.Entries[1].Envelope = b.Entries[1].Envelope, b.Entries[0].Envelope
		}, ErrUnexpectedPredicateType, ""},
		{"leaf hash changed", func(b *Bundle) { b.Entries[0].LeafHash[0] ^= 1 }, ErrLeafHashMismatch, ""},
		{"proof changed", func(b *Bundle) { b.Entries[0].InclusionProof[0][0] ^= 1 }, ErrInclusionProof, ""},
		{"index changed", func(b *Bundle) { b.Entries[0].LogIndex = 7 }, ErrIndexOutOfRange, ""},
		{"indices swapped", func(b *Bundle) { b.Entries[0].LogIndex, b.Entries[1].LogIndex = 1, 0 }, ErrInclusionProof, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			mut := rewriteBundle(t, r.bundle, c.f)
			_, err := VerifyBundle(ctx, mut, e.logDir, e.ver)
			wantErr(t, err, c.want, c.substr)
		})
	}
}

func TestBundleSwappedEnvelope(t *testing.T) {
	e := newTestEnv(t)
	r1 := e.run(t)
	r2 := e.run(t) // a second, independent run in the same log
	ctx := context.Background()

	// Bundle 1 still verifies after the log grew (consistency 3 -> 6).
	if v := mustVerify(t, e, r1.bundle); v.LogCheckpoint.Size != 6 || v.Checkpoint.Size != 3 {
		t.Fatalf("sizes %d/%d", v.Checkpoint.Size, v.LogCheckpoint.Size)
	}
	mustVerify(t, e, r2.bundle)

	var b2 Bundle
	if err := json.Unmarshal(r2.bundle, &b2); err != nil {
		t.Fatal(err)
	}

	// Envelope only: validly signed, but not the logged leaf.
	mut := rewriteBundle(t, r1.bundle, func(b *Bundle) { b.Entries[0].Envelope = b2.Entries[0].Envelope })
	_, err := VerifyBundle(ctx, mut, e.logDir, e.ver)
	wantErr(t, err, ErrLeafHashMismatch, `"cbom"`)

	// Whole entry (envelope, index, proof, leaf hash) from run 2.
	mut = rewriteBundle(t, r1.bundle, func(b *Bundle) { b.Entries[0] = b2.Entries[0] })
	_, err = VerifyBundle(ctx, mut, e.logDir, e.ver)
	wantErr(t, err, ErrIndexOutOfRange, "")

	// An attacker with log access rebuilds a fully valid-looking bundle mixing
	// run 2's CBOM with run 1's evaluation and report: only the subject chain
	// catches it.
	mixed, err := BuildBundle(ctx, e.log, []BundleInput{
		{Name: EntryCBOM, Envelope: r2.envs[EntryCBOM], LogIndex: r2.indices[EntryCBOM]},
		{Name: EntryEvaluation, Envelope: r1.envs[EntryEvaluation], LogIndex: r1.indices[EntryEvaluation]},
		{Name: EntryReport, Envelope: r1.envs[EntryReport], LogIndex: r1.indices[EntryReport]},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyBundle(ctx, mixed, e.logDir, e.ver)
	wantErr(t, err, ErrSubjectChain, "evaluation refers to CBOM")

	// BuildBundle refuses an envelope that is not at the given index.
	_, err = BuildBundle(ctx, e.log, []BundleInput{
		{Name: EntryCBOM, Envelope: r2.envs[EntryCBOM], LogIndex: r1.indices[EntryCBOM]},
		{Name: EntryEvaluation, Envelope: r1.envs[EntryEvaluation], LogIndex: r1.indices[EntryEvaluation]},
		{Name: EntryReport, Envelope: r1.envs[EntryReport], LogIndex: r1.indices[EntryReport]},
	}, nil)
	wantErr(t, err, ErrLogEntryMismatch, "")
}

func TestBundleArtifactSubjectMismatch(t *testing.T) {
	e := newTestEnv(t)
	r := e.run(t)
	// Replace the CBOM artifact by other bytes: its hash differs from the subject.
	mut := rewriteBundle(t, r.bundle, func(b *Bundle) { b.Artifacts[EntryCBOM] = []byte(`{}`) })
	_, err := VerifyBundle(context.Background(), mut, e.logDir, e.ver)
	wantErr(t, err, ErrArtifactDigest, "cbom")
}

func TestBundleWrongCheckpointKey(t *testing.T) {
	e := newTestEnv(t)
	r := e.run(t)
	ctx := context.Background()

	// Same DSSE keys, different checkpoint key with the same origin.
	_, vkey, err := note.GenerateKey(rand.Reader, DefaultOrigin)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := NewVerifier(e.ver.Ed25519Public(), e.ver.MLDSAPublic(), vkey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyBundle(ctx, r.bundle, e.logDir, wrong)
	wantErr(t, err, ErrCheckpointSignature, "bundle checkpoint")

	// Different origin.
	_, vkey, err = note.GenerateKey(rand.Reader, "other.example/log")
	if err != nil {
		t.Fatal(err)
	}
	wrong, err = NewVerifier(e.ver.Ed25519Public(), e.ver.MLDSAPublic(), vkey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyBundle(ctx, r.bundle, e.logDir, wrong)
	wantErr(t, err, ErrCheckpointSignature, "")

	// Wrong DSSE keys, right checkpoint key.
	_, other := testSigner(t)
	mixed, err := NewVerifier(other.Ed25519Public(), e.ver.MLDSAPublic(), e.ver.CheckpointVerifierKey())
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyBundle(ctx, r.bundle, e.logDir, mixed)
	wantErr(t, err, ErrMissingSignature, "")

	// The ML-DSA key also signs the checkpoint.
	mixed, err = NewVerifier(e.ver.Ed25519Public(), other.MLDSAPublic(), e.ver.CheckpointVerifierKey())
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyBundle(ctx, r.bundle, e.logDir, mixed)
	wantErr(t, err, ErrCheckpointSignature, "bundle checkpoint")
}

func TestBundleLogTampering(t *testing.T) {
	ctx := context.Background()
	type setup struct {
		e      *testEnv
		r      *testRun
		oldCP  []byte
		bundle []byte
	}
	mk := func(t *testing.T) setup {
		e := newTestEnv(t)
		r1 := e.run(t)
		oldCP, err := e.log.Checkpoint(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = r1
		r2 := e.run(t)
		e.closeLog(t)
		mustVerify(t, e, r2.bundle)
		return setup{e: e, r: r2, oldCP: oldCP, bundle: r2.bundle}
	}
	path := func(s setup, p string) string { return filepath.Join(s.e.logDir, p) }
	modify := func(t *testing.T, p string, f func([]byte) []byte) {
		t.Helper()
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, f(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Entries 3..5 of a size-6 log live in the partial entry bundle 000.p/6.
	entries := layout.EntriesPath(0, 6)
	tile := layout.TilePath(0, 0, 6)

	cases := []struct {
		name   string
		tamper func(t *testing.T, s setup)
		want   error
	}{
		{"entry byte flipped", func(t *testing.T, s setup) {
			modify(t, path(s, entries), func(b []byte) []byte { b[len(b)-10] ^= 1; return b })
		}, ErrLogEntryMismatch},
		{"entry bundle truncated", func(t *testing.T, s setup) {
			modify(t, path(s, entries), func(b []byte) []byte { return b[:len(b)-100] })
		}, ErrLogRead},
		{"entry bundle removed", func(t *testing.T, s setup) {
			if err := os.Remove(path(s, entries)); err != nil {
				t.Fatal(err)
			}
		}, ErrLogRead},
		{"leaf tile modified", func(t *testing.T, s setup) {
			modify(t, path(s, tile), func(b []byte) []byte { b[5*32] ^= 1; return b })
		}, ErrInclusionProof},
		{"earlier leaf tile hash modified", func(t *testing.T, s setup) {
			modify(t, path(s, tile), func(b []byte) []byte { b[0] ^= 1; return b })
		}, ErrInclusionProof},
		{"checkpoint rewound", func(t *testing.T, s setup) {
			if err := os.WriteFile(path(s, layout.CheckpointPath), s.oldCP, 0o600); err != nil {
				t.Fatal(err)
			}
		}, ErrLogRollback},
		{"checkpoint removed", func(t *testing.T, s setup) {
			if err := os.Remove(path(s, layout.CheckpointPath)); err != nil {
				t.Fatal(err)
			}
		}, ErrLogRead},
		{"checkpoint forged", func(t *testing.T, s setup) {
			skey, _, err := note.GenerateKey(rand.Reader, DefaultOrigin)
			if err != nil {
				t.Fatal(err)
			}
			ns, err := note.NewSigner(skey)
			if err != nil {
				t.Fatal(err)
			}
			text := string(s.oldCP[:bytes.Index(s.oldCP, []byte("\n\n"))+1])
			forged, err := note.Sign(&note.Note{Text: text}, ns)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path(s, layout.CheckpointPath), forged, 0o600); err != nil {
				t.Fatal(err)
			}
		}, ErrLogCheckpoint},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := mk(t)
			c.tamper(t, s)
			_, err := VerifyBundle(ctx, s.bundle, s.e.logDir, s.e.ver)
			wantErr(t, err, c.want, "")
		})
	}

	t.Run("consistency broken", func(t *testing.T) {
		t.Parallel()
		// Bundle from size 3; log grows to 6; then the left subtree hash
		// that the consistency proof needs is altered in the tile.
		e := newTestEnv(t)
		r1 := e.run(t)
		e.run(t)
		e.closeLog(t)
		mustVerify(t, e, r1.bundle)
		p := filepath.Join(e.logDir, layout.TilePath(0, 0, 6))
		modify(t, p, func(b []byte) []byte { b[3*32+1] ^= 1; return b })
		_, err := VerifyBundle(ctx, r1.bundle, e.logDir, e.ver)
		wantErr(t, err, ErrConsistencyProof, "")
	})

	t.Run("no log dir", func(t *testing.T) {
		t.Parallel()
		e := newTestEnv(t)
		r := e.run(t)
		_, err := VerifyBundle(ctx, r.bundle, "", e.ver)
		wantErr(t, err, ErrLogRead, "")
		_, err = VerifyBundle(ctx, r.bundle, filepath.Join(t.TempDir(), "empty"), e.ver)
		wantErr(t, err, ErrLogRead, "")
	})
}

func TestLogReopenAndClose(t *testing.T) {
	e := newTestEnv(t)
	r := e.run(t)
	e.closeLog(t)
	e.open(t)
	idx, err := e.log.Append(context.Background(), []byte("after reopen"))
	if err != nil {
		t.Fatal(err)
	}
	if idx != 3 {
		t.Fatalf("index %d after reopen, want 3", idx)
	}
	mustVerify(t, e, r.bundle)
	l := e.log
	e.closeLog(t)
	if _, err := l.Append(context.Background(), []byte("x")); !errors.Is(err, ErrLogClosed) {
		t.Fatalf("append after close: %v", err)
	}
}
