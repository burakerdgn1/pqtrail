package evidence

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/note"
)

const base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// TestCheckpointRejectsNonCanonicalSignature covers every alternative spelling
// of a valid checkpoint signature. A note signature is 4+64 bytes, so its last
// base64 digit carries two unused bits: three other digits decode to the same
// bytes. TestBundleSingleByteChanges hits one of them only when the random
// signature happens to end in a suitable digit.
func TestCheckpointRejectsNonCanonicalSignature(t *testing.T) {
	skey, vkey, err := note.GenerateKey(rand.Reader, DefaultOrigin)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	nv, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := note.Sign(&note.Note{Text: DefaultOrigin + "\n3\n" + strings.Repeat("A", 43) + "=\n"}, ns)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseCheckpoint(signed, checkpointPolicy{log: nv}); err != nil {
		t.Fatalf("valid checkpoint rejected: %v", err)
	}
	if !bytes.HasSuffix(signed, []byte("=\n")) || bytes.HasSuffix(signed, []byte("==\n")) {
		t.Fatalf("signature line must end in exactly one padding character: %q", signed)
	}
	pos := len(signed) - 3 // last digit before "=\n"
	last := strings.IndexByte(base64Alphabet, signed[pos])
	if last < 0 || last&3 != 0 {
		t.Fatalf("signer produced non-canonical digit %q", signed[pos])
	}
	for bits := 1; bits <= 3; bits++ {
		mut := bytes.Clone(signed)
		mut[pos] = base64Alphabet[last|bits]
		// The premise: the note library itself accepts this spelling.
		if _, err := note.Open(mut, note.VerifierList(nv)); err != nil {
			t.Fatalf("note.Open now rejects padding bits %d itself: %v", bits, err)
		}
		if _, err := parseCheckpoint(mut, checkpointPolicy{log: nv}); !errors.Is(err, ErrMalformedCheckpoint) {
			t.Errorf("padding bits %d: got %v, want ErrMalformedCheckpoint", bits, err)
		}
	}
}

func TestCanonicalSignatureLinesMalformed(t *testing.T) {
	for name, raw := range map[string]string{
		"no signature block": "origin\n3\nAAAA\n",
		"empty block":        "origin\n\n",
		"no em dash":         "origin\n\n- name AAAA\n",
		"no signature":       "origin\n\n— name\n",
		"not base64":         "origin\n\n— name A*AA\n",
		"missing padding":    "origin\n\n— name AAA\n",
		"carriage return":    "origin\n\n— name AAAA\r\n",
	} {
		if _, err := canonicalSignatureLines([]byte(raw)); !errors.Is(err, ErrMalformedCheckpoint) {
			t.Errorf("%s: got %v, want ErrMalformedCheckpoint", name, err)
		}
	}
	if _, err := canonicalSignatureLines([]byte("origin\n\n— a AAAA\n— b AAA=\n")); err != nil {
		t.Errorf("canonical lines rejected: %v", err)
	}
}
