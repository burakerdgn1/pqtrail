// Package witness is a C2SP tlog-witness: it cosigns a log checkpoint, with a
// timestamp, only if it is consistent with what it cosigned before (ADR 0010).
package witness

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

// Key file names inside a witness directory.
const (
	KeyFile  = "witness.key"  // (0600) sumdb/note Ed25519 signer key
	VKeyFile = "witness.vkey" // (0644) cosignature/v1 verifier key (type 0x04)
)

const maxKeyBytes = 4 << 10

// ErrInvalidKey reports unusable witness key material.
var ErrInvalidKey = errors.New("witness: invalid key")

// GenerateKeys writes a new witness key pair into dir without overwriting.
func GenerateKeys(dir, name string) error {
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	cvkey, err := fnote.VKeyToCosignatureV1(vkey)
	if err != nil {
		return fmt.Errorf("%w: name %q: %w", ErrInvalidKey, name, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range []struct {
		name, data string
		mode       os.FileMode
	}{{KeyFile, skey, 0o600}, {VKeyFile, cvkey, 0o644}} {
		w, err := os.OpenFile(filepath.Join(dir, f.name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode) // #nosec G304 -- operator-chosen directory.
		if err != nil {
			return err
		}
		_, err = w.WriteString(f.data + "\n")
		if cerr := w.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Key signs cosignatures. formats/note has a signer too, but it reads the wall
// clock itself; the witness needs the time it has checked against its state.
type Key struct {
	name string
	hash uint32
	priv ed25519.PrivateKey
}

// Name returns the witness name.
func (k *Key) Name() string { return k.name }

// LoadKey loads witness.key from dir; group or other permissions are rejected.
func LoadKey(dir string) (*Key, error) {
	p := filepath.Join(dir, KeyFile)
	st, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || st.Size() > maxKeyBytes {
		return nil, fmt.Errorf("%w: %s must be a small regular file with mode 0600", ErrInvalidKey, p)
	}
	data, err := os.ReadFile(p) // #nosec G304 -- operator-chosen directory.
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return parseKey(strings.TrimSpace(string(data)))
}

func parseKey(skey string) (*Key, error) {
	ns, err := note.NewSigner(skey) // validates the encoding and the key hash
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	parts := strings.SplitN(skey, "+", 5)
	raw, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil || len(raw) != 1+ed25519.SeedSize || raw[0] != 1 {
		return nil, fmt.Errorf("%w: not an Ed25519 key", ErrInvalidKey)
	}
	priv := ed25519.NewKeyFromSeed(raw[1:])
	h := sha256.New()
	h.Write([]byte(ns.Name() + "\n\x04"))
	h.Write(priv[ed25519.SeedSize:])
	return &Key{name: ns.Name(), hash: binary.BigEndian.Uint32(h.Sum(nil)), priv: priv}, nil
}

// line returns the signature line of the cosignature of text at time t.
func (k *Key) line(text string, t time.Time) []byte {
	ts := uint64(t.Unix()) // #nosec G115 -- Server rejects times before 1970.
	msg := fmt.Sprintf("cosignature/v1\ntime %d\n%s", ts, text)
	sig := binary.BigEndian.AppendUint32(nil, k.hash)
	sig = binary.BigEndian.AppendUint64(sig, ts)
	sig = append(sig, ed25519.Sign(k.priv, []byte(msg))...)
	return []byte("\u2014 " + k.name + " " + base64.StdEncoding.EncodeToString(sig) + "\n")
}
