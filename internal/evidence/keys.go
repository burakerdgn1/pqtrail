package evidence

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/sumdb/note"

	"pqtrail/internal/verify"
)

var base64Std = base64.StdEncoding.Strict()

// DefaultOrigin is the default checkpoint origin (log name) used by GenerateKeys.
const DefaultOrigin = "pqtrail.local/log"

// Key file names inside a key directory.
const (
	Ed25519KeyFile    = "ed25519.key"
	Ed25519PubFile    = "ed25519.pub"
	MLDSA65KeyFile    = "mldsa65.key"
	MLDSA65PubFile    = "mldsa65.pub"
	CheckpointKeyFile = "checkpoint.key"
	CheckpointVKey    = "checkpoint.vkey"
)

// PEM block types used for the key files. Ed25519 uses the standard PKCS#8 /
// PKIX encodings; ML-DSA-65 stores the 32-byte FIPS 204 seed and the raw
// 1952-byte public key encoding.
const (
	pemPrivateKey   = "PRIVATE KEY"
	pemPublicKey    = "PUBLIC KEY"
	pemMLDSASeed    = "ML-DSA-65 PRIVATE KEY SEED"
	pemMLDSAPublic  = "ML-DSA-65 PUBLIC KEY"
	maxKeyFileBytes = 64 << 10
)

// Key ID prefixes.
const (
	ed25519KeyIDPrefix = "ed25519:"
	mldsa65KeyIDPrefix = "mldsa65:"
)

// Signer holds the private keys needed to produce evidence: the two DSSE
// keys (Ed25519 and ML-DSA-65) and the checkpoint note signer for the log.
// It never exposes the private key material.
type Signer struct {
	ed       ed25519.PrivateKey
	ml       *mldsa.PrivateKey
	note     note.Signer
	pqNote   note.Signer
	verifier *Verifier
}

// NoteSigner returns the checkpoint note signer used to open the log.
func (s *Signer) NoteSigner() note.Signer { return s.note }

// Verifier returns the public half of the signer.
func (s *Signer) Verifier() *Verifier { return s.verifier }

// KeyIDEd25519 computes "ed25519:" + hex(sha256(pub))[:32].
func KeyIDEd25519(pub ed25519.PublicKey) string {
	return keyID(ed25519KeyIDPrefix, pub)
}

// KeyIDMLDSA65 computes "mldsa65:" + hex(sha256(pub))[:32].
func KeyIDMLDSA65(pub *mldsa.PublicKey) string {
	return keyID(mldsa65KeyIDPrefix, pub.Bytes())
}

func keyID(prefix string, pub []byte) string {
	h := sha256.Sum256(pub)
	return prefix + hex.EncodeToString(h[:16])
}

// GenerateKeys creates dir (0700) and writes a fresh key set with the
// default origin. See GenerateKeysWithOrigin.
func GenerateKeys(dir string) error {
	return GenerateKeysWithOrigin(dir, DefaultOrigin)
}

// GenerateKeysWithOrigin creates dir (0700) and writes:
//
//	ed25519.key    (0600) PKCS#8 PEM
//	ed25519.pub    (0644) PKIX PEM
//	mldsa65.key    (0600) PEM, 32-byte seed
//	mldsa65.pub    (0644) PEM, raw public key
//	checkpoint.key (0600) sumdb/note signer key (Ed25519), name = origin
//	checkpoint.vkey(0644) sumdb/note verifier key
//
// It refuses to overwrite any existing key file (ErrKeysExist).
func GenerateKeysWithOrigin(dir, origin string) error {
	if origin == "" || strings.ContainsAny(origin, " \t\n+") {
		return fmt.Errorf("%w: %q", ErrInvalidOrigin, origin)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create key dir: %w", err)
	}
	all := []string{Ed25519KeyFile, Ed25519PubFile, MLDSA65KeyFile, MLDSA65PubFile, CheckpointKeyFile, CheckpointVKey}
	for _, name := range all {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return fmt.Errorf("%w: %s", ErrKeysExist, filepath.Join(dir, name))
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat key file: %w", err)
		}
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ed25519 key: %w", err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return fmt.Errorf("generate ML-DSA-65 key: %w", err)
	}
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidOrigin, err)
	}
	edPrivDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		return fmt.Errorf("marshal ed25519 key: %w", err)
	}
	edPubDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		return fmt.Errorf("marshal ed25519 public key: %w", err)
	}

	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{Ed25519KeyFile, pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: edPrivDER}), 0o600},
		{MLDSA65KeyFile, pem.EncodeToMemory(&pem.Block{Type: pemMLDSASeed, Bytes: ml.Bytes()}), 0o600},
		{CheckpointKeyFile, []byte(skey + "\n"), 0o600},
		{Ed25519PubFile, pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: edPubDER}), 0o644},
		{MLDSA65PubFile, pem.EncodeToMemory(&pem.Block{Type: pemMLDSAPublic, Bytes: ml.PublicKey().Bytes()}), 0o644},
		{CheckpointVKey, []byte(vkey + "\n"), 0o644},
	}
	for _, f := range files {
		if err := writeNewFile(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- path built from caller-chosen key dir.
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrKeysExist, path)
		}
		return fmt.Errorf("create %s: %w", path, err)
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync %s: %w", path, err)
	}
	return f.Close()
}

// readKeyFile reads a key file with a size limit. Private key files must not
// be accessible by group or others.
func readKeyFile(path string, private bool) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- path built from caller-chosen key dir.
	if err != nil {
		return nil, fmt.Errorf("open key file: %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat key file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidKey, path)
	}
	if private && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s has mode %04o", ErrInsecureKeyPermissions, path, st.Mode().Perm())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read key file: %w", err)
	}
	if len(data) > maxKeyFileBytes {
		return nil, fmt.Errorf("%w: key file %s", ErrTooLarge, path)
	}
	return data, nil
}

func decodePEM(data []byte, wantType, path string) ([]byte, error) {
	b, rest := pem.Decode(data)
	if b == nil || b.Type != wantType || len(strings.TrimSpace(string(rest))) != 0 || len(b.Headers) != 0 {
		return nil, fmt.Errorf("%w: %s: expected a single PEM block %q", ErrInvalidKey, path, wantType)
	}
	return b.Bytes, nil
}

// LoadSigner loads the private key set from dir. Private key files with
// permissions wider than 0600 are rejected (ErrInsecureKeyPermissions).
func LoadSigner(dir string) (*Signer, error) {
	p := filepath.Join(dir, Ed25519KeyFile)
	data, err := readKeyFile(p, true)
	if err != nil {
		return nil, err
	}
	der, err := decodePEM(data, pemPrivateKey, p)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidKey, p, err)
	}
	ed, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an Ed25519 key", ErrInvalidKey, p)
	}

	p = filepath.Join(dir, MLDSA65KeyFile)
	if data, err = readKeyFile(p, true); err != nil {
		return nil, err
	}
	seed, err := decodePEM(data, pemMLDSASeed, p)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidKey, p, err)
	}

	p = filepath.Join(dir, CheckpointKeyFile)
	if data, err = readKeyFile(p, true); err != nil {
		return nil, err
	}
	ns, err := note.NewSigner(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidKey, p, err)
	}
	nvKey, err := noteVerifierKeyFromSignerKey(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidKey, p, err)
	}
	v, err := verify.NewVerifier(ed.Public().(ed25519.PublicKey), ml.PublicKey(), nvKey)
	if err != nil {
		return nil, err
	}
	return &Signer{ed: ed, ml: ml, note: ns, pqNote: verify.NewPQCheckpointSigner(ml, ns.Name()), verifier: v}, nil
}

// noteVerifierKeyFromSignerKey derives the vkey string from a note signer key
// ("PRIVATE+KEY+<name>+<hash>+<base64(alg||seed)>").
func noteVerifierKeyFromSignerKey(skey string) (string, error) {
	parts := strings.SplitN(skey, "+", 5)
	if len(parts) != 5 || parts[0] != "PRIVATE" || parts[1] != "KEY" {
		return "", errors.New("malformed note signer key")
	}
	name := parts[2]
	key, err := base64Std.DecodeString(parts[4])
	if err != nil || len(key) != 1+ed25519.SeedSize || key[0] != 1 {
		return "", errors.New("unsupported note signer key (want Ed25519)")
	}
	pub := ed25519.NewKeyFromSeed(key[1:]).Public().(ed25519.PublicKey)
	return note.NewEd25519VerifierKey(name, pub)
}

// LoadVerifier loads only the public key files from dir.
func LoadVerifier(dir string) (*Verifier, error) {
	p := filepath.Join(dir, Ed25519PubFile)
	data, err := readKeyFile(p, false)
	if err != nil {
		return nil, err
	}
	der, err := decodePEM(data, pemPublicKey, p)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidKey, p, err)
	}
	ed, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: %s is not an Ed25519 key", ErrInvalidKey, p)
	}

	p = filepath.Join(dir, MLDSA65PubFile)
	if data, err = readKeyFile(p, false); err != nil {
		return nil, err
	}
	raw, err := decodePEM(data, pemMLDSAPublic, p)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidKey, p, err)
	}

	p = filepath.Join(dir, CheckpointVKey)
	if data, err = readKeyFile(p, false); err != nil {
		return nil, err
	}
	return verify.NewVerifier(ed, ml, strings.TrimSpace(string(data)))
}

// NewVerifier builds a Verifier from in-memory public keys.
func NewVerifier(ed ed25519.PublicKey, ml *mldsa.PublicKey, checkpointVKey string) (*Verifier, error) {
	return verify.NewVerifier(ed, ml, checkpointVKey)
}
