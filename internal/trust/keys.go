package trust

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"pqtrail/internal/evidence"
)

// PEM block types. They match evidence: Ed25519 is PKCS#8 / PKIX, and
// ML-DSA-65 stores the 32-byte seed and the raw public key.
const (
	pemPrivateKey  = "PRIVATE KEY"
	pemPublicKey   = "PUBLIC KEY"
	pemMLDSASeed   = "ML-DSA-65 PRIVATE KEY SEED"
	pemMLDSAPublic = "ML-DSA-65 PUBLIC KEY"

	maxKeyFileBytes = 64 << 10
)

// Signer holds one approver's Ed25519 and ML-DSA-65 private keys.
// It never exposes private key material.
type Signer struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

// Ed25519Public returns a copy of the Ed25519 public key.
func (s *Signer) Ed25519Public() ed25519.PublicKey {
	if s == nil || len(s.ed) != ed25519.PrivateKeySize {
		return nil
	}
	pub := s.ed.Public().(ed25519.PublicKey)
	return append(ed25519.PublicKey(nil), pub...)
}

// MLDSAPublic returns the ML-DSA-65 public key.
func (s *Signer) MLDSAPublic() *mldsa.PublicKey {
	if s == nil || s.ml == nil {
		return nil
	}
	return s.ml.PublicKey()
}

// Ed25519KeyID returns evidence.KeyIDEd25519 of this signer.
func (s *Signer) Ed25519KeyID() string {
	return evidence.KeyIDEd25519(s.Ed25519Public())
}

// MLDSAKeyID returns evidence.KeyIDMLDSA65 of this signer.
func (s *Signer) MLDSAKeyID() string {
	return evidence.KeyIDMLDSA65(s.MLDSAPublic())
}

// Approver returns the public approver record for this signer.
// The public key fields are standard base64.
func (s *Signer) Approver(id, issuer, subject, maxSeverity string) Approver {
	return Approver{
		ID:          id,
		OIDC:        OIDC{Issuer: issuer, Subject: subject},
		MaxSeverity: maxSeverity,
		Ed25519:     base64.StdEncoding.EncodeToString(s.Ed25519Public()),
		MLDSA65:     base64.StdEncoding.EncodeToString(s.MLDSAPublic().Bytes()),
	}
}

// GenerateApproverKeys creates dir (0700) and writes a fresh approver key set.
// It refuses to overwrite any of the four key files (ErrKeysExist).
func GenerateApproverKeys(dir string) error {
	names := []string{
		evidence.Ed25519KeyFile,
		evidence.Ed25519PubFile,
		evidence.MLDSA65KeyFile,
		evidence.MLDSA65PubFile,
	}
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return fmt.Errorf("%w: %s", ErrKeysExist, filepath.Join(dir, name))
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat key file: %w", err)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create key dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a key directory must be owner-only and traversable (0700).
		return fmt.Errorf("chmod key dir: %w", err)
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate ed25519 key: %w", err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return fmt.Errorf("generate ML-DSA-65 key: %w", err)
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
		{evidence.Ed25519KeyFile, pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: edPrivDER}), 0o600},
		{evidence.MLDSA65KeyFile, pem.EncodeToMemory(&pem.Block{Type: pemMLDSASeed, Bytes: ml.Bytes()}), 0o600},
		{evidence.Ed25519PubFile, pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: edPubDER}), 0o644},
		{evidence.MLDSA65PubFile, pem.EncodeToMemory(&pem.Block{Type: pemMLDSAPublic, Bytes: ml.PublicKey().Bytes()}), 0o644},
	}
	for _, f := range files {
		if err := writeNewFile(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) // #nosec G304 -- path is inside the caller-chosen key directory.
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

func readKeyFile(path string, private bool) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- path is inside the caller-chosen key directory.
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
		return nil, fmt.Errorf("%w: key file %s", ErrInvalidKey, path)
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

// LoadSigner loads the approver private keys from dir.
// Private key files readable by group or others are rejected.
func LoadSigner(dir string) (*Signer, error) {
	p := filepath.Join(dir, evidence.Ed25519KeyFile)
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

	p = filepath.Join(dir, evidence.MLDSA65KeyFile)
	data, err = readKeyFile(p, true)
	if err != nil {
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
	return &Signer{ed: ed, ml: ml}, nil
}

// PublicApprover reads ed25519.pub and mldsa65.pub from dir and returns the
// approver record those keys belong to. It does not open private key files.
func PublicApprover(dir, id, issuer, subject, maxSeverity string) (Approver, error) {
	edPath := filepath.Join(dir, evidence.Ed25519PubFile)
	edPEM, err := readKeyFile(edPath, false)
	if err != nil {
		return Approver{}, err
	}
	edDER, err := decodePEM(edPEM, pemPublicKey, edPath)
	if err != nil {
		return Approver{}, err
	}
	pub, err := x509.ParsePKIXPublicKey(edDER)
	if err != nil {
		return Approver{}, fmt.Errorf("%w: %s: %w", ErrInvalidKey, edPath, err)
	}
	ed, ok := pub.(ed25519.PublicKey)
	if !ok || len(ed) != ed25519.PublicKeySize {
		return Approver{}, fmt.Errorf("%w: %s is not an Ed25519 public key", ErrInvalidKey, edPath)
	}

	mlPath := filepath.Join(dir, evidence.MLDSA65PubFile)
	mlPEM, err := readKeyFile(mlPath, false)
	if err != nil {
		return Approver{}, err
	}
	raw, err := decodePEM(mlPEM, pemMLDSAPublic, mlPath)
	if err != nil {
		return Approver{}, err
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return Approver{}, fmt.Errorf("%w: %s: %w", ErrInvalidKey, mlPath, err)
	}
	return Approver{
		ID:          id,
		OIDC:        OIDC{Issuer: issuer, Subject: subject},
		MaxSeverity: maxSeverity,
		Ed25519:     base64.StdEncoding.EncodeToString(ed),
		MLDSA65:     base64.StdEncoding.EncodeToString(ml.Bytes()),
	}, nil
}
