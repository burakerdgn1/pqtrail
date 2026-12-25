package verify

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"

	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
)

const (
	pemPublicKey   = "PUBLIC KEY"
	pemMLDSAPublic = "ML-DSA-65 PUBLIC KEY"

	ed25519KeyIDPrefix = "ed25519:"
	mldsa65KeyIDPrefix = "mldsa65:"
)

// Verifier holds only public keys: it is what verification trusts.
type Verifier struct {
	ed         ed25519.PublicKey
	ml         *mldsa.PublicKey
	note       note.Verifier
	vkey       string
	edKeyID    string
	mlKeyID    string
	originName string

	pq          note.Verifier
	witnesses   []note.Verifier
	allowLegacy bool
}

// Ed25519KeyID returns the key ID of the Ed25519 DSSE key.
func (v *Verifier) Ed25519KeyID() string { return v.edKeyID }

// MLDSA65KeyID returns the key ID of the ML-DSA-65 DSSE key.
func (v *Verifier) MLDSA65KeyID() string { return v.mlKeyID }

// Origin returns the checkpoint origin (log name) the verifier accepts.
func (v *Verifier) Origin() string { return v.originName }

// CheckpointVerifierKey returns the note verifier key string (checkpoint.vkey).
func (v *Verifier) CheckpointVerifierKey() string { return v.vkey }

// NoteVerifier returns the checkpoint note verifier.
func (v *Verifier) NoteVerifier() note.Verifier { return v.note }

// Ed25519Public returns the trusted Ed25519 public key.
func (v *Verifier) Ed25519Public() ed25519.PublicKey {
	if v == nil {
		return nil
	}
	return v.ed
}

// MLDSAPublic returns the trusted ML-DSA-65 public key.
func (v *Verifier) MLDSAPublic() *mldsa.PublicKey {
	if v == nil {
		return nil
	}
	return v.ml
}

// AllowsLegacy reports whether v0.1 bundles are accepted.
func (v *Verifier) AllowsLegacy() bool { return v != nil && v.allowLegacy }

// WitnessCount is the number of trusted witness keys.
func (v *Verifier) WitnessCount() int {
	if v == nil {
		return 0
	}
	return len(v.witnesses)
}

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

// NewVerifier builds a Verifier from in-memory public keys.
func NewVerifier(ed ed25519.PublicKey, ml *mldsa.PublicKey, checkpointVKey string) (*Verifier, error) {
	if len(ed) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: Ed25519 public key size %d", ErrInvalidKey, len(ed))
	}
	if ml == nil || ml.Parameters() != mldsa.MLDSA65() {
		return nil, fmt.Errorf("%w: ML-DSA public key is not ML-DSA-65", ErrInvalidKey)
	}
	nv, err := note.NewVerifier(checkpointVKey)
	if err != nil {
		return nil, fmt.Errorf("%w: checkpoint verifier key: %w", ErrInvalidKey, err)
	}
	return &Verifier{
		ed:         ed,
		ml:         ml,
		note:       nv,
		vkey:       checkpointVKey,
		edKeyID:    KeyIDEd25519(ed),
		mlKeyID:    KeyIDMLDSA65(ml),
		originName: nv.Name(),
		pq:         newPQNoteVerifier(ml, nv.Name()),
	}, nil
}

// VerifierFromPEM builds a verifier from PEM texts and a note verifier key.
// These bytes are the caller's trusted keys. Package bytes are never read here.
func VerifierFromPEM(edPEM, mlPEM, checkpointVKey string) (*Verifier, error) {
	der, err := decodePEM([]byte(edPEM), pemPublicKey)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: ed25519: %w", ErrInvalidKey, err)
	}
	ed, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: ed25519 PEM is not an Ed25519 key", ErrInvalidKey)
	}
	raw, err := decodePEM([]byte(mlPEM), pemMLDSAPublic)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: mldsa65: %w", ErrInvalidKey, err)
	}
	return NewVerifier(ed, ml, strings.TrimSpace(checkpointVKey))
}

func decodePEM(data []byte, wantType string) ([]byte, error) {
	b, rest := pem.Decode(data)
	if b == nil || b.Type != wantType || len(strings.TrimSpace(string(rest))) != 0 || len(b.Headers) != 0 {
		return nil, fmt.Errorf("%w: expected a single PEM block %q", ErrInvalidKey, wantType)
	}
	return b.Bytes, nil
}

// WithWitness returns a copy of v that also trusts the witness with the given
// vkey (signature type 0x04). A verifier with a witness requires a trusted
// cosignature on the bundle checkpoint. The key must not be one of the log's.
func (v *Verifier) WithWitness(vkey string) (*Verifier, error) {
	if v == nil {
		return nil, fmt.Errorf("%w: nil verifier", ErrInvalidKey)
	}
	pub, err := witnessPublicKey(vkey)
	if err != nil {
		return nil, err
	}
	logKey, err := vkeyPublicKey(v.vkey, 1)
	if err != nil {
		return nil, err
	}
	if pub.Equal(v.ed) || pub.Equal(logKey) {
		return nil, ErrWitnessNotIndependent
	}
	w, err := fnote.NewVerifierForCosignatureV1(vkey)
	if err != nil {
		return nil, fmt.Errorf("%w: witness key: %w", ErrInvalidKey, err)
	}
	for _, have := range v.witnesses {
		if have.Name() == w.Name() && have.KeyHash() == w.KeyHash() {
			return v, nil
		}
	}
	c := *v
	c.witnesses = append(append([]note.Verifier(nil), v.witnesses...), witnessKey{Verifier: w, vkey: vkey})
	return &c, nil
}

// AllowLegacy returns a copy of v that also verifies v0.1 bundles, whose
// checkpoint has no post-quantum signature.
func (v *Verifier) AllowLegacy() *Verifier {
	if v == nil {
		return nil
	}
	c := *v
	c.allowLegacy = true
	return &c
}

func witnessPublicKey(vkey string) (ed25519.PublicKey, error) {
	return vkeyPublicKey(vkey, 4)
}

func vkeyPublicKey(vkey string, sigType byte) (ed25519.PublicKey, error) {
	parts := strings.SplitN(vkey, "+", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: malformed verifier key", ErrInvalidKey)
	}
	key, err := base64Std.DecodeString(parts[2])
	if err != nil || len(key) != 1+ed25519.PublicKeySize || key[0] != sigType {
		return nil, fmt.Errorf("%w: verifier key is not of signature type 0x%02x", ErrInvalidKey, sigType)
	}
	return ed25519.PublicKey(key[1:]), nil
}
