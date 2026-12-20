package verify

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"

	"golang.org/x/mod/sumdb/note"
)

// The ML-DSA-65 checkpoint signature. C2SP signed-note assigns no type byte to
// it, so it uses the reserved byte 0xff followed by an identifier (ADR 0010).
const (
	pqNoteType    = "\xffpqtrail/ml-dsa-65/v1"
	pqNoteContext = "pqtrail/checkpoint/v1"
)

func pqNoteKeyHash(name string, pub *mldsa.PublicKey) uint32 {
	h := sha256.New()
	h.Write([]byte(name + "\n" + pqNoteType))
	h.Write(pub.Bytes())
	return binary.BigEndian.Uint32(h.Sum(nil))
}

type pqNoteVerifier struct {
	name string
	pub  *mldsa.PublicKey
}

func newPQNoteVerifier(pub *mldsa.PublicKey, name string) note.Verifier {
	return pqNoteVerifier{name: name, pub: pub}
}

func (v pqNoteVerifier) Name() string    { return v.name }
func (v pqNoteVerifier) KeyHash() uint32 { return pqNoteKeyHash(v.name, v.pub) }
func (v pqNoteVerifier) Verify(msg, sig []byte) bool {
	return mldsa.Verify(v.pub, msg, sig, &mldsa.Options{Context: pqNoteContext}) == nil
}

type pqNoteSigner struct {
	name string
	key  *mldsa.PrivateKey
}

// NewPQCheckpointSigner returns the ML-DSA-65 note signer used to open a log.
func NewPQCheckpointSigner(k *mldsa.PrivateKey, name string) note.Signer {
	return pqNoteSigner{name: name, key: k}
}

func (s pqNoteSigner) Name() string    { return s.name }
func (s pqNoteSigner) KeyHash() uint32 { return pqNoteKeyHash(s.name, s.key.PublicKey()) }
func (s pqNoteSigner) Sign(msg []byte) ([]byte, error) {
	return s.key.Sign(nil, msg, &mldsa.Options{Context: pqNoteContext})
}
