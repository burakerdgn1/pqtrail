package evidence

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
)

// Sign marshals the statement and signs it with both Ed25519 and ML-DSA-65.
func Sign(s *Signer, st *Statement) (*Envelope, error) {
	payload, err := st.Marshal()
	if err != nil {
		return nil, err
	}
	return SignPayload(s, PayloadType, payload)
}

// SignPayload produces a DSSE envelope over an arbitrary payload with both keys.
func SignPayload(s *Signer, payloadType string, payload []byte) (*Envelope, error) {
	if s == nil || s.verifier == nil {
		return nil, fmt.Errorf("%w: nil signer", ErrInvalidKey)
	}
	msg := PAE(payloadType, payload)
	edSig := ed25519.Sign(s.ed, msg)
	mlSig, err := s.ml.Sign(rand.Reader, msg, &mldsa.Options{Context: MLDSAContext})
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-65 sign: %w", err)
	}
	return &Envelope{
		PayloadType: payloadType,
		Payload:     append([]byte(nil), payload...),
		Signatures: []Signature{
			{KeyID: s.verifier.Ed25519KeyID(), Sig: edSig},
			{KeyID: s.verifier.MLDSA65KeyID(), Sig: mlSig},
		},
	}, nil
}
