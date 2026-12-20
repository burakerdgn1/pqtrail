package trust

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"

	"pqtrail/internal/evidence"
)

// SignDSSE signs payload as a DSSE envelope of payloadType using this
// approver's Ed25519 and ML-DSA-65 keys.
//
// Trust documents must keep using Sign. This method rejects an empty payload
// type and PayloadType so a trust document cannot be signed with the in-toto
// signature shape by mistake. Signatures are Ed25519 then ML-DSA-65 and are
// not sorted. The envelope holds a copy of payload.
func (s *Signer) SignDSSE(payloadType string, payload []byte) (*evidence.Envelope, error) {
	if s == nil || len(s.ed) != ed25519.PrivateKeySize || s.ml == nil {
		return nil, fmt.Errorf("%w: signer", ErrInvalidKey)
	}
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrMalformed)
	}
	if len(payload) > 1<<20 {
		return nil, fmt.Errorf("%w: payload is %d bytes", ErrMalformed, len(payload))
	}
	if payloadType == "" || payloadType == PayloadType {
		return nil, fmt.Errorf("%w: payload type", ErrMalformed)
	}
	msg := evidence.PAE(payloadType, payload)
	edSig := ed25519.Sign(s.ed, msg)
	mlSig, err := s.ml.Sign(rand.Reader, msg, &mldsa.Options{Context: evidence.MLDSAContext})
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA-65 sign", ErrInvalidKey)
	}
	return &evidence.Envelope{
		PayloadType: payloadType,
		Payload:     append([]byte(nil), payload...),
		Signatures: []evidence.Signature{
			{KeyID: evidence.KeyIDEd25519(s.Ed25519Public()), Sig: edSig},
			{KeyID: evidence.KeyIDMLDSA65(s.MLDSAPublic()), Sig: mlSig},
		},
	}, nil
}
