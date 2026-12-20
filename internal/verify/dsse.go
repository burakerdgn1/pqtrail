package verify

import (
	"crypto/ed25519"
	"crypto/mldsa"
	json "encoding/json/v2"
	"fmt"
	"strconv"
)

// PayloadType is the DSSE payload type of in-toto statements.
const PayloadType = "application/vnd.in-toto+json"

// MLDSAContext is the FIPS 204 context string used for ML-DSA-65 DSSE
// signatures. It is deliberately empty: PAE already provides domain
// separation ("DSSEv1" + payload type), and an empty context keeps the
// signatures verifiable by generic DSSE/ML-DSA tooling.
const MLDSAContext = ""

const (
	maxEnvelopeBytes = 4 << 20
	maxSignatures    = 8
)

// Envelope is a DSSE envelope. Payload and Sig are base64 (std) in JSON.
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     []byte      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is one DSSE signature.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   []byte `json:"sig"`
}

// PAE is the DSSE v1 pre-authentication encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body.
func PAE(payloadType string, payload []byte) []byte {
	b := make([]byte, 0, 32+len(payloadType)+len(payload))
	b = append(b, "DSSEv1 "...)
	b = strconv.AppendInt(b, int64(len(payloadType)), 10)
	b = append(b, ' ')
	b = append(b, payloadType...)
	b = append(b, ' ')
	b = strconv.AppendInt(b, int64(len(payload)), 10)
	b = append(b, ' ')
	b = append(b, payload...)
	return b
}

// Marshal returns the canonical encoding of the envelope: compact JSON of
// the struct. This is the exact byte string stored as a log entry.
func (e *Envelope) Marshal() ([]byte, error) {
	return json.Marshal(e, json.Deterministic(true))
}

// ParseEnvelope strictly parses a DSSE envelope (size limit, unknown and
// duplicate members rejected). It does not verify signatures.
func ParseEnvelope(data []byte) (*Envelope, error) {
	if len(data) > maxEnvelopeBytes {
		return nil, fmt.Errorf("%w: envelope is %d bytes", ErrTooLarge, len(data))
	}
	var e Envelope
	if err := json.Unmarshal(data, &e, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedEnvelope, err)
	}
	if err := e.validateShape(); err != nil {
		return nil, err
	}
	return &e, nil
}

func (e *Envelope) validateShape() error {
	if e.PayloadType == "" {
		return fmt.Errorf("%w: empty payloadType", ErrMalformedEnvelope)
	}
	if len(e.Payload) == 0 {
		return fmt.Errorf("%w: empty payload", ErrMalformedEnvelope)
	}
	if len(e.Signatures) == 0 {
		return fmt.Errorf("%w: no signatures", ErrMissingSignature)
	}
	if len(e.Signatures) > maxSignatures {
		return fmt.Errorf("%w: %d > %d", ErrTooManySignatures, len(e.Signatures), maxSignatures)
	}
	return nil
}

// VerifyEnvelope verifies the hybrid signature policy (ADR 0006) and returns
// the parsed statement:
//
//   - payloadType must be application/vnd.in-toto+json;
//   - exactly one signature with the Ed25519 key ID and exactly one with the
//     ML-DSA-65 key ID must be present and both must verify (AND);
//   - a second signature for either required key ID is an error
//     (ErrDuplicateSignature);
//   - signatures with other (unknown) key IDs are ignored, so that additional
//     signers can be added later without breaking old verifiers; they never
//     count towards the requirement.
func VerifyEnvelope(v *Verifier, e *Envelope) (*Statement, error) {
	if e == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrMalformedEnvelope)
	}
	if err := e.validateShape(); err != nil {
		return nil, err
	}
	if e.PayloadType != PayloadType {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedPayloadType, e.PayloadType)
	}
	var edSig, mlSig []byte
	var edSeen, mlSeen bool
	for _, s := range e.Signatures {
		switch s.KeyID {
		case v.edKeyID:
			if edSeen {
				return nil, fmt.Errorf("%w: %s", ErrDuplicateSignature, s.KeyID)
			}
			edSeen, edSig = true, s.Sig
		case v.mlKeyID:
			if mlSeen {
				return nil, fmt.Errorf("%w: %s", ErrDuplicateSignature, s.KeyID)
			}
			mlSeen, mlSig = true, s.Sig
		}
	}
	if !edSeen {
		return nil, fmt.Errorf("%w: Ed25519 (%s)", ErrMissingSignature, v.edKeyID)
	}
	if !mlSeen {
		return nil, fmt.Errorf("%w: ML-DSA-65 (%s)", ErrMissingSignature, v.mlKeyID)
	}
	msg := PAE(e.PayloadType, e.Payload)
	if len(edSig) != ed25519.SignatureSize || !ed25519.Verify(v.ed, msg, edSig) {
		return nil, fmt.Errorf("%w: Ed25519 (%s)", ErrBadSignature, v.edKeyID)
	}
	if len(mlSig) != mldsa.MLDSA65().SignatureSize() {
		return nil, fmt.Errorf("%w: ML-DSA-65 (%s): signature size %d", ErrBadSignature, v.mlKeyID, len(mlSig))
	}
	if err := mldsa.Verify(v.ml, msg, mlSig, &mldsa.Options{Context: MLDSAContext}); err != nil {
		return nil, fmt.Errorf("%w: ML-DSA-65 (%s)", ErrBadSignature, v.mlKeyID)
	}
	return ParseStatement(e.Payload)
}
