package trust

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"slices"

	json "encoding/json/v2"

	"pqtrail/internal/evidence"
)

const (
	algEd byte = 'e'
	algMl byte = 'm'
)

type sigKey struct {
	alg byte
	ed  ed25519.PublicKey
	ml  *mldsa.PublicKey
}

// Sign adds the signer's Ed25519 and ML-DSA-65 signatures to a canonical
// trust payload, or to a DSSE envelope of that same payload.
// Signing with a key ID that is already present returns ErrDuplicateKey.
func Sign(data []byte, s *Signer) ([]byte, error) {
	if s == nil || len(s.ed) != ed25519.PrivateKeySize || s.ml == nil {
		return nil, fmt.Errorf("%w: signer", ErrInvalidKey)
	}
	payload, sigs, err := openForSign(data)
	if err != nil {
		return nil, err
	}
	edID := evidence.KeyIDEd25519(s.Ed25519Public())
	mlID := evidence.KeyIDMLDSA65(s.MLDSAPublic())
	for _, sig := range sigs {
		if sig.KeyID == edID || sig.KeyID == mlID {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateKey, sig.KeyID)
		}
	}
	if len(sigs)+2 > maxSignatures {
		return nil, fmt.Errorf("%w: too many signatures", ErrMalformed)
	}
	msg := evidence.PAE(PayloadType, payload)
	edSig := ed25519.Sign(s.ed, msg)
	mlSig, err := s.ml.Sign(rand.Reader, msg, &mldsa.Options{Context: evidence.MLDSAContext})
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA-65 sign", ErrInvalidKey)
	}
	out := make([]evidence.Signature, 0, len(sigs)+2)
	for _, sig := range sigs {
		out = append(out, evidence.Signature{KeyID: sig.KeyID, Sig: bytes.Clone(sig.Sig)})
	}
	out = append(out,
		evidence.Signature{KeyID: edID, Sig: edSig},
		evidence.Signature{KeyID: mlID, Sig: mlSig},
	)
	slices.SortFunc(out, func(a, b evidence.Signature) int { return cmp.Compare(a.KeyID, b.KeyID) })
	env := &evidence.Envelope{PayloadType: PayloadType, Payload: payload, Signatures: out}
	raw, err := env.Marshal()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return raw, nil
}

func openForSign(data []byte) ([]byte, []evidence.Signature, error) {
	var env evidence.Envelope
	uerr := json.Unmarshal(data, &env, json.RejectUnknownMembers(true))
	if uerr == nil && env.PayloadType != "" {
		if env.PayloadType != PayloadType {
			return nil, nil, fmt.Errorf("%w: payload type", ErrMalformed)
		}
		if _, err := Parse(env.Payload); err != nil {
			return nil, nil, err
		}
		return bytes.Clone(env.Payload), env.Signatures, nil
	}
	if _, err := Parse(data); err != nil {
		return nil, nil, err
	}
	return bytes.Clone(data), nil, nil
}

// VerifyChain checks envelopes as versions 1, 2, 3, … against root.
// root is the out-of-band digest of version 1's exact payload bytes.
func VerifyChain(envelopes [][]byte, root string) error {
	if len(envelopes) == 0 {
		return fmt.Errorf("%w: empty chain", ErrMalformed)
	}
	if !digestRE.MatchString(root) {
		return fmt.Errorf("%w: root", ErrWrongRoot)
	}
	seen := make(map[int]struct{}, len(envelopes))
	var prev *Document
	var prevPayload []byte
	for _, raw := range envelopes {
		env, doc, err := openEnvelope(raw)
		if err != nil {
			return err
		}
		if _, ok := seen[doc.Version]; ok {
			return fmt.Errorf("%w: version %d", ErrForkedVersion, doc.Version)
		}
		if doc.Version != len(seen)+1 {
			return fmt.Errorf("%w: version %d", ErrSkippedVersion, doc.Version)
		}
		if err := verifyVersion(doc, prev, env); err != nil {
			return err
		}
		if doc.Version == 1 {
			if Digest(env.Payload) != root {
				return fmt.Errorf("%w: version 1", ErrWrongRoot)
			}
		} else if doc.PreviousDigest != Digest(prevPayload) {
			return fmt.Errorf("%w: previousDigest", ErrMalformed)
		}
		seen[doc.Version] = struct{}{}
		prev = doc
		prevPayload = env.Payload
	}
	return nil
}

func openEnvelope(raw []byte) (*evidence.Envelope, *Document, error) {
	if len(raw) == 0 || len(raw) > maxEnvelopeBytes {
		return nil, nil, fmt.Errorf("%w: envelope size", ErrMalformed)
	}
	var env evidence.Envelope
	if err := json.Unmarshal(raw, &env, json.RejectUnknownMembers(true)); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if env.PayloadType != PayloadType {
		return nil, nil, fmt.Errorf("%w: payload type", ErrMalformed)
	}
	if len(env.Signatures) > maxSignatures {
		return nil, nil, fmt.Errorf("%w: too many signatures", ErrMalformed)
	}
	doc, err := Parse(env.Payload)
	if err != nil {
		return nil, nil, err
	}
	return &env, doc, nil
}

func verifyVersion(cur, prev *Document, env *evidence.Envelope) error {
	msg := evidence.PAE(PayloadType, env.Payload)
	allowed := make(map[string]sigKey, len(cur.Approvers)*2)
	indexKeys(allowed, cur)
	if prev != nil {
		indexKeys(allowed, prev)
	}
	present := make(map[string]struct{}, len(env.Signatures))
	for _, sig := range env.Signatures {
		if len(sig.KeyID) == 0 || len(sig.KeyID) > maxKeyIDBytes {
			return fmt.Errorf("%w: key id", ErrUnknownSigner)
		}
		if _, dup := present[sig.KeyID]; dup {
			return fmt.Errorf("%w: %s", ErrDuplicateKey, sig.KeyID)
		}
		key, ok := allowed[sig.KeyID]
		if !ok {
			return fmt.Errorf("%w: %s", ErrUnknownSigner, sig.KeyID)
		}
		if len(sig.Sig) == 0 || len(sig.Sig) > maxSigBytes {
			return fmt.Errorf("%w: signature size", ErrBadSignature)
		}
		if err := verifySig(key, sig.Sig, msg); err != nil {
			return err
		}
		present[sig.KeyID] = struct{}{}
	}
	if prev == nil {
		for i := range cur.Approvers {
			if !signedBy(&cur.Approvers[i], present) {
				return fmt.Errorf("%w: %s", ErrMissingPossession, cur.Approvers[i].ID)
			}
		}
		return nil
	}
	n := 0
	for i := range prev.Approvers {
		if signedBy(&prev.Approvers[i], present) {
			n++
		}
	}
	if n < minPreviousSigners {
		return fmt.Errorf("%w: %d previous approvers", ErrSingleSigner, n)
	}
	prevEd := make(map[string]struct{}, len(prev.Approvers))
	prevMl := make(map[string]struct{}, len(prev.Approvers))
	for i := range prev.Approvers {
		prevEd[prev.Approvers[i].edID] = struct{}{}
		prevMl[prev.Approvers[i].mlID] = struct{}{}
	}
	for i := range cur.Approvers {
		a := &cur.Approvers[i]
		_, edKnown := prevEd[a.edID]
		_, mlKnown := prevMl[a.mlID]
		if edKnown && mlKnown {
			continue
		}
		if !signedBy(a, present) {
			return fmt.Errorf("%w: %s", ErrMissingSignature, a.ID)
		}
	}
	return nil
}

func indexKeys(dst map[string]sigKey, doc *Document) {
	for i := range doc.Approvers {
		a := &doc.Approvers[i]
		dst[a.edID] = sigKey{alg: algEd, ed: a.ed}
		dst[a.mlID] = sigKey{alg: algMl, ml: a.ml}
	}
}

func signedBy(a *Approver, present map[string]struct{}) bool {
	_, ed := present[a.edID]
	_, ml := present[a.mlID]
	return ed && ml
}

func verifySig(key sigKey, sig, msg []byte) error {
	switch key.alg {
	case algEd:
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(key.ed, msg, sig) {
			return fmt.Errorf("%w: ed25519", ErrBadSignature)
		}
	case algMl:
		if len(sig) != mldsa.MLDSA65().SignatureSize() {
			return fmt.Errorf("%w: mldsa65 length", ErrBadSignature)
		}
		if err := mldsa.Verify(key.ml, msg, sig, &mldsa.Options{Context: evidence.MLDSAContext}); err != nil {
			return fmt.Errorf("%w: mldsa65", ErrBadSignature)
		}
	default:
		return fmt.Errorf("%w: key", ErrUnknownSigner)
	}
	return nil
}
