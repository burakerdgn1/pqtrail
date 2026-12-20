package verify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"time"

	json "encoding/json/v2"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
)

// Check names. These strings are part of the verifier JSON contract.
const (
	CheckEd25519          = "ed25519"
	CheckMLDSA65          = "ml-dsa-65"
	CheckMerkleInclusion  = "merkle-inclusion"
	CheckCheckpoint       = "checkpoint"
	CheckWitnessTime      = "witness-time"
	CheckTrustChain       = "trust-chain"
	CheckDecisionValidity = "decision-validity"
)

// Check results. Unchecked means the verifier did not run that check.
const (
	CheckPassed    = "passed"
	CheckFailed    = "failed"
	CheckUnchecked = "unchecked"
)

// Check is one named verification step.
type Check struct {
	Name   string `json:"name"`
	Result string `json:"result"`
	KeyID  string `json:"keyId"`
	Code   string `json:"code"`
}

// InclusionPath is the Merkle inclusion proof carried by one bundle entry.
type InclusionPath struct {
	Entry          string   `json:"entry"`
	LeafIndex      uint64   `json:"leafIndex"`
	TreeSize       uint64   `json:"treeSize"`
	LeafHash       string   `json:"leafHash"`
	Siblings       []string `json:"siblings"`
	ComputedRoot   string   `json:"computedRoot"`
	CheckpointRoot string   `json:"checkpointRoot"`
}

// WitnessView is one trusted witness time written into the JSON result.
type WitnessView struct {
	Name string `json:"name"`
	Time string `json:"time"`
}

func checkOrder() []string {
	return []string{
		CheckEd25519, CheckMLDSA65, CheckMerkleInclusion, CheckCheckpoint,
		CheckWitnessTime, CheckTrustChain, CheckDecisionValidity,
	}
}

func blankChecks() []Check {
	names := checkOrder()
	out := make([]Check, len(names))
	for i, name := range names {
		out[i] = Check{Name: name, Result: CheckUnchecked}
	}
	return out
}

func setCheck(checks []Check, name, result, keyID, code string) {
	for i := range checks {
		if checks[i].Name == name {
			checks[i].Result = result
			checks[i].KeyID = keyID
			checks[i].Code = code
			return
		}
	}
}

// SetCheck updates one named check. WASM and the CLI use it for trust-chain
// and decision-validity, which this package cannot finish on its own.
func SetCheck(checks []Check, name, result, keyID, code string) []Check {
	if checks == nil {
		checks = blankChecks()
	}
	setCheck(checks, name, result, keyID, code)
	return checks
}

type inspected struct {
	verified  *Verified
	checks    []Check
	inclusion []InclusionPath
	witnesses []WitnessView
	err       error
}

func inspectJSON(input []byte) inspected {
	out := inspected{checks: blankChecks()}
	if len(input) == 0 || len(input) > maxInputBytes {
		out.err = fmt.Errorf("%w: input size", ErrTooLarge)
		return out
	}
	var in verifyInput
	if err := json.Unmarshal(input, &in, json.RejectUnknownMembers(true)); err != nil {
		out.err = fmt.Errorf("%w: %w", ErrMalformedBundle, err)
		return out
	}
	if in.TrustRoot != "" && !digestRE.MatchString(in.TrustRoot) {
		out.err = fmt.Errorf("%w: trustRoot", ErrMalformedBundle)
		return out
	}
	pkg, err := ParsePackage([]byte(in.Package))
	if err != nil {
		out.err = err
		return out
	}
	b, err := ParseBundle([]byte(pkg.Bundle))
	if err != nil {
		out.err = err
		return out
	}
	if err := matchPackageSide(pkg, b); err != nil {
		out.err = err
		return out
	}
	fillTrustRootCheck(out.checks, b, in.TrustRoot)
	if err := checkTrustRoot(b.Version, in.TrustRoot, pkg.Trust); err != nil {
		out.err = err
		return out
	}
	v, err := VerifierFromPEM(in.Ed25519, in.MLDSA65, in.Checkpoint)
	if err != nil {
		out.err = err
		return out
	}
	for _, w := range in.Witnesses {
		v, err = v.WithWitness(w)
		if err != nil {
			out.err = err
			return out
		}
	}
	if in.AllowLegacy {
		v = v.AllowLegacy()
	}

	fillSignatureChecks(out.checks, v, b)
	fillCheckpointCheck(out.checks, v, b)
	fillWitnessCheck(out.checks, v, b)
	out.inclusion = inclusionPaths(v, b)
	fillMerkleCheck(out.checks, v, b)

	f := packageFetcher{pkg: pkg, read: map[string]bool{}}
	verified, err := Verify(context.Background(), []byte(pkg.Bundle), f, v)
	if err != nil {
		out.err = err
		return out
	}
	if err := f.unread(); err != nil {
		out.err = err
		return out
	}
	out.verified = verified
	out.witnesses = witnessViews(verified)
	return out
}

func fillSignatureChecks(checks []Check, v *Verifier, b *Bundle) {
	edKey, mlKey := v.Ed25519KeyID(), v.MLDSA65KeyID()
	edErr := error(nil)
	mlErr := error(nil)
	seen := 0
	for i := range b.Entries {
		e := &b.Entries[i]
		if decisionEntry(b.Version, e.Name) {
			continue
		}
		seen++
		if err := verifyEnvelopeEd25519(v, &e.Envelope); err != nil && edErr == nil {
			edErr = err
		}
		if err := verifyEnvelopeMLDSA65(v, &e.Envelope); err != nil && mlErr == nil {
			mlErr = err
		}
	}
	if seen == 0 {
		return
	}
	if edErr != nil {
		setCheck(checks, CheckEd25519, CheckFailed, edKey, errorCode(edErr))
	} else {
		setCheck(checks, CheckEd25519, CheckPassed, edKey, "")
	}
	if mlErr != nil {
		setCheck(checks, CheckMLDSA65, CheckFailed, mlKey, errorCode(mlErr))
	} else {
		setCheck(checks, CheckMLDSA65, CheckPassed, mlKey, "")
	}
}

func fillCheckpointCheck(checks []Check, v *Verifier, b *Bundle) {
	legacy := b.Version == LegacyBundleVersion
	policy := checkpointPolicy{log: v.note, pq: v.pq, requirePQ: true, witnesses: v.witnesses}
	keyID := v.Origin()
	if legacy {
		if !v.allowLegacy {
			setCheck(checks, CheckCheckpoint, CheckFailed, keyID, ErrLegacyBundle.Error())
			return
		}
		policy = checkpointPolicy{log: v.note}
	}
	if _, err := parseCheckpoint([]byte(b.Checkpoint), policy); err != nil {
		setCheck(checks, CheckCheckpoint, CheckFailed, keyID, errorCode(err))
		return
	}
	setCheck(checks, CheckCheckpoint, CheckPassed, keyID, "")
}

func fillWitnessCheck(checks []Check, v *Verifier, b *Bundle) {
	if v.WitnessCount() == 0 {
		setCheck(checks, CheckWitnessTime, CheckUnchecked, "", "")
		return
	}
	legacy := b.Version == LegacyBundleVersion
	policy := checkpointPolicy{log: v.note, pq: v.pq, requirePQ: !legacy, witnesses: v.witnesses}
	if legacy && v.allowLegacy {
		policy = checkpointPolicy{log: v.note, witnesses: v.witnesses}
	}
	cp, err := parseCheckpoint([]byte(b.Checkpoint), policy)
	if err != nil {
		setCheck(checks, CheckWitnessTime, CheckUnchecked, witnessKeyID(v), "")
		return
	}
	if len(cp.Witnesses) == 0 {
		setCheck(checks, CheckWitnessTime, CheckFailed, witnessKeyID(v), ErrNoWitness.Error())
		return
	}
	setCheck(checks, CheckWitnessTime, CheckPassed, cp.Witnesses[0].Name, "")
}

func fillTrustRootCheck(checks []Check, b *Bundle, root string) {
	if b.Version != BundleVersionDecisions {
		setCheck(checks, CheckTrustChain, CheckUnchecked, "", "")
		return
	}
	if err := checkTrustRoot(b.Version, root, b.Trust); err != nil {
		setCheck(checks, CheckTrustChain, CheckFailed, root, errorCode(err))
		return
	}
	// Digest match is not the chain. WASM and the CLI mark passed after VerifyChain.
	setCheck(checks, CheckTrustChain, CheckUnchecked, root, "")
}

func fillMerkleCheck(checks []Check, v *Verifier, b *Bundle) {
	keyID := v.Origin()
	cp, err := signedBundleCheckpoint(v, b)
	if err != nil {
		setCheck(checks, CheckMerkleInclusion, CheckUnchecked, keyID, "")
		return
	}
	if len(b.Entries) == 0 {
		setCheck(checks, CheckMerkleInclusion, CheckUnchecked, keyID, "")
		return
	}
	for i := range b.Entries {
		e := &b.Entries[i]
		lh, err := EnvelopeLeafHash(&e.Envelope)
		if err != nil || !bytes.Equal(lh, e.LeafHash) {
			setCheck(checks, CheckMerkleInclusion, CheckFailed, keyID, ErrLeafHashMismatch.Error())
			return
		}
		if e.LogIndex >= cp.Size {
			setCheck(checks, CheckMerkleInclusion, CheckFailed, keyID, ErrIndexOutOfRange.Error())
			return
		}
		if err := proof.VerifyInclusion(rfc6962.DefaultHasher, e.LogIndex, cp.Size, lh, e.InclusionProof, cp.Root); err != nil {
			setCheck(checks, CheckMerkleInclusion, CheckFailed, keyID, ErrInclusionProof.Error())
			return
		}
	}
	setCheck(checks, CheckMerkleInclusion, CheckPassed, keyID, "")
}

func signedBundleCheckpoint(v *Verifier, b *Bundle) (*Checkpoint, error) {
	legacy := b.Version == LegacyBundleVersion
	policy := checkpointPolicy{log: v.note, pq: v.pq, requirePQ: true, witnesses: v.witnesses}
	if legacy {
		if !v.allowLegacy {
			return nil, fmt.Errorf("%w: %s", ErrLegacyBundle, b.Version)
		}
		policy = checkpointPolicy{log: v.note}
	}
	return parseCheckpoint([]byte(b.Checkpoint), policy)
}

func inclusionPaths(v *Verifier, b *Bundle) []InclusionPath {
	cp, err := signedBundleCheckpoint(v, b)
	if err != nil {
		return nil
	}
	cpRoot := hex.EncodeToString(cp.Root)
	out := make([]InclusionPath, 0, len(b.Entries))
	for i := range b.Entries {
		e := &b.Entries[i]
		lh, err := EnvelopeLeafHash(&e.Envelope)
		path := InclusionPath{
			Entry:          e.Name,
			LeafIndex:      e.LogIndex,
			TreeSize:       cp.Size,
			CheckpointRoot: cpRoot,
			Siblings:       make([]string, len(e.InclusionProof)),
		}
		for j, h := range e.InclusionProof {
			path.Siblings[j] = hex.EncodeToString(h)
		}
		if err == nil {
			path.LeafHash = hex.EncodeToString(lh)
			computed, rootErr := proof.RootFromInclusionProof(rfc6962.DefaultHasher, e.LogIndex, cp.Size, lh, e.InclusionProof)
			if rootErr == nil {
				path.ComputedRoot = hex.EncodeToString(computed)
			}
		}
		out = append(out, path)
	}
	return out
}

func witnessViews(v *Verified) []WitnessView {
	if v == nil || v.Checkpoint == nil {
		return nil
	}
	out := make([]WitnessView, 0, len(v.Checkpoint.Witnesses))
	for _, w := range v.Checkpoint.Witnesses {
		out = append(out, WitnessView{Name: w.Name, Time: w.Time.UTC().Format(time.RFC3339)})
	}
	return out
}

func witnessKeyID(v *Verifier) string {
	if v == nil || len(v.witnesses) == 0 {
		return ""
	}
	return v.witnesses[0].Name()
}

func verifyEnvelopeEd25519(v *Verifier, e *Envelope) error {
	if e == nil {
		return fmt.Errorf("%w: nil envelope", ErrMalformedEnvelope)
	}
	if err := e.validateShape(); err != nil {
		return err
	}
	if e.PayloadType != PayloadType {
		return fmt.Errorf("%w: %q", ErrUnsupportedPayloadType, e.PayloadType)
	}
	var sig []byte
	seen := false
	for _, s := range e.Signatures {
		if s.KeyID != v.edKeyID {
			continue
		}
		if seen {
			return fmt.Errorf("%w: %s", ErrDuplicateSignature, s.KeyID)
		}
		seen, sig = true, s.Sig
	}
	if !seen {
		return fmt.Errorf("%w: Ed25519 (%s)", ErrMissingSignature, v.edKeyID)
	}
	msg := PAE(e.PayloadType, e.Payload)
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(v.ed, msg, sig) {
		return fmt.Errorf("%w: Ed25519 (%s)", ErrBadSignature, v.edKeyID)
	}
	return nil
}

func verifyEnvelopeMLDSA65(v *Verifier, e *Envelope) error {
	if e == nil {
		return fmt.Errorf("%w: nil envelope", ErrMalformedEnvelope)
	}
	if err := e.validateShape(); err != nil {
		return err
	}
	if e.PayloadType != PayloadType {
		return fmt.Errorf("%w: %q", ErrUnsupportedPayloadType, e.PayloadType)
	}
	var sig []byte
	seen := false
	for _, s := range e.Signatures {
		if s.KeyID != v.mlKeyID {
			continue
		}
		if seen {
			return fmt.Errorf("%w: %s", ErrDuplicateSignature, s.KeyID)
		}
		seen, sig = true, s.Sig
	}
	if !seen {
		return fmt.Errorf("%w: ML-DSA-65 (%s)", ErrMissingSignature, v.mlKeyID)
	}
	msg := PAE(e.PayloadType, e.Payload)
	if len(sig) != mldsa.MLDSA65().SignatureSize() {
		return fmt.Errorf("%w: ML-DSA-65 (%s): signature size %d", ErrBadSignature, v.mlKeyID, len(sig))
	}
	if err := mldsa.Verify(v.ml, msg, sig, &mldsa.Options{Context: MLDSAContext}); err != nil {
		return fmt.Errorf("%w: ML-DSA-65 (%s)", ErrBadSignature, v.mlKeyID)
	}
	return nil
}

// ReportBundle runs the same checks as Verify and returns the per-check report.
// CLI verification uses this so the printed steps match WASM.
func ReportBundle(ctx context.Context, bundleBytes []byte, f Fetcher, v *Verifier) (*Verified, []Check, []InclusionPath, error) {
	checks := blankChecks()
	if v == nil {
		return nil, checks, nil, fmt.Errorf("%w: nil verifier", ErrInvalidKey)
	}
	b, err := ParseBundle(bundleBytes)
	if err != nil {
		return nil, checks, nil, err
	}
	fillSignatureChecks(checks, v, b)
	fillCheckpointCheck(checks, v, b)
	fillWitnessCheck(checks, v, b)
	if b.Version == BundleVersionDecisions {
		setCheck(checks, CheckTrustChain, CheckUnchecked, "", "")
	}
	paths := inclusionPaths(v, b)
	fillMerkleCheck(checks, v, b)
	verified, err := Verify(ctx, bundleBytes, f, v)
	return verified, checks, paths, err
}
