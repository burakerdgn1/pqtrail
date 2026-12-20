package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/httpapi"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
	"pqtrail/internal/witness"
)

// serveLog is the one transparency log for this process.
// Consume signs with its private keys, appends that envelope, and asks the
// configured witnesses for the time. The log is closed when serve returns.
type serveLog struct {
	lg        *evidence.Log
	signer    *evidence.Signer
	verifier  *evidence.Verifier
	witnesses []serveWitness
	store     *store.Store
}

// serveWitness is one --witness key paired with the single --witness-url.
type serveWitness struct {
	vkey     string
	cosigner evidence.Cosigner
}

// openServeLog opens the log and one client per --witness key, all aimed at
// witnessURL. st is the store whose current trust document names the eligible
// witnesses. A configured key outside that set is not an eligible attempt.
func openServeLog(ctx context.Context, logDir, logKeys, witnessURL string, keys httpapi.ScanKeys, st *store.Store) (*serveLog, error) {
	signer, err := evidence.LoadSigner(logKeys)
	if err != nil {
		return nil, fmt.Errorf("log keys: %w", err)
	}
	lg, err := evidence.OpenLog(ctx, logDir, signer)
	if err != nil {
		return nil, err
	}
	v, err := verify.VerifierFromPEM(keys.Ed25519PEM, keys.MLDSA65PEM, keys.CheckpointVerifierKey)
	if err != nil {
		_ = lg.Close(ctx)
		return nil, err
	}
	witnesses := make([]serveWitness, 0, len(keys.Witnesses))
	for _, vkey := range keys.Witnesses {
		if _, err = v.WithWitness(vkey); err != nil {
			_ = lg.Close(ctx)
			return nil, fmt.Errorf("--witness: %w", err)
		}
		c, err := witness.NewClient(witnessURL, vkey)
		if err != nil {
			_ = lg.Close(ctx)
			return nil, err
		}
		witnesses = append(witnesses, serveWitness{vkey: vkey, cosigner: c})
	}
	if len(witnesses) == 0 {
		_ = lg.Close(ctx)
		return nil, usageError{"need --witness"}
	}
	return &serveLog{lg: lg, signer: signer, verifier: v, witnesses: witnesses, store: st}, nil
}

// SignConsumption builds the consumption statement and returns its canonical
// DSSE envelope, signed by the log key. NewConsumption fills the version.
func (s *serveLog) SignConsumption(requestDigest, parametersDigest, trustDigest string) ([]byte, error) {
	st, err := approval.NewConsumption(approval.Consumption{
		RequestDigest:    requestDigest,
		ParametersDigest: parametersDigest,
		TrustDigest:      trustDigest,
	})
	if err != nil {
		return nil, err
	}
	env, err := evidence.Sign(s.signer, st)
	if err != nil {
		return nil, err
	}
	return env.Marshal()
}

// AppendSigned appends one signed envelope to the process log.
func (s *serveLog) AppendSigned(ctx context.Context, envelope []byte) (uint64, error) {
	return s.lg.Append(ctx, envelope)
}

// WitnessTime loads the current trust document and cosigns under its witness
// policy. One eligible witness at the configured URL is enough. A configured
// key that the trust file does not list is not asked, and its cosignature is
// not accepted. An empty eligible set fails before a consumption is signed.
func (s *serveLog) WitnessTime(ctx context.Context) (time.Time, error) {
	doc, err := s.trustDocument(ctx)
	if err != nil {
		return time.Time{}, err
	}
	policy := doc.WitnessPolicy()
	eligible := make(map[string]struct{}, len(policy.Eligible))
	for _, vkey := range policy.Eligible {
		eligible[vkey] = struct{}{}
	}
	v := s.verifier
	attempts := make([]evidence.WitnessAttempt, 0, len(s.witnesses))
	for _, w := range s.witnesses {
		if _, ok := eligible[w.vkey]; !ok {
			continue
		}
		next, err := v.WithWitness(w.vkey)
		if err != nil {
			return time.Time{}, fmt.Errorf("witness policy: required %d, %d eligible vkeys: %w", policy.Required, len(policy.Eligible), err)
		}
		v = next
		attempts = append(attempts, evidence.WitnessAttempt{VKey: w.vkey, Cosigner: w.cosigner})
	}
	if len(policy.Eligible) == 0 || len(attempts) == 0 {
		return time.Time{}, fmt.Errorf("witness policy: required %d, %d eligible vkeys", policy.Required, len(policy.Eligible))
	}
	return evidence.WitnessTimePolicy(ctx, s.lg, v, policy.Required, policy.Eligible, attempts...)
}

func (s *serveLog) trustDocument(ctx context.Context) (*trust.Document, error) {
	if s == nil || s.store == nil {
		return &trust.Document{}, nil
	}
	_, raw, ok, err := s.store.CurrentTrust(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return &trust.Document{}, nil
	}
	env, err := evidence.ParseEnvelope(raw)
	if err != nil {
		return nil, fmt.Errorf("witness policy: trust document: %w", err)
	}
	doc, err := trust.Parse(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("witness policy: trust document: %w", err)
	}
	return doc, nil
}

// reconcileOpenLog finishes pending statements that the log already holds
// and drops pending statements the log does not. Later writes of the same
// envelope use the same lookup. A read error leaves the pending rows in place.
func reconcileOpenLog(ctx context.Context, st *store.Store, lg *evidence.Log) error {
	if st == nil || lg == nil {
		return errors.New("pqtrail server: reconcile needs a store and a log")
	}
	lookup := func(ctx context.Context, leaf []byte) (uint64, bool, error) {
		return lg.Contains(ctx, leaf)
	}
	if err := st.Reconcile(ctx, func(leaf []byte) (uint64, bool, error) {
		return lookup(ctx, leaf)
	}); err != nil {
		return err
	}
	st.UseLog(lookup)
	return nil
}

// Close stops the log. A nil log is a no-op.
func (s *serveLog) Close(ctx context.Context) error {
	if s == nil || s.lg == nil {
		return nil
	}
	return s.lg.Close(ctx)
}
