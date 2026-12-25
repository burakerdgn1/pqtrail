package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/httpapi"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
	"pqtrail/internal/witness"
)

// serverWriteTimeout is how long the API has for one answer.
const serverWriteTimeout = 60 * time.Second

// appendWait is how long one append may take until a checkpoint covers it. With
// two witnessWait it stays below serverWriteTimeout.
const appendWait = 30 * time.Second

// lookupWait is how long a retried request looks its entry up in the log. It
// includes the wait until a checkpoint covers the log's last entries, before
// which it is not known whether its own is there. With
// two store.LockWait, appendWait and two witnessWait it stays below
// serverWriteTimeout.
const lookupWait = 5 * time.Second

// recheckWait is how long after a failed append the log is shown to the witness
// once more: the entry can get into the log after the append gave up.
const recheckWait = 10 * time.Second

// serveLog is the one transparency log for this process.
// Consume signs with its private keys, appends that envelope, and asks the
// configured witnesses for the time. The log is closed when serve returns.
type serveLog struct {
	lg        *evidence.Log
	signer    *evidence.Signer
	verifier  *evidence.Verifier
	witnesses []serveWitness
	store     *store.Store
	order     witnessOrder

	appendWait, recheckWait time.Duration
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
	lg, err := evidence.OpenLog(ctx, logDir, signer, evidence.WithDedup())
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
	return &serveLog{lg: lg, signer: signer, verifier: v, witnesses: witnesses, store: st, order: newWitnessOrder(),
		appendWait: appendWait, recheckWait: recheckWait}, nil
}

// SignConsumption builds the consumption statement and returns its canonical
// DSSE envelope, signed by the log key. Each call is a new use of the approval
// with its own use id. When an earlier use is still pending, the store refuses
// this envelope and names the earlier one, so a retry keeps the first id.
func (s *serveLog) SignConsumption(requestDigest, parametersDigest, trustDigest string) ([]byte, error) {
	useID, err := approval.NewUseID()
	if err != nil {
		return nil, err
	}
	st, err := approval.NewConsumption(approval.Consumption{
		RequestDigest:    requestDigest,
		ParametersDigest: parametersDigest,
		TrustDigest:      trustDigest,
		UseID:            useID,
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

// AppendSigned appends one signed envelope to the process log. The API does not
// cancel an append when the client hangs up, so it has its own time limit.
func (s *serveLog) AppendSigned(ctx context.Context, envelope []byte) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, s.appendWait)
	defer cancel()
	return s.lg.Append(ctx, envelope)
}

// WitnessTime loads the current trust document and cosigns under its witness
// policy. One eligible witness at the configured URL is enough. A configured
// key that the trust file does not list is not asked, and its cosignature is
// not accepted. An empty eligible set fails before a consumption is signed.
func (s *serveLog) WitnessTime(ctx context.Context) (time.Time, error) {
	policy, v, attempts, err := s.eligibleWitnesses(ctx)
	if err != nil {
		return time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, witnessWait)
	defer cancel()
	var when time.Time
	err = s.order.do(ctx, func() error {
		when, err = evidence.WitnessTimePolicy(ctx, s.lg, v, policy.Required, policy.Eligible, attempts...)
		return err
	})
	return when, err
}

// KeepWitnessed lets every eligible witness cosign the log as it is now. A
// witness that has seen this size refuses an older, smaller copy of the log.
// The checkpoints are kept in the log directory as an audit record: they show
// later when an entry was in the log, not whether a copy of the log is current.
// A witness that did not cosign is an error, also if another one did: it still
// cosigns an older copy. All witnesses are asked at the one --witness-url, so
// they share the caller's time limit: a slow answer is that server's.
func (s *serveLog) KeepWitnessed(ctx context.Context) error {
	policy, v, attempts, err := s.eligibleWitnesses(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, a := range attempts {
		var cp *evidence.Checkpoint
		err := s.order.do(ctx, func() (err error) {
			cp, err = evidence.WitnessCheckpointPolicy(ctx, s.lg, v, 1, policy.Eligible, a)
			return err
		})
		if err == nil {
			err = evidence.KeepWitnessed(s.lg.Dir(), cp)
		}
		if err != nil {
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// configure connects the API's log entries to the log and its witnesses.
func (s *serveLog) configure(cfg *httpapi.Config, warn io.Writer) {
	cfg.SignConsumption = s.SignConsumption
	cfg.AppendSigned = s.AppendSigned
	cfg.WitnessTime = s.WitnessTime
	cfg.Logged = func(ctx context.Context) { s.keepOrWarn(ctx, warn) }
	cfg.LogUnknown = func(ctx context.Context) { s.recheck(ctx, warn) }
}

// keepAtStart is KeepWitnessed for a server that starts. Before the first trust
// document the API logs nothing and no witness is eligible.
func (s *serveLog) keepAtStart(ctx context.Context, warn io.Writer) error {
	_, _, ok, err := s.store.CurrentTrust(ctx)
	if err != nil {
		return err
	}
	if ok {
		s.keepOrWarn(ctx, warn)
	}
	return nil
}

// recheck follows a failed append. It does not know whether the entry is in the
// log, says so, and shows the log to the witness again a little later, without
// holding up the answer to the client. If the server stops before that, the
// next start shows the log.
func (s *serveLog) recheck(ctx context.Context, warn io.Writer) {
	fmt.Fprintf(warn, "warning: a decision could not be logged for certain; it may be in the log without the witness knowing it. The log is shown to the witness again in %s\n", s.recheckWait)
	time.AfterFunc(s.recheckWait, func() { s.keepOrWarn(ctx, warn) })
}

// keepOrWarn reports a failure and goes on: the entry stays in the log. Until
// the next entry or the next start is cosigned, the witness does not know it.
func (s *serveLog) keepOrWarn(ctx context.Context, warn io.Writer) {
	ctx, cancel := context.WithTimeout(ctx, witnessWait)
	defer cancel()
	if err := s.KeepWitnessed(ctx); err != nil {
		fmt.Fprintf(warn, "warning: the log was not cosigned by every configured witness: %s\n", safe(err.Error()))
	}
}

// eligibleWitnesses returns the witness policy of the current trust document,
// the verifier that trusts the configured witnesses it lists, and one attempt
// for each of them. There is at least one.
func (s *serveLog) eligibleWitnesses(ctx context.Context) (trust.WitnessPolicy, *evidence.Verifier, []evidence.WitnessAttempt, error) {
	none := trust.WitnessPolicy{}
	doc, err := s.trustDocument(ctx)
	if err != nil {
		return none, nil, nil, err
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
			return none, nil, nil, fmt.Errorf("witness policy: required %d, %d eligible vkeys: %w", policy.Required, len(policy.Eligible), err)
		}
		v = next
		attempts = append(attempts, evidence.WitnessAttempt{VKey: w.vkey, Cosigner: w.cosigner})
	}
	if len(policy.Eligible) == 0 || len(attempts) == 0 {
		return none, nil, nil, fmt.Errorf("witness policy: required %d, %d eligible vkeys", policy.Required, len(policy.Eligible))
	}
	return policy, v, attempts, nil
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
// envelope use the same lookup. A read error leaves the pending rows in place,
// and so does a log that does not publish a checkpoint of its last entries: the
// previous process can have ended between an entry and its checkpoint.
func reconcileOpenLog(ctx context.Context, st *store.Store, lg *evidence.Log) error {
	if st == nil || lg == nil {
		return errors.New("pqtrail server: reconcile needs a store and a log")
	}
	lookup := func(wait time.Duration) store.LogLookup {
		return func(ctx context.Context, leaf []byte) (uint64, bool, error) {
			ctx, cancel := context.WithTimeout(ctx, wait)
			defer cancel()
			return lg.Contains(ctx, leaf)
		}
	}
	atStart := lookup(appendWait)
	if err := st.Reconcile(ctx, func(leaf []byte) (uint64, bool, error) {
		return atStart(ctx, leaf)
	}); err != nil {
		return err
	}
	st.UseLog(lookup(lookupWait))
	return nil
}

// Close stops the log. A nil log is a no-op.
func (s *serveLog) Close(ctx context.Context) error {
	if s == nil || s.lg == nil {
		return nil
	}
	return s.lg.Close(ctx)
}
