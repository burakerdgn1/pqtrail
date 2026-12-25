package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"time"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
	"pqtrail/internal/witness"
)

type decisionFlags struct {
	fs                                            *flag.FlagSet
	logDir, logKeys, keys                         *string
	out, trustRoot, witnessURL                    *string
	server, token, project, requestID, approvalID *string
	trust, witness                                stringList
	pos                                           []string
}

func newDecisionFlags(sub string) *decisionFlags {
	d := &decisionFlags{fs: flag.NewFlagSet(sub, flag.ContinueOnError)}
	d.logDir = d.fs.String("log", "", "transparency log directory")
	d.logKeys = d.fs.String("log-keys", "", "log key directory, used only to append")
	d.keys = d.fs.String("keys", "", "approver private key directory")
	d.out = d.fs.String("out", "", "envelope file to write")
	d.trustRoot = d.fs.String("trust-root", "", "out-of-band sha256 of trust version 1")
	d.witnessURL = d.fs.String("witness-url", "", "request: witness that dates the log; revoke: witness that must see the revocation")
	d.server = d.fs.String("server", "", "approval server base URL; the envelope is posted and is not appended to the local log")
	d.token = d.fs.String("token", "", "bearer token for --server; it is not printed")
	d.project = d.fs.String("project", "", "project id; required with --server on request")
	d.requestID = d.fs.String("request-id", "", "approval-request id; required with --server on approve")
	d.approvalID = d.fs.String("approval-id", "", "approval id; required with --server on revoke")
	d.fs.Var(&d.trust, "trust", "trust envelope, version 1 first; repeatable")
	d.fs.Var(&d.witness, "witness", "request and revoke: witness.vkey")
	return d
}

func (d *decisionFlags) parse(args []string) error {
	pos, err := parse(d.fs, args)
	if err != nil {
		return err
	}
	d.pos = pos
	if *d.server != "" {
		if len(pos) != 0 {
			return usageError{"unexpected arguments"}
		}
		if *d.token == "" || *d.keys == "" || *d.trustRoot == "" || len(d.trust) == 0 {
			return usageError{"--server needs --token, --keys, --trust and --trust-root"}
		}
		return nil
	}
	if len(pos) != 0 || *d.logDir == "" || *d.logKeys == "" || *d.keys == "" || *d.out == "" || *d.trustRoot == "" || len(d.trust) == 0 {
		return usageError{"need --log, --log-keys, --keys, --trust, --trust-root and --out"}
	}
	return nil
}

func cmdRequest(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	d := newDecisionFlags("request")
	kind := d.fs.String("kind", "", "risk-acceptance or action")
	severity := d.fs.String("severity", "", "info, low, medium, high or critical")
	expires := d.fs.String("expires", "", "inclusive expiry date YYYY-MM-DD")
	reason := d.fs.String("reason", "", "why this exception is asked for")
	fp := d.fs.String("fingerprint", "", "finding fingerprint, required for risk-acceptance")
	deadline := d.fs.String("deadline", "", "regulatory deadline YYYY-MM-DD; expires cannot pass it")
	actionType := d.fs.String("action-type", "", "action name, required for kind action")
	params := d.fs.String("parameters-digest", "", "sha256 of the action parameters, required for kind action")
	target := d.fs.String("target", "", "action target, required for kind action")
	if err := d.parse(args); err != nil {
		return err
	}
	if *kind == "" || *severity == "" || *expires == "" || *reason == "" {
		return usageError{"need --kind, --severity, --expires and --reason"}
	}
	if (*d.witnessURL == "") != (len(d.witness) == 0) {
		return usageError{"--witness-url and --witness go together"}
	}
	spec := requestSpec{
		kind: *kind, severity: *severity, expires: *expires, reason: *reason,
		fp: *fp, deadline: *deadline, actionType: *actionType, params: *params, target: *target,
	}
	if *d.server != "" {
		return requestOnServer(ctx, d, spec, stdout)
	}
	_, digest, signer, who, lg, when, err := openDecision(ctx, d, true)
	if err != nil {
		return err
	}
	defer func() { _ = lg.Close(ctx) }()
	issued := civilDate(when)
	st, err := spec.statement(issued, digest, who)
	if err != nil {
		return err
	}
	return logDecision(ctx, lg, signer, st, *d.out, stdout, stderr, "request", issued, nil)
}

func cmdApprove(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	return cmdSignExisting(ctx, args, stdout, stderr, "approve")
}

func cmdRevoke(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	return cmdSignExisting(ctx, args, stdout, stderr, "revoke")
}

func cmdSignExisting(ctx context.Context, args []string, stdout, stderr io.Writer, sub string) error {
	d := newDecisionFlags(sub)
	request := d.fs.String("request", "", "approval-request envelope")
	if err := d.parse(args); err != nil {
		return err
	}
	if *request == "" {
		return usageError{"need --request"}
	}
	asked := *d.witnessURL != "" || len(d.witness) != 0
	if asked && (sub != "revoke" || *d.server != "") {
		return usageError{"only revoke --log takes --witness and --witness-url"}
	}
	if asked && (*d.witnessURL == "" || len(d.witness) != 1) {
		return usageError{"revoke needs one --witness and its --witness-url"}
	}
	if *d.server != "" {
		return signOnServer(ctx, d, sub, *request, stdout)
	}
	doc, digest, signer, who, lg, _, err := openDecision(ctx, d, false)
	if err != nil {
		return err
	}
	defer func() { _ = lg.Close(ctx) }()
	st, err := statementOverRequest(sub, doc, digest, who, *request)
	if err != nil {
		return err
	}
	if sub != "revoke" {
		return logDecision(ctx, lg, signer, st, *d.out, stdout, stderr, sub, "", nil)
	}
	show, err := revocationWitness(d, doc.WitnessPolicy(), lg, stderr)
	if err != nil {
		return err
	}
	return logDecision(ctx, lg, signer, st, *d.out, stdout, stderr, sub, "", show)
}

// revocationWitness returns the function that shows the log to the witness once
// the revocation is in it. The witness then no longer cosigns a copy without
// it, which is what migrate apply asks for. Everything that can be checked
// before the entry is logged is checked here. A trust file without timeSources
// has no witness to show it to, and migrate apply refuses to work with it.
func revocationWitness(d *decisionFlags, policy trust.WitnessPolicy, lg *evidence.Log, warn io.Writer) (func(context.Context) error, error) {
	if len(d.witness) == 0 {
		if len(policy.Eligible) == 0 {
			return nil, nil
		}
		return nil, usageError{"revoke --log needs --witness and --witness-url: the trust file lists a witness, which has to see the revocation"}
	}
	vkey, err := readVKey(d.witness[0])
	if err != nil {
		return nil, err
	}
	if !slices.Contains(policy.Eligible, vkey) {
		return nil, errWitnessNotListed
	}
	client, err := witness.NewClient(*d.witnessURL, vkey)
	if err != nil {
		return nil, err
	}
	logVer, err := evidence.LoadVerifier(*d.logKeys)
	if err != nil {
		return nil, fmt.Errorf("log keys: %w", err)
	}
	v, err := logVer.WithWitness(vkey)
	if err != nil {
		return nil, fmt.Errorf("--witness: %w", err)
	}
	return func(ctx context.Context) error {
		// One cosignature shows it to this witness, whatever the policy requires.
		one := trust.WitnessPolicy{Required: 1, Eligible: []string{vkey}}
		cp, err := cosignHead(ctx, lg, v, one, evidence.WitnessAttempt{VKey: vkey, Cosigner: client})
		if err != nil {
			return fmt.Errorf("the revocation is in the log, but the witness has not seen it, so migrate apply may accept a copy of the log without it if no other witness has seen it; run revoke again, with another --out, when the witness answers: %w", err)
		}
		if others := len(policy.Eligible) - 1; others > 0 {
			fmt.Fprintf(warn, "warning: %d other witnesses of the trust file have not seen this revocation; migrate apply refuses a copy of the log without it only as long as this witness keeps its state\n", others)
		}
		if err := evidence.KeepWitnessed(lg.Dir(), cp); err != nil {
			fmt.Fprintf(warn, "warning: the witness has seen the revocation, but its cosignature was not kept: %s\n", safe(err.Error()))
		}
		return nil
	}, nil
}

// openDecision loads the trust file, the approver and the log. dated is set
// for request, which takes its issued date from the witness rather than the
// wall clock. The returned time is zero when dated is false.
func openDecision(ctx context.Context, d *decisionFlags, dated bool) (*trust.Document, string, *trust.Signer, approval.Identity, *evidence.Log, time.Time, error) {
	logSigner, err := evidence.LoadSigner(*d.logKeys)
	if err != nil {
		return nil, "", nil, approval.Identity{}, nil, time.Time{}, fmt.Errorf("log keys: %w", err)
	}
	verifier := logSigner.Verifier()
	var cosigners []evidence.Cosigner
	if dated {
		vkey, err := readVKey(d.witness[0])
		if err != nil {
			return nil, "", nil, approval.Identity{}, nil, time.Time{}, err
		}
		verifier, err = verifier.WithWitness(vkey)
		if err != nil {
			return nil, "", nil, approval.Identity{}, nil, time.Time{}, fmt.Errorf("--witness: %w", err)
		}
		c, err := witness.NewClient(*d.witnessURL, vkey)
		if err != nil {
			return nil, "", nil, approval.Identity{}, nil, time.Time{}, err
		}
		cosigners = []evidence.Cosigner{c}
	}
	doc, digest, _, err := loadTrustChain(d.trust, *d.trustRoot, verifier.Origin(), verifier.CheckpointVerifierKey())
	if err != nil {
		return nil, "", nil, approval.Identity{}, nil, time.Time{}, err
	}
	signer, err := trust.LoadSigner(*d.keys)
	if err != nil {
		return nil, "", nil, approval.Identity{}, nil, time.Time{}, fmt.Errorf("approver keys: %w", err)
	}
	who, err := approverIdentity(doc, signer)
	if err != nil {
		return nil, "", nil, approval.Identity{}, nil, time.Time{}, err
	}
	lg, err := evidence.OpenLog(ctx, *d.logDir, logSigner)
	if err != nil {
		return nil, "", nil, approval.Identity{}, nil, time.Time{}, err
	}
	var when time.Time
	if dated {
		when, err = evidence.WitnessTime(ctx, lg, verifier, cosigners...)
		if err != nil {
			_ = lg.Close(ctx)
			return nil, "", nil, approval.Identity{}, nil, time.Time{}, err
		}
	}
	return doc, digest, signer, who, lg, when, nil
}

// requestSpec is the request predicate minus the fields taken from trust and time.
type requestSpec struct {
	kind, severity, expires, reason  string
	fp, deadline, actionType, params string
	target                           string
}

func (s requestSpec) statement(issued, digest string, who approval.Identity) (*evidence.Statement, error) {
	req := approval.Request{
		Version: approval.VersionRequest, Kind: s.kind, Severity: s.severity,
		Deadline: s.deadline, Issued: issued, Expires: s.expires, Reason: s.reason,
		TrustDigest: digest, Requester: who,
	}
	switch s.kind {
	case approval.KindRiskAcceptance:
		if s.fp == "" || s.actionType != "" || s.params != "" || s.target != "" {
			return nil, usageError{"risk-acceptance needs --fingerprint and no action flags"}
		}
		req.Fingerprint = s.fp
	case approval.KindAction:
		if s.fp != "" || s.actionType == "" || s.params == "" || s.target == "" {
			return nil, usageError{"action needs --action-type, --parameters-digest and --target, and no --fingerprint"}
		}
		req.Action = &approval.Action{Type: s.actionType, ParametersDigest: s.params, Target: s.target}
	default:
		return nil, usageError{"--kind must be risk-acceptance or action"}
	}
	return approval.NewRequest(req)
}

// serverSigner checks the trust chain against the out-of-band root and loads
// the approver. It does not open a transparency log.
func serverSigner(d *decisionFlags) (*trust.Document, string, *trust.Signer, approval.Identity, error) {
	doc, digest, err := loadSignedTrust(d.trust, *d.trustRoot)
	if err != nil {
		return nil, "", nil, approval.Identity{}, err
	}
	signer, err := trust.LoadSigner(*d.keys)
	if err != nil {
		return nil, "", nil, approval.Identity{}, fmt.Errorf("approver keys: %w", err)
	}
	who, err := approverIdentity(doc, signer)
	if err != nil {
		return nil, "", nil, approval.Identity{}, err
	}
	return doc, digest, signer, who, nil
}

func loadSignedTrust(paths []string, root string) (*trust.Document, string, error) {
	if len(paths) == 0 || root == "" {
		return nil, "", usageError{"--trust and --trust-root are both required"}
	}
	raws := make([][]byte, len(paths))
	for i, p := range paths {
		b, err := readLimited(p, 4<<20)
		if err != nil {
			return nil, "", err
		}
		raws[i] = b
	}
	if err := trust.VerifyChain(raws, root); err != nil {
		return nil, "", err
	}
	env, err := evidence.ParseEnvelope(raws[len(raws)-1])
	if err != nil {
		return nil, "", fmt.Errorf("trust envelope: %w", err)
	}
	doc, err := trust.Parse(env.Payload)
	if err != nil {
		return nil, "", err
	}
	return doc, trust.Digest(env.Payload), nil
}

// requestOnServer signs the request and posts it. The issued day is the UTC
// civil date of the witness time on --log. The log is opened to ask that
// witness, then closed before the POST so the server can append to the same
// directory. The envelope is posted and is not appended by the client.
func requestOnServer(ctx context.Context, d *decisionFlags, spec requestSpec, stdout io.Writer) error {
	if *d.project == "" {
		return usageError{"--server needs --project"}
	}
	if *d.logDir == "" {
		return usageError{"need --log"}
	}
	if *d.witnessURL == "" {
		return usageError{"need --witness-url"}
	}
	if len(d.witness) == 0 {
		return usageError{"need --witness"}
	}
	_, digest, signer, who, lg, when, err := openDecision(ctx, d, true)
	if err != nil {
		return err
	}
	st, err := spec.statement(civilDate(when), digest, who)
	if err != nil {
		_ = lg.Close(ctx)
		return err
	}
	// Close before the POST. The server appends to this same directory, and a
	// second open appender must not overlap the witness read.
	if err := lg.Close(ctx); err != nil {
		return err
	}
	return postStatement(ctx, signer, st, *d.out, *d.server, *d.token, "/v1/approval-requests", func(canon []byte) any {
		return approvalRequestBody{ProjectID: *d.project, Envelope: string(canon)}
	}, stdout)
}

func signOnServer(ctx context.Context, d *decisionFlags, sub, request string, stdout io.Writer) error {
	var resource, idFlag, id string
	switch sub {
	case "approve":
		idFlag, id = "--request-id", *d.requestID
		resource = "/v1/approval-requests/" + id + "/approvals"
	default:
		idFlag, id = "--approval-id", *d.approvalID
		resource = "/v1/approvals/" + id + "/revocations"
	}
	if id == "" {
		return usageError{"--server needs " + idFlag}
	}
	if err := singleSegment(idFlag, id); err != nil {
		return err
	}
	doc, digest, signer, who, err := serverSigner(d)
	if err != nil {
		return err
	}
	st, err := statementOverRequest(sub, doc, digest, who, request)
	if err != nil {
		return err
	}
	return postStatement(ctx, signer, st, *d.out, *d.server, *d.token, resource, func(canon []byte) any {
		return envelopeBody{Envelope: string(canon)}
	}, stdout)
}

func statementOverRequest(sub string, doc *trust.Document, digest string, who approval.Identity, request string) (*evidence.Statement, error) {
	raw, err := readLimited(request, 4<<20)
	if err != nil {
		return nil, err
	}
	env, err := evidence.ParseEnvelope(raw)
	if err != nil {
		return nil, fmt.Errorf("--request: %w", err)
	}
	// Confirm the request verifies under this trust file before signing over it.
	if _, err := approval.Evaluate(approval.Input{
		Trust: doc, TrustDigest: digest, Requests: []*evidence.Envelope{env},
	}); err != nil {
		return nil, fmt.Errorf("request: %w", err)
	}
	rd, err := requestDigest(env)
	if err != nil {
		return nil, err
	}
	switch sub {
	case "approve":
		return approval.NewApproval(approval.Approval{
			Version: approval.VersionApproval, RequestDigest: rd, TrustDigest: digest, Approver: who,
		})
	default:
		return approval.NewRevocation(approval.Revocation{
			Version: approval.VersionRevocation, RequestDigest: rd, TrustDigest: digest, Approver: who,
		})
	}
}

func postStatement(ctx context.Context, signer *trust.Signer, st *evidence.Statement, out, server, token, resource string, body func([]byte) any, stdout io.Writer) error {
	env, err := approval.SignStatement(signer, st)
	if err != nil {
		return err
	}
	canon, err := env.Marshal()
	if err != nil {
		return err
	}
	id, err := postApproval(ctx, server, token, resource, body(canon))
	if err != nil {
		return err
	}
	if out != "" {
		if err := writeNewFile(out, canon); err != nil {
			return fmt.Errorf("server accepted %s: %w", safe(id), err)
		}
	}
	fmt.Fprintln(stdout, safe(id))
	return nil
}

func cmdConsume(ctx context.Context, args []string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("consume", flag.ContinueOnError)
	server := fs.String("server", "", "approval server base URL")
	token := fs.String("token", "", "bearer token; it is not printed")
	approvalID := fs.String("approval-id", "", "approval to consume")
	digest := fs.String("parameters-digest", "", "sha256 of the action parameters")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *server == "" || *token == "" || *approvalID == "" || *digest == "" {
		return usageError{"consume needs --server, --token, --approval-id and --parameters-digest"}
	}
	if err := singleSegment("--approval-id", *approvalID); err != nil {
		return err
	}
	id, err := postApproval(ctx, *server, *token, "/v1/approvals/"+*approvalID+"/consume", consumeBody{ParametersDigest: *digest})
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, safe(id))
	return nil
}

// logDecision signs st, logs it and writes the envelope to out. logged, if set,
// runs as soon as the entry is in the log, also when out cannot be written.
func logDecision(ctx context.Context, lg *evidence.Log, signer *trust.Signer, st *evidence.Statement, out string, stdout, stderr io.Writer, kind, issued string, logged func(context.Context) error) error {
	env, err := approval.SignStatement(signer, st)
	if err != nil {
		return err
	}
	canon, err := env.Marshal()
	if err != nil {
		return err
	}
	idx, err := lg.AppendEnvelope(ctx, env)
	if err != nil {
		return err
	}
	var witnessErr error
	if logged != nil {
		witnessErr = logged(ctx)
	}
	if err := writeNewFile(out, canon); err != nil {
		return errors.Join(err, witnessErr)
	}
	fmt.Fprintf(stderr, "warning: this log append uses the operator's log key; a server is not checking single use\n")
	if issued != "" {
		fmt.Fprintf(stdout, "%s logged at index %d, issued %s, wrote %s\n", kind, idx, issued, out)
	} else {
		fmt.Fprintf(stdout, "%s logged at index %d, wrote %s\n", kind, idx, out)
	}
	return witnessErr
}
