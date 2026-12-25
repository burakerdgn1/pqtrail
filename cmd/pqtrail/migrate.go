package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/transparency-dev/tessera/api/layout"

	"pqtrail/internal/approval"
	"pqtrail/internal/evidence"
	"pqtrail/internal/migrate"
	"pqtrail/internal/playbook"
	"pqtrail/internal/store"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
	"pqtrail/internal/witness"
)

func cmdMigrate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "apply" {
		return cmdMigrateApply(ctx, args[1:], stdout)
	}
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository to migrate")
	outDir := fs.String("out", "", "directory for the proposed patch")
	booksDir := fs.String("playbooks", "playbooks", "playbook directory")
	cbomFile := fs.String("cbom", "", "cbom.json from the scan")
	evalFile := fs.String("evaluation", "", "evaluation.json from the scan")
	findingsFile := fs.String("findings", "", "JSON findings array; instead of --cbom and --evaluation")
	clientMode := fs.String("client", "auto", "rules, fake, ollama, or auto")
	ollamaURL := fs.String("ollama-url", "http://127.0.0.1:11434", "local model URL; host must be 127.0.0.1")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *repo == "" || *outDir == "" {
		return usageError{"--repo and --out are required"}
	}
	client, err := migrate.SelectClient(migrate.ClientConfig{Mode: *clientMode, OllamaURL: *ollamaURL})
	if err != nil {
		return err
	}
	books, err := playbook.LoadDir(*booksDir)
	if err != nil {
		return err
	}
	findings, err := loadMigrateFindings(*findingsFile, *cbomFile, *evalFile)
	if err != nil {
		return err
	}
	res, err := migrate.Propose(ctx, migrate.Options{
		Repo:      *repo,
		Out:       *outDir,
		Playbooks: books,
		Findings:  findings,
		Client:    client,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "proposed patch with %s client\n  untrusted repo: %t\n  unmatched findings: %d\n  patch %s\n  wrote %s/{patch.diff,proposal.json}\n  working tree unchanged; apply needs a consumed action approval\n",
		safe(res.Client), res.UntrustedRepo, len(res.Unmatched), approval.BindPatch(res.Patch), safe(*outDir))
	_ = stderr
	return nil
}

func cmdMigrateApply(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("migrate apply", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository to patch")
	patchFile := fs.String("patch", "", "unified diff produced by pqtrail migrate")
	dsn := fs.String("database-url", "", "application database URL that holds the consumed approval")
	approvalID := fs.String("approval-id", "", "consumed action approval id")
	logDir := fs.String("log", "", "transparency log directory")
	keys := fs.String("keys", defaultKeys, "log signing keys")
	var witnessFiles, witnessURLs stringList
	fs.Var(&witnessFiles, "witness", "witness.vkey of a witness in the trust file; repeat it for every one, each with its --witness-url")
	fs.Var(&witnessURLs, "witness-url", "address of the witness; the first one belongs to the first --witness, and so on")
	maxAge := fs.Duration("max-age", defaultWitnessClockSkew, "refuse a witness cosignature whose time is further than this from the local clock")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *repo == "" || *patchFile == "" || *dsn == "" || *approvalID == "" || *logDir == "" || len(witnessFiles) == 0 || len(witnessURLs) == 0 {
		return usageError{"--repo, --patch, --database-url, --approval-id, --log, --witness and --witness-url are required"}
	}
	if len(witnessFiles) != len(witnessURLs) {
		return usageError{fmt.Sprintf("%d --witness and %d --witness-url: every witness needs its address", len(witnessFiles), len(witnessURLs))}
	}
	if *maxAge <= 0 {
		return usageError{"--max-age needs a positive duration"}
	}
	patch, err := os.ReadFile(*patchFile) //nolint:gosec // G304: operator-supplied patch file
	if err != nil {
		return err
	}
	target, err := filepath.Abs(*repo)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer st.Close()
	head, err := applyLogHead(ctx, st, *logDir, *keys, witnessFiles, witnessURLs, *maxAge)
	if err != nil {
		return err
	}
	// The approval has to be valid at every witness's time.
	var when time.Time
	for _, cp := range head.checkpoints {
		if err := st.ApplyApprovedPatch(ctx, *approvalID, patch, target, cp.Time()); err != nil {
			return err
		}
		if cp.Time().After(when) {
			when = cp.Time()
		}
	}
	// Before the claim, so that a refusal does not use the approval up.
	if err := checkApplyLog(ctx, st, *approvalID, *logDir, head); err != nil {
		return err
	}
	token, err := st.ClaimPatchApply(ctx, *approvalID)
	if err != nil {
		return err
	}
	gate := storeApplyGate{ctx: ctx, store: st, approvalID: *approvalID, target: target, when: when, token: token}
	if err := migrate.Apply(*repo, patch, gate); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "applied patch %s to %s\n", approval.BindPatch(patch), safe(*repo))
	return nil
}

// checkApplyLog requires the log that holds the consumption of approvalID, so
// that another or an empty log cannot hide a revocation, and searches that log
// up to every witnessed checkpoint for a revocation of the request behind
// approvalID. The database does not know one that revoke --log wrote, or one
// that is newer than a restored backup. As in verify, only a revocation that
// the trust file proves powerless is passed over. One that is logged after the
// checkpoints is not seen. Each search hashes the entries to the root of its
// checkpoint: a log that was swapped for another copy after one witness had
// cosigned it does not fit that witness's checkpoint.
func checkApplyLog(ctx context.Context, st *store.Store, approvalID, logDir string, head applyHead) error {
	requestID, _, _, _, ok, err := st.LoadApproval(ctx, approvalID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("unknown approval %s", approvalID)
	}
	raw, _, _, ok, err := st.DecisionInputs(ctx, requestID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("unknown request %s", requestID)
	}
	req, err := evidence.ParseEnvelope(raw)
	if err != nil {
		return fmt.Errorf("request envelope: %w", err)
	}
	digest := evidence.DigestOf(req.Payload)
	var found []*evidence.Envelope
	for _, cp := range head.checkpoints {
		below, err := verify.RevocationsOf(ctx, logFiles{os.DirFS(logDir)}, cp, digest)
		if err != nil {
			err = fmt.Errorf("searching the log for revocations: %w", err)
			if cp != head.last() {
				err = fmt.Errorf("%w: an earlier witness cosigned another log than the one now in %s: %w", errLogNotFresh, safe(logDir), err)
			}
			return err
		}
		found = append(found, below...)
	}
	in := approval.Input{Trust: head.trust, TrustDigest: head.trustDigest}
	for _, env := range found {
		if _, powerless := judgeRevocation(in, map[string]*evidence.Envelope{digest: req}, env); !powerless {
			return loggedDecisionError{digest, verify.ErrRevokedInLog}
		}
	}
	leaf, index, ok, err := st.ConsumptionLeaf(ctx, requestID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("request %s is not consumed", requestID)
	}
	held, err := evidence.HasEntry(ctx, logDir, index, head.last().Size, leaf)
	if err != nil {
		return err
	}
	if !held {
		return fmt.Errorf("the log in %s does not hold the consumption of this approval at index %d", safe(logDir), index)
	}
	return nil
}

var (
	errLogNotFresh      = errors.New("log checkpoint not fresh")
	errWitnessNotListed = errors.New("witness is not in the trust timeSources")
)

// defaultWitnessClockSkew is also the server's limit for a witness time.
const defaultWitnessClockSkew = 5 * time.Minute

// checkCosignedNow requires the cosignature that apply has just got to carry
// the present time. Whoever answers at the witness URL could otherwise replay
// an old cosignature, which every copy of the log has in its witnessed
// directory, together with that copy.
func checkCosignedNow(cp *evidence.Checkpoint, now time.Time, maxSkew time.Duration) error {
	if off := now.Sub(cp.Time()).Abs(); off > maxSkew {
		return fmt.Errorf("%w: the cosignature is %s off the local clock", errLogNotFresh, off.Round(time.Second))
	}
	return nil
}

// cosignHead lets the witness cosign the log as it is now. A server that works
// on the same log can show the witness a longer one in between; the log has
// then grown and is asked for again.
func cosignHead(ctx context.Context, lg *evidence.Log, v *evidence.Verifier, policy trust.WitnessPolicy, attempt evidence.WitnessAttempt) (*evidence.Checkpoint, error) {
	for tries := 1; ; tries++ {
		before, err := logSize(ctx, lg, v)
		if err != nil {
			return nil, err
		}
		cp, err := evidence.WitnessCheckpointPolicy(ctx, lg, v, policy.Required, policy.Eligible, attempt)
		if err == nil || !errors.Is(err, witness.ErrBehind) || tries == 3 {
			return cp, err
		}
		after, sizeErr := logSize(ctx, lg, v)
		if sizeErr != nil || after <= before {
			return nil, err
		}
	}
}

// applyHead is the current trust document and, in the order in which they were
// asked, the checkpoint that each of its witnesses cosigned for this apply. The
// log can grow in between. A witness does not cosign a log that lacks entries
// it has seen. That says nothing about the checkpoints of the others, so the
// log has to be compared with each of them.
type applyHead struct {
	trust       *trust.Document
	trustDigest string
	checkpoints []*evidence.Checkpoint
}

// last is the checkpoint of the witness that was asked last.
func (h applyHead) last() *evidence.Checkpoint { return h.checkpoints[len(h.checkpoints)-1] }

func applyLogHead(ctx context.Context, st *store.Store, logDir, keys string, witnessFiles, witnessURLs []string, maxAge time.Duration) (applyHead, error) {
	_, raw, ok, err := st.CurrentTrust(ctx)
	if err != nil {
		return applyHead{}, err
	}
	if !ok {
		return applyHead{}, fmt.Errorf("no trust document")
	}
	env, err := evidence.ParseEnvelope(raw)
	if err != nil {
		return applyHead{}, fmt.Errorf("trust document: %w", err)
	}
	doc, err := trust.Parse(env.Payload)
	if err != nil {
		return applyHead{}, fmt.Errorf("trust document: %w", err)
	}
	logVer, err := evidence.LoadVerifier(keys)
	if err != nil {
		return applyHead{}, fmt.Errorf("log keys: %w", err)
	}
	if err := bindApplyLog(doc, logVer); err != nil {
		return applyHead{}, err
	}
	signer, err := evidence.LoadSigner(keys)
	if err != nil {
		return applyHead{}, fmt.Errorf("log keys: %w", err)
	}
	witnesses, err := applyWitnesses(doc, signer.Verifier(), witnessFiles, witnessURLs)
	if err != nil {
		return applyHead{}, err
	}
	// OpenLog would create a missing log.
	if _, err := os.Stat(filepath.Join(logDir, layout.CheckpointPath)); err != nil {
		return applyHead{}, fmt.Errorf("no log in %s: %w", safe(logDir), err)
	}
	lg, err := evidence.OpenLog(ctx, logDir, signer)
	if err != nil {
		return applyHead{}, err
	}
	defer func() { _ = lg.Close(ctx) }()
	var checkpoints []*evidence.Checkpoint
	var failed error
	for _, w := range witnesses {
		cp, err := w.cosignNow(ctx, lg, maxAge)
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("witness %s: %w", witnessName(w.attempt.VKey), err))
			continue
		}
		checkpoints = append(checkpoints, cp)
	}
	if failed != nil {
		return applyHead{}, failed
	}
	return applyHead{trust: doc, trustDigest: trust.Digest(env.Payload), checkpoints: checkpoints}, nil
}

// witnessToAsk is one witness of the trust document with its address.
type witnessToAsk struct {
	attempt  evidence.WitnessAttempt
	verifier *evidence.Verifier // trusts this witness only
}

// applyWitnesses pairs the files with the addresses. It requires every witness
// of the trust document: a revocation is known only to those that were shown
// the log after it, and the others still cosign an older copy.
func applyWitnesses(doc *trust.Document, logVer *evidence.Verifier, files, urls []string) ([]witnessToAsk, error) {
	listed := doc.WitnessPolicy().Eligible
	given := make(map[string]bool, len(files))
	out := make([]witnessToAsk, len(files))
	for i, file := range files {
		vkey, err := readVKey(file)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(listed, vkey) {
			return nil, errWitnessNotListed
		}
		if given[vkey] {
			return nil, usageError{"--witness names " + witnessName(vkey) + " twice"}
		}
		given[vkey] = true
		v, err := logVer.WithWitness(vkey)
		if err != nil {
			return nil, fmt.Errorf("--witness: %w", err)
		}
		client, err := witness.NewClient(urls[i], vkey)
		if err != nil {
			return nil, err
		}
		out[i] = witnessToAsk{evidence.WitnessAttempt{VKey: vkey, Cosigner: client}, v}
	}
	var missing []string
	for _, vkey := range listed {
		if !given[vkey] {
			missing = append(missing, witnessName(vkey))
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: the trust file also lists %s; pass --witness and --witness-url for every witness", errLogNotFresh, strings.Join(missing, ", "))
	}
	if len(out) == 0 {
		return nil, errWitnessNotListed
	}
	return out, nil
}

// cosignNow lets w cosign the log and checks that it did so just now.
func (w witnessToAsk) cosignNow(ctx context.Context, lg *evidence.Log, maxAge time.Duration) (*evidence.Checkpoint, error) {
	one := trust.WitnessPolicy{Required: 1, Eligible: []string{w.attempt.VKey}}
	cp, err := cosignHead(ctx, lg, w.verifier, one, w.attempt)
	if errors.Is(err, witness.ErrBehind) {
		return nil, fmt.Errorf("%w: %w", errLogNotFresh, err)
	}
	if err != nil {
		return nil, err
	}
	return cp, checkCosignedNow(cp, time.Now(), maxAge)
}

// witnessName is the name and key hash of a vkey, without the key itself.
func witnessName(vkey string) string {
	name, rest, _ := strings.Cut(vkey, "+")
	hash, _, _ := strings.Cut(rest, "+")
	return safe(name + "+" + hash)
}

// bindApplyLog requires --keys to be the log named by the trust document,
// the same check trustFrom applies on the scan and decision path.
func bindApplyLog(doc *trust.Document, logVer *evidence.Verifier) error {
	if doc.Log.Origin != logVer.Origin() {
		return fmt.Errorf("trust file is for log %s, this log is %s", doc.Log.Origin, logVer.Origin())
	}
	want := logVer.CheckpointVerifierKey()
	for _, k := range doc.Log.VKeys {
		if k == want {
			return nil
		}
	}
	return fmt.Errorf("trust file does not name this log's checkpoint key")
}

type storeApplyGate struct {
	ctx        context.Context
	store      *store.Store
	approvalID string
	target     string
	when       time.Time
	token      string
}

func (g storeApplyGate) AllowApply(repo string, patch []byte) error {
	if repo != g.target {
		abs, err := filepath.Abs(repo)
		if err != nil {
			return err
		}
		if abs != g.target {
			return fmt.Errorf("apply target %q", repo)
		}
	}
	return g.store.RecheckApplyApproved(g.ctx, g.approvalID, patch, g.target, g.when, g.token)
}

func loadMigrateFindings(findingsFile, cbomFile, evalFile string) ([]migrate.Finding, error) {
	if findingsFile != "" {
		if cbomFile != "" || evalFile != "" {
			return nil, usageError{"--findings cannot be combined with --cbom or --evaluation"}
		}
		raw, err := os.ReadFile(findingsFile) //nolint:gosec // G304: operator-supplied findings file
		if err != nil {
			return nil, err
		}
		return migrate.ParseFindings(raw)
	}
	if cbomFile == "" || evalFile == "" {
		return nil, usageError{"--findings or both --cbom and --evaluation are required"}
	}
	cbomRaw, err := os.ReadFile(cbomFile) //nolint:gosec // G304: operator-supplied CBOM
	if err != nil {
		return nil, err
	}
	evalRaw, err := os.ReadFile(evalFile) //nolint:gosec // G304: operator-supplied evaluation
	if err != nil {
		return nil, err
	}
	return migrate.FindingsFromScan(cbomRaw, evalRaw)
}
