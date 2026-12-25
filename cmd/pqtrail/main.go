// Command pqtrail scans code for cryptography, evaluates it against
// versioned policies and records signed, logged evidence.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pqtrail/internal/cbom"
	bomcontext "pqtrail/internal/context"
	"pqtrail/internal/evalset"
	"pqtrail/internal/evidence"
	"pqtrail/internal/export/cbomkit"
	"pqtrail/internal/policy"
	"pqtrail/internal/roadmap"
	"pqtrail/internal/trust"
	"pqtrail/internal/verify"
	"pqtrail/internal/witness"
)

// version and commit are overridden by GoReleaser or make build ldflags.
var (
	version = "0.8.0-dev"
	commit  = "unknown"
)

const usage = `usage:
  pqtrail keygen [--keys DIR] [--origin NAME]
  pqtrail keygen --approver --keys DIR
  pqtrail scan [<repo>] [--keyfiles] [--tls-targets FILE] [--image ARCHIVE]... [--import CBOM]...
               (--profile NAME[@VERSION] | --policy NAME@VERSION [--policy ...]) --log DIR --out DIR [--keys DIR]
               [--context FILE] [--date YYYY-MM-DD] [--protection-need very-high]
               [--witness-url URL --witness VKEYFILE]
               [--decision FILE]... [--trust FILE]... [--trust-root sha256:HEX]
               [--include-generated]
  pqtrail request [--server URL] --log DIR --log-keys DIR --keys DIR --trust FILE --trust-root sha256:HEX
               --witness-url URL --witness VKEYFILE --out FILE
               --kind risk-acceptance|action --severity SEV --expires YYYY-MM-DD --reason TEXT
               (--fingerprint sha256:HEX | --action-type TYPE --parameters-digest sha256:HEX --target TEXT)
               [--deadline YYYY-MM-DD]
  pqtrail approve [--server URL] --log DIR --log-keys DIR --keys DIR --trust FILE --trust-root sha256:HEX
               --request FILE --out FILE
  pqtrail revoke [--server URL] --log DIR --log-keys DIR --keys DIR --trust FILE --trust-root sha256:HEX
               --request FILE --witness-url URL --witness VKEYFILE --out FILE
  pqtrail consume --server URL --token TOKEN --approval-id ID --parameters-digest sha256:HEX
  pqtrail migrate --repo DIR --out DIR (--findings FILE | --cbom FILE --evaluation FILE)
               [--playbooks DIR] [--client auto|rules|fake|ollama] [--ollama-url URL]
  pqtrail migrate apply --repo DIR --patch FILE --database-url URL --approval-id ID
               --log DIR (--witness VKEYFILE --witness-url URL)... [--keys DIR] [--max-age DURATION]
  pqtrail rescan --prev DIR --next DIR --log DIR --out DIR [--keys DIR]
  pqtrail hybrid --tls-targets FILE [--policy tr-02102-2@VERSION] [--policy-root DIR] [--date YYYY-MM-DD]
  pqtrail verify <bundle.json> --log DIR [--keys DIR] [--extract DIR]
               [--diff-statement FILE --prev-bundle FILE --new-bundle FILE]
               [--expect-target NAME] [--expect-commit HASH]
               [--reevaluate [--policy NAME@VERSION ...]]
               [--witness VKEYFILE]... [--max-age DURATION] [--allow-legacy]
               [--trust-root sha256:HEX] [--max-evidence-skew DURATION]
  pqtrail trust init --out FILE --log-origin ORIGIN --log-vkey FILE...
               --approver DIR --id ID --issuer URL --subject SUB --max-severity SEV
               [--time-source FILE]... [--critical-approvers N] [--max-days N]
  pqtrail trust sign --in FILE --out FILE --keys DIR
  pqtrail trust update --prev FILE --out FILE --log-origin ORIGIN --log-vkey FILE...
               --approver DIR --id ID --issuer URL --subject SUB --max-severity SEV
               [--time-source FILE]... [--critical-approvers N] [--max-days N]
  pqtrail trust verify --trust-root sha256:HEX FILE...
  pqtrail witness keygen --dir DIR --name NAME
  pqtrail witness serve --dir DIR --state FILE --log-keys DIR... [--init] [--listen ADDR]
  pqtrail export cbomkit --policy NAME@VERSION --out DIR [--date YYYY-MM-DD] [--source-commit HASH]
  pqtrail server migrate --database-url URL
  pqtrail server rebuild --database-url URL --log DIR
  pqtrail server serve [--listen ADDR] --issuer URL --audience AUD --database-url URL --ed25519 FILE --mldsa65 FILE --checkpoint FILE [--trust-root sha256:HEX] [--log DIR --log-keys DIR --witness-url URL] [--witness VKEYFILE]...
  pqtrail server idp [--listen ADDR] [--audience AUD] [--client-id ID]
  pqtrail version`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	ctx := context.Background()
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintf(stdout, "%s\ncommit %s\n", version, commit)
		return 0
	case "keygen":
		err = cmdKeygen(args[1:], stdout, stderr)
	case "scan":
		err = cmdScan(ctx, args[1:], stdout, stderr)
	case "request":
		err = cmdRequest(ctx, args[1:], stdout, stderr)
	case "approve":
		err = cmdApprove(ctx, args[1:], stdout, stderr)
	case "revoke":
		err = cmdRevoke(ctx, args[1:], stdout, stderr)
	case "consume":
		err = cmdConsume(ctx, args[1:], stdout, stderr)
	case "migrate":
		err = cmdMigrate(ctx, args[1:], stdout, stderr)
	case "rescan":
		err = cmdRescan(ctx, args[1:], stdout)
	case "hybrid":
		err = cmdHybrid(ctx, args[1:], stdout)
	case "verify":
		err = cmdVerify(ctx, args[1:], stdout, stderr)
	case "trust":
		err = cmdTrust(args[1:], stdout)
	case "witness":
		err = cmdWitness(ctx, args[1:], stdout, stderr)
	case "export":
		err = cmdExport(args[1:], stdout)
	case "server":
		err = cmdServer(ctx, args[1:], stdout)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "pqtrail: unknown command %q\n%s\n", args[0], usage)
		return 2
	}
	if err != nil {
		var ue usageError
		if errors.As(err, &ue) {
			fmt.Fprintf(stderr, "pqtrail %s: %s\n%s\n", args[0], safeLines(err.Error()), usage)
			return 2
		}
		fmt.Fprintf(stderr, "pqtrail %s: FAILED: %s\n", args[0], safeLines(err.Error()))
		return 1
	}
	return 0
}

type usageError struct{ msg string }

func (u usageError) Error() string { return u.msg }

// parse parses flags that may appear before or after positional arguments.
// A flag given with an empty value is an error (an unset CI variable must not
// switch a check off), except --protection-need, whose "" is documented.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageError{err.Error()}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			var empty error
			fs.Visit(func(f *flag.Flag) {
				if f.Value.String() == "" && f.Name != "protection-need" && empty == nil {
					empty = usageError{"--" + f.Name + " was given an empty value"}
				}
			})
			return pos, empty
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func sha256Digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

const defaultKeys = "pqtrail-keys"

func cmdKeygen(args []string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keys := fs.String("keys", defaultKeys, "key directory")
	origin := fs.String("origin", "", "log origin name (default pqtrail.local/log)")
	approver := fs.Bool("approver", false, "write an approver key pair (Ed25519 and ML-DSA-65); no log keys")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *approver {
		if *origin != "" {
			return usageError{"--approver does not take --origin"}
		}
		if err := trust.GenerateApproverKeys(*keys); err != nil {
			return err
		}
		s, err := trust.LoadSigner(*keys)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "approver keys written to %s (private files 0600)\n  %s\n  %s\n", safe(*keys), s.Ed25519KeyID(), s.MLDSAKeyID())
		return nil
	}
	if *origin == "" {
		err = evidence.GenerateKeys(*keys)
	} else {
		err = evidence.GenerateKeysWithOrigin(*keys, *origin)
	}
	if err != nil {
		return err
	}
	v, err := evidence.LoadVerifier(*keys)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "keys written to %s (private files 0600)\n  %s\n  %s\n  log origin %s\n", *keys, v.Ed25519KeyID(), v.MLDSA65KeyID(), v.Origin())
	return nil
}

func cmdScan(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	var pol stringList
	fs.Var(&pol, "policy", "policy NAME@VERSION, e.g. tr-02102-1@2026-01; repeatable")
	profileSpec := fs.String("profile", "", "policy profile NAME[@VERSION], e.g. de-finance; instead of --policy")
	ctxFile := fs.String("context", "", "operator context file (criticality, data shelf life, migration time)")
	logDir := fs.String("log", "", "transparency log directory")
	outDir := fs.String("out", "", "output directory")
	keys := fs.String("keys", defaultKeys, "key directory (pqtrail keygen)")
	date := fs.String("date", time.Now().UTC().Format("2006-01-02"), "evaluation date (UTC)")
	need := fs.String("protection-need", "", `"" or "very-high"`)
	gen := fs.Bool("include-generated", false, "also scan dist/, build/, out/ and *.min.js")
	policyRoot := fs.String("policy-root", locatePolicyRoot(), "directory containing policy bundles")
	keyFiles := fs.Bool("keyfiles", false, "also scan the key and certificate files of <repo>")
	tlsFile := fs.String("tls-targets", "", "allowlist of TLS servers that may be contacted (pqtrail-targets/v0.1)")
	var images, imports stringList
	fs.Var(&images, "image", "local container image archive or OCI directory; repeatable")
	fs.Var(&imports, "import", "CycloneDX CBOM of another tool; repeatable")
	witnessURL := fs.String("witness-url", "", "witness that cosigns the bundle checkpoint with its time")
	witnessKey := fs.String("witness", "", "witness.vkey of that witness")
	var decisions, trustFiles stringList
	fs.Var(&decisions, "decision", "logged decision envelope; repeatable, in bundle order")
	fs.Var(&trustFiles, "trust", "trust envelope, version 1 first; repeatable; required with --decision")
	trustRoot := fs.String("trust-root", "", "out-of-band sha256 of trust version 1; required with --decision")
	maxSkew := fs.Duration("max-evidence-skew", verify.DefaultMaxEvidenceSkew, "with decisions: how far the report's evidence time may lie before the witness time")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *maxSkew < 0 {
		return usageError{"--max-evidence-skew must not be negative"}
	}
	overridden := *date != time.Now().UTC().Format("2006-01-02")
	if overridden {
		fmt.Fprintf(stderr, "note: evaluation date %s is not today; it is recorded in the signed evaluation\n", *date)
	}
	noSource := *tlsFile == "" && len(images) == 0 && len(imports) == 0
	if len(pos) > 1 || len(pos) == 0 && noSource || len(pol) == 0 && *profileSpec == "" || *logDir == "" || *outDir == "" {
		return usageError{"need <repo> (or --tls-targets, --image, --import), --policy or --profile, --log and --out"}
	}
	if (*witnessURL == "") != (*witnessKey == "") {
		return usageError{"--witness-url and --witness go together"}
	}
	if len(decisions) > 0 && (*witnessURL == "" || len(trustFiles) == 0 || *trustRoot == "") {
		return usageError{"--decision needs --witness-url, --witness, --trust and --trust-root"}
	}
	if len(decisions) == 0 && (len(trustFiles) > 0 || *trustRoot != "") {
		return usageError{"--trust and --trust-root need --decision"}
	}
	if len(pol) > 0 && *profileSpec != "" {
		return usageError{"--profile and --policy exclude each other: a profile names all its policies"}
	}
	if *keyFiles && len(pos) == 0 {
		return usageError{"--keyfiles needs <repo>"}
	}
	if err := checkImageNames(images); err != nil {
		return err
	}
	var profile *evalset.Profile
	var refs []policy.Ref
	if *profileSpec != "" {
		if *policyRoot == "" {
			return errors.New("policy directory not found next to the pqtrail binary; pass --policy-root or set PQTRAIL_POLICY_ROOT")
		}
		profile, refs, err = evalset.LoadProfile(*policyRoot, *profileSpec)
	} else {
		refs, err = evalset.ParseRefs(pol)
	}
	if err != nil {
		return err
	}
	var repo string
	if len(pos) == 1 {
		if repo, err = realAbs(pos[0]); err != nil {
			return err
		}
		if !printable(filepath.Base(repo)) {
			return fmt.Errorf("the target directory name %q contains control or invisible characters; it would become part of the signed evidence", filepath.Base(repo))
		}
	}
	// Inputs that are directories are targets too.
	targets := []string{}
	if repo != "" {
		targets = append(targets, repo)
	}
	for _, p := range images {
		a, err := realAbs(p)
		if err != nil {
			return fmt.Errorf("--image: %w", err)
		}
		if st, err := os.Stat(a); err == nil && st.IsDir() {
			targets = append(targets, a)
		}
	}
	// Never write into the scanned repository. From here on the resolved paths
	// are used, so what was checked is what is written.
	for _, d := range []struct {
		name string
		path *string
	}{{"--out", outDir}, {"--log", logDir}, {"--keys", keys}} {
		a, err := realAbs(*d.path)
		if err != nil {
			return fmt.Errorf("%s: %w", d.name, err)
		}
		for _, t := range targets {
			if inside(a, t) {
				return fmt.Errorf("%s %s is inside the scanned repository or image; pqtrail never writes to the target", d.name, *d.path)
			}
		}
		*d.path = a
	}
	sources := sourceSet{keyfiles: *keyFiles, images: images, imports: imports}
	if *tlsFile != "" {
		if sources.tls, err = loadAllowlist(*tlsFile, repo); err != nil {
			return err
		}
	}
	var opCtx *bomcontext.File
	if *ctxFile != "" {
		base := repo
		if base == "" {
			// Without a repository there is no directory the file must be outside of.
			if base, err = os.MkdirTemp("", "pqtrail-context-"); err != nil {
				return err
			}
			defer func() { _ = os.Remove(base) }() // #nosec G703 -- the directory made just above
		}
		if opCtx, err = bomcontext.Load(*ctxFile, base); err != nil {
			return err
		}
	}
	signer, err := evidence.LoadSigner(*keys)
	if err != nil {
		return fmt.Errorf("load signing keys from %s (run pqtrail keygen): %w", *keys, err)
	}
	var cosigners []evidence.Cosigner
	var witnessFiles []string
	if *witnessURL != "" {
		vkey, err := readVKey(*witnessKey)
		if err != nil {
			return err
		}
		if _, err := signer.Verifier().WithWitness(vkey); err != nil {
			return fmt.Errorf("--witness: %w", err)
		}
		c, err := witness.NewClient(*witnessURL, vkey)
		if err != nil {
			return err
		}
		cosigners, witnessFiles = []evidence.Cosigner{c}, []string{*witnessKey}
	}

	cfg := scanConfig{repo: repo, policies: refs, profile: profile, policyRoot: *policyRoot, scanner: locateScanner(),
		date: *date, dateOverridden: overridden, protectionNeed: *need, context: opCtx, includeGen: *gen, warn: stderr, sources: sources}
	a, err := Produce(ctx, cfg)
	if err != nil {
		return err
	}
	var decided *decisionSet
	if len(decisions) > 0 {
		decided, err = prepareDecisions(ctx, a, cfg, signer, cosigners, witnessFiles, *logDir, decisions, trustFiles, *trustRoot, stderr)
		if err != nil {
			return err
		}
	}
	b, set := a.Eval.BOM, a.Eval.Set
	carried := map[string][]byte{"cbom": a.CBOM, "evaluation": a.Eval.JSON, "report": a.Report}
	if err := evidence.CheckArtifactSize(carried); err != nil {
		return err
	}
	if a.Commit != "" && repo != "" && gitDirOutside(repo) {
		fmt.Fprintf(stderr, "note: the target's .git points outside the target; commit %s was read from there\n", safe(a.Commit))
	}

	// Statements.
	cbomSt, err := evidence.NewCBOMStatement(a.CBOMDigest, evidence.CBOMPredicate{
		Format: "CycloneDX", SpecVersion: cbom.SpecVersion,
		Scanner: evidence.Tool{Name: "pqtrail", Version: version + " / " + scannerVersion(b)},
		Target:  a.Target, Commit: a.Commit, CBOMDigest: a.CBOMDigest,
	})
	if err != nil {
		return err
	}
	total := map[string]int{}
	var evals []evidence.PolicyEvaluation
	for _, r := range set.Results {
		fc := severityCounts(r)
		for k, n := range fc {
			total[k] += n
		}
		rd, err := policy.ResultDigest(r)
		if err != nil {
			return err
		}
		evals = append(evals, evidence.PolicyEvaluation{Policy: r.Policy, PolicyVersion: r.PolicyVersion,
			PolicyDigest: r.PolicyDigest, ResultDigest: rd, FindingCounts: fc})
	}
	evalSt, err := evidence.NewEvaluationStatement(a.Eval.Digest, a.CBOMDigest, evidence.EvaluationPredicate{
		Engine: set.Results[0].Engine, EngineVersion: set.Results[0].EngineVersion,
		EvaluationDate: set.Results[0].EvaluationDate, DateOverridden: overridden,
		ContextDigest: set.ContextDigest, Evaluations: evals, Profile: predicateProfile(set.Profile),
	})
	if err != nil {
		return err
	}
	repPred := evidence.ReportPredicate{
		Generator: evidence.Tool{Name: "pqtrail", Version: version}, Format: "markdown",
		ResultDigest: a.Eval.Digest, ReportDigest: a.ReportDigest,
	}
	if decided != nil {
		repPred.DecisionsDigest, err = decisionsDigest(decided.envs)
		if err != nil {
			return err
		}
		repPred.EvidenceTime = decided.when.UTC().Format(time.RFC3339)
	}
	repSt, err := evidence.NewReportStatement(a.ReportDigest, a.Eval.Digest, repPred)
	if err != nil {
		return err
	}

	lg, err := evidence.OpenLog(ctx, *logDir, signer)
	if err != nil {
		return err
	}
	var inputs []evidence.BundleInput
	for _, s := range []struct {
		name string
		st   *evidence.Statement
	}{{"cbom", cbomSt}, {"evaluation", evalSt}, {"report", repSt}} {
		env, err := evidence.Sign(signer, s.st)
		if err != nil {
			_ = lg.Close(ctx)
			return err
		}
		idx, err := lg.AppendEnvelope(ctx, env)
		if err != nil {
			_ = lg.Close(ctx)
			return err
		}
		inputs = append(inputs, evidence.BundleInput{Name: s.name, Envelope: env, LogIndex: idx})
	}
	var bundle []byte
	if decided == nil {
		bundle, err = evidence.BuildBundle(ctx, lg, inputs, carried, cosigners...)
	} else {
		din := make([]evidence.DecisionInput, len(decided.envs))
		for i := range decided.envs {
			din[i] = evidence.DecisionInput{Envelope: decided.envs[i], LogIndex: decided.indexes[i], Checkpoint: decided.older[i]}
		}
		bundle, err = evidence.BuildDecisionBundle(ctx, lg, inputs, carried, din, decided.rawTrust, cosigners...)
	}
	if cerr := lg.Close(ctx); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return err
	}

	// Evidence that does not verify must not be handed out.
	v, err := evidence.LoadVerifier(*keys)
	if err != nil {
		return err
	}
	if v, err = withWitnesses(v, witnessFiles); err != nil {
		return err
	}
	ver, err := evidence.VerifyBundle(ctx, bundle, *logDir, v)
	if err != nil {
		return fmt.Errorf("the new evidence does not verify: %w", err)
	}
	if _, _, err := checkedEvaluation(ver); err != nil {
		return fmt.Errorf("the new evidence does not verify: %w", err)
	}
	var notes, warnings []string
	var checks []verify.Check
	if decided != nil {
		if err := checkNewDecisions(decided, ver, *maxSkew); err != nil {
			return fmt.Errorf("the new evidence does not verify, nothing was written: %w", err)
		}
		if err := checkLoggedRevocations(ctx, ver, *logDir, *trustRoot, v); err != nil {
			return fmt.Errorf("the new evidence does not verify, nothing was written: %w; pass the revocation with --decision", err)
		}
		repeated, legacy, err := checkLoggedConsumptions(ctx, ver, *logDir, *trustRoot, v)
		if err != nil {
			return fmt.Errorf("the new evidence does not verify, nothing was written: %w", err)
		}
		reason, n, err := decisionSetVerdict(ver, *trustRoot, v, *policyRoot, set)
		if err != nil {
			return fmt.Errorf("the new evidence does not verify, nothing was written: %w", err)
		}
		notes, warnings, checks = append(n, repeated...), legacy, decisionValidity(nil, "", reason)
	}

	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		"cbom.json": a.CBOM, "evaluation.json": a.Eval.JSON, "report.md": a.Report, "bundle.json": bundle,
		"roadmap.json": a.RoadmapJSON, "roadmap.md": roadmap.Markdown(a.Roadmap),
	} {
		if err := os.WriteFile(filepath.Join(*outDir, name), data, 0o644); err != nil { // #nosec G306 G703 -- public evidence, user-named directory
			return err
		}
	}
	assets := len(cbom.CryptoAssets(b))
	fmt.Fprintf(stdout, "scanned %s (commit %s)\n  crypto assets: %d\n  findings: %s\n  cbom %s\n  result %s\n  wrote %s/{cbom.json,evaluation.json,report.md,roadmap.json,roadmap.md,bundle.json}\n",
		safe(a.Target), orNone(a.Commit), assets, counts(total), a.CBOMDigest, a.Eval.Digest, *outDir)
	printNotes(stdout, notes, warnings)
	// The bundle stays as evidence that the decision no longer holds, but the
	// exit code is the one verify gives for it.
	if err := failedChecks(checks); err != nil {
		return fmt.Errorf("%w; the evidence was written to %s", err, safe(*outDir))
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func predicateProfile(p *evalset.Profile) *evidence.EvaluationProfile {
	if p == nil {
		return nil
	}
	return &evidence.EvaluationProfile{Name: p.Name, Version: p.Version, Digest: p.Digest}
}

// cmdExport writes one policy as a bundle for another tool's policy engine.
func cmdExport(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	pol := fs.String("policy", "", "policy NAME@VERSION")
	outDir := fs.String("out", "", "new or empty output directory")
	date := fs.String("date", time.Now().UTC().Format("2006-01-02"), "evaluation date fixed in the exported bundle (UTC)")
	sourceCommit := fs.String("source-commit", "", "full pqtrail commit hash (40 lower-case hex digits) to name in the exported README")
	policyRoot := fs.String("policy-root", locatePolicyRoot(), "directory containing policy bundles")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || pos[0] != "cbomkit" || *pol == "" || *outDir == "" {
		return usageError{"need the format cbomkit, --policy and --out"}
	}
	// An empty value is most likely an unset shell variable: do not silently
	// export a README without the commit.
	emptyCommit := false
	fs.Visit(func(f *flag.Flag) { emptyCommit = emptyCommit || f.Name == "source-commit" && *sourceCommit == "" })
	if emptyCommit {
		return usageError{"--source-commit is empty"}
	}
	if *policyRoot == "" {
		return errors.New("policy directory not found next to the pqtrail binary; pass --policy-root")
	}
	ref, err := policy.ParseRef(*pol)
	if err != nil {
		return err
	}
	files, err := cbomkit.Export(*policyRoot, ref, cbomkit.Options{EvaluationDate: *date, SourceCommit: *sourceCommit})
	if err != nil {
		return err
	}
	if err := cbomkit.WriteDir(*outDir, files); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "exported %s for CBOMkit's OPA interface to %s (%d files)\n  evaluation date fixed at %s; deadlines and context are not carried over, see the notes in the bundle\n", ref, *outDir, len(files), *date)
	return nil
}

func cmdVerify(ctx context.Context, args []string, stdout, _ io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	logDir := fs.String("log", "", "transparency log directory")
	keys := fs.String("keys", defaultKeys, "directory with trusted public keys (*.pub, checkpoint.vkey)")
	reeval := fs.Bool("reevaluate", false, "re-run the policy evaluation and compare result digests")
	var pol stringList
	fs.Var(&pol, "policy", "with --reevaluate: require these policies NAME@VERSION (repeatable; default: the recorded ones)")
	extract := fs.String("extract", "", "write the verified artifacts (cbom.json, evaluation.json, report.md) from the bundle to DIR, which must be new or empty")
	policyRoot := fs.String("policy-root", locatePolicyRoot(), "directory containing policy bundles")
	expCommit := fs.String("expect-commit", "", "fail unless the signed CBOM statement names this commit")
	expTarget := fs.String("expect-target", "", "fail unless the signed CBOM statement names this target")
	var witnesses stringList
	fs.Var(&witnesses, "witness", "witness.vkey of a trusted witness; its cosignature becomes required; repeatable")
	maxAge := fs.Duration("max-age", 0, "with --witness: fail if the witness time is older than this by the local clock")
	allowLegacy := fs.Bool("allow-legacy", false, "also accept v0.1 bundles (no post-quantum checkpoint signature, no time)")
	trustRoot := fs.String("trust-root", "", "out-of-band sha256 of trust version 1; required when the bundle carries decisions")
	diffStmt := fs.String("diff-statement", "", "signed and logged rescan-diff statement.dsse.json to check against two bundles")
	prevBundle := fs.String("prev-bundle", "", "previous scan bundle.json")
	newBundle := fs.String("new-bundle", "", "new scan bundle.json")
	maxSkew := fs.Duration("max-evidence-skew", verify.DefaultMaxEvidenceSkew, "with decisions: how far the report's evidence time may lie before the witness time")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *diffStmt != "" || *prevBundle != "" || *newBundle != "" {
		if err := onlyDiffOptions(fs, pos); err != nil {
			return err
		}
		return verifyDiffCLI(ctx, stdout, *logDir, *keys, witnesses, *diffStmt, *prevBundle, *newBundle)
	}
	if *maxSkew < 0 {
		return usageError{"--max-evidence-skew must not be negative"}
	}
	if len(pos) != 1 || *logDir == "" {
		return usageError{"need <bundle.json> and --log"}
	}
	if *extract != "" {
		if err := checkNewDir(*extract); err != nil {
			return err
		}
	}
	if *maxAge < 0 || *maxAge > 0 && len(witnesses) == 0 {
		return usageError{"--max-age needs a positive duration and --witness"}
	}
	if len(pol) > 0 && !*reeval {
		return usageError{"--policy is only checked together with --reevaluate"}
	}
	raw, err := os.ReadFile(pos[0]) // #nosec G703 G304 -- user-named input file
	if err != nil {
		return err
	}
	v, err := evidence.LoadVerifier(*keys)
	if err != nil {
		return fmt.Errorf("load trusted public keys from %s: %w", *keys, err)
	}
	if v, err = withWitnesses(v, witnesses); err != nil {
		return err
	}
	if *allowLegacy {
		v = v.AllowLegacy()
	}
	ver, checks, paths, err := evidence.ReportBundle(ctx, raw, *logDir, v)
	switch {
	case errors.Is(err, evidence.ErrLegacyBundle):
		printVerifyReport(stdout, checks, paths)
		return fmt.Errorf("%w; use --allow-legacy to accept it", err)
	case errors.Is(err, evidence.ErrUnknownSignature):
		printVerifyReport(stdout, checks, paths)
		return fmt.Errorf("%w; if it is a witness you trust, pass --witness", err)
	case err != nil:
		printVerifyReport(stdout, checks, paths)
		return err
	}
	if age := time.Since(ver.Time); *maxAge > 0 && age > *maxAge {
		printVerifyReport(stdout, checks, paths)
		return fmt.Errorf("witness time %s is older than --max-age %s", ver.Time.Format(time.RFC3339), *maxAge)
	}
	if err := checkExpected(ver, *expTarget, *expCommit); err != nil {
		printVerifyReport(stdout, checks, paths)
		return err
	}
	pred, set, err := checkedEvaluation(ver)
	if err != nil {
		printVerifyReport(stdout, checks, paths)
		return err
	}
	err = checkDecisionSet(ver, *trustRoot, v, *policyRoot, set, *maxSkew)
	if err == nil {
		err = checkLoggedRevocations(ctx, ver, *logDir, *trustRoot, v)
	}
	var repeated, warnings []string
	if err == nil {
		repeated, warnings, err = checkLoggedConsumptions(ctx, ver, *logDir, *trustRoot, v)
	}
	if err != nil {
		if len(ver.Decisions) > 0 {
			checks = markDecisionFailure(checks, ver, *trustRoot, v, err)
		}
		printVerifyReport(stdout, checks, paths)
		return err
	}
	var notes []string
	if len(ver.Decisions) == 0 {
		checks = verify.SetCheck(checks, verify.CheckTrustChain, verify.CheckUnchecked, "", "")
		checks = verify.SetCheck(checks, verify.CheckDecisionValidity, verify.CheckUnchecked, "", "")
	} else {
		checks = verify.SetCheck(checks, verify.CheckTrustChain, verify.CheckPassed, *trustRoot, "")
		keyID := decisionValidityKeyID(ver)
		var reason string
		reason, notes, err = decisionSetVerdict(ver, *trustRoot, v, *policyRoot, set)
		if err != nil {
			checks = verify.SetCheck(checks, verify.CheckDecisionValidity, verify.CheckFailed, keyID, err.Error())
			printVerifyReport(stdout, checks, paths)
			return err
		}
		notes = append(notes, repeated...)
		checks = decisionValidity(checks, keyID, reason)
	}
	printVerifyReport(stdout, checks, paths)
	printNotes(stdout, notes, warnings)
	if len(ver.Decisions) == 0 {
		fmt.Fprintf(stdout, "OK signatures: Ed25519 (%s) and ML-DSA-65 (%s) on all %d envelopes\n", v.Ed25519KeyID(), v.MLDSA65KeyID(), len(ver.Entries))
	} else {
		fmt.Fprintf(stdout, "OK signatures: Ed25519 (%s) and ML-DSA-65 (%s) on cbom, evaluation and report; %d decision entries are in the log\n", v.Ed25519KeyID(), v.MLDSA65KeyID(), len(ver.Decisions))
	}
	printLogAndTime(ver, v.Origin(), *logDir, stdout)
	fmt.Fprintf(stdout, "   cbom %s\n   result %s\n   report %s\n", ver.CBOMDigest, ver.ResultDigest, ver.ReportDigest)
	if err := printSignedContext(ver, pred, set, stdout); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "   note: only the bundle is verified; files next to it (e.g. out/report.md) are not. Use --extract to obtain the verified artifacts.")
	if !*reeval {
		fmt.Fprintln(stdout, "   note: the evaluation was not repeated and the report text was not reproduced; use --reevaluate")
	} else {
		if *policyRoot == "" {
			return errors.New("reevaluate: policy directory not found next to the pqtrail binary; pass --policy-root")
		}
		if err := reevaluate(ctx, ver, pred, set, *policyRoot, pol, *trustRoot, v, stdout); err != nil {
			return err
		}
	}
	// Last gate: a failed check fails the command, and nothing is extracted.
	if err := failedChecks(checks); err != nil {
		return err
	}
	if *extract == "" {
		return nil
	}
	return extractArtifacts(ver, *extract, stdout)
}

// onlyDiffOptions refuses what a --diff-statement run would not apply.
func onlyDiffOptions(fs *flag.FlagSet, pos []string) error {
	ignored := slices.Clone(pos)
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "diff-statement", "prev-bundle", "new-bundle", "log", "keys", "witness":
		default:
			ignored = append(ignored, "--"+f.Name)
		}
	})
	if len(ignored) == 0 {
		return nil
	}
	return usageError{"--diff-statement checks only the diff statement; it cannot be combined with " + strings.Join(ignored, ", ")}
}

// checkNewDir refuses an --extract target that holds anything, so that old
// files are never taken for the extracted ones. The working directory is
// refused because the rename would replace it under the caller's shell.
func checkNewDir(dir string) error {
	info, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return usageError{fmt.Sprintf("--extract %s is not a directory", dir)}
	}
	if wd, err := os.Stat("."); err == nil && os.SameFile(wd, info) {
		return usageError{"--extract cannot be the working directory; name a new one"}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return usageError{fmt.Sprintf("--extract %s is not empty; name a new or empty directory", dir)}
	}
	return nil
}

// failedChecks names every check that failed, or returns nil.
func failedChecks(checks []verify.Check) error {
	var failed []string
	for _, c := range checks {
		if c.Result != verify.CheckFailed {
			continue
		}
		name := c.Name
		if c.Code != "" {
			name += " (" + c.Code + ")"
		}
		failed = append(failed, name)
	}
	if len(failed) == 0 {
		return nil
	}
	return fmt.Errorf("failed checks: %s", strings.Join(failed, ", "))
}

// extractArtifacts writes the verified artifacts, all or none.
func extractArtifacts(ver *evidence.Verified, dir string, stdout io.Writer) error {
	files := map[string][]byte{}
	for name, file := range map[string]string{"cbom": "cbom.json", "evaluation": "evaluation.json", "report": "report.md"} {
		data, ok := ver.Artifacts[name]
		if !ok {
			return fmt.Errorf("extract: bundle carries no %s artifact", name)
		}
		files[file] = data
	}
	if err := writeNewDir(dir, files); err != nil {
		return fmt.Errorf("extract: %w", err)
	}
	fmt.Fprintf(stdout, "   extracted verified artifacts to %s\n", dir)
	return nil
}

// writeNewDir writes files to a staging directory next to dir and renames it
// to dir, which must be missing or empty. After an error dir is as it was. An
// existing dir keeps its mode; its parent must be writable for the rename.
func writeNewDir(dir string, files map[string][]byte) (err error) {
	if dir, err = filepath.Abs(dir); err != nil {
		return err
	}
	var mode fs.FileMode
	if target, err := filepath.EvalSymlinks(dir); err == nil {
		dir = target
		info, err := os.Stat(dir)
		if err != nil {
			return err
		}
		mode = info.Mode().Perm()
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".pqtrail-extract-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	stage := filepath.Join(tmp, "out")
	if err := os.Mkdir(stage, 0o750); err != nil {
		return err
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(stage, name), data, 0o644); err != nil { // #nosec G306 G703 -- public evidence, user-named directory
			return err
		}
	}
	if mode != 0 { // Mkdir would apply the umask
		if err := os.Chmod(stage, mode); err != nil {
			return err
		}
	}
	// os.Rename refuses every existing directory. The system call replaces an
	// empty one in the same step and fails on any other target.
	return syscall.Rename(stage, dir)
}

func printChecks(stdout io.Writer, checks []verify.Check) {
	for _, c := range checks {
		fmt.Fprintf(stdout, "check %s %s key=%s code=%s\n", c.Name, c.Result, c.KeyID, c.Code)
	}
}

func printVerifyReport(stdout io.Writer, checks []verify.Check, paths []verify.InclusionPath) {
	printChecks(stdout, checks)
	for _, p := range paths {
		fmt.Fprintf(stdout, "path %s leafIndex=%d treeSize=%d leafHash=%s computedRoot=%s checkpointRoot=%s\n",
			p.Entry, p.LeafIndex, p.TreeSize, p.LeafHash, p.ComputedRoot, p.CheckpointRoot)
	}
}

// printLogAndTime says what the checkpoint signatures and witness times show.
func printLogAndTime(ver *evidence.Verified, origin, logDir string, stdout io.Writer) {
	sigs := "Ed25519 and ML-DSA-65 checkpoint signatures"
	if ver.Legacy {
		sigs = "LEGACY v0.1 bundle: Ed25519-only checkpoint signature"
	}
	fmt.Fprintf(stdout, "OK log: inclusion proofs, %s (%s) and consistency with the log in %s\n", sigs, safe(origin), safe(logDir))
	if len(ver.Checkpoint.Witnesses) == 0 {
		fmt.Fprintln(stdout, "   no trusted time: no witness was given; no independent witness has confirmed this log")
		return
	}
	for _, w := range ver.Checkpoint.Witnesses {
		fmt.Fprintf(stdout, "OK time: witness %s cosigned the checkpoint at %s\n", safe(w.Name), w.Time.Format(time.RFC3339))
	}
	fmt.Fprintf(stdout, "   valid as of %s; later log entries are not visible here. That the witness is run by someone other than the log operator cannot be checked by this tool.\n", ver.Time.Format(time.RFC3339))
}

// checkExpected compares the signed target and commit with what the caller
// expects; "" means not checked.
func checkExpected(ver *evidence.Verified, target, commit string) error {
	st := ver.Statements["cbom"]
	if st == nil {
		return errors.New("no cbom statement")
	}
	var p evidence.CBOMPredicate
	if err := st.DecodePredicate(&p); err != nil {
		return err
	}
	if target != "" && p.Target != target {
		return fmt.Errorf("bundle is about target %q, expected %q", p.Target, target)
	}
	if commit != "" && p.Commit != commit {
		return fmt.Errorf("bundle is about commit %q, expected %q", orNone(p.Commit), commit)
	}
	return nil
}

// printSignedContext shows what the signed statements claim, so an old or
// unrelated bundle cannot be passed off as the current one unnoticed.
func printSignedContext(ver *evidence.Verified, ep *evidence.EvaluationPredicate, set *evalset.Set, stdout io.Writer) error {
	var cp evidence.CBOMPredicate
	if err := ver.Statements["cbom"].DecodePredicate(&cp); err != nil {
		return fmt.Errorf("cbom predicate: %w", err)
	}
	date := safe(ep.EvaluationDate)
	if ep.DateOverridden {
		date += " (set by the operator, not the day of the scan)"
	}
	fmt.Fprintf(stdout, "signed context:\n   target %s, commit %s, scanner %s\n   engine %s %s, evaluation date %s\n   context %s\n",
		strconv.Quote(cp.Target), safe(orNone(cp.Commit)), safe(cp.Scanner.Name+" "+cp.Scanner.Version),
		safe(ep.Engine), safe(ep.EngineVersion), date, safe(orNone(ep.ContextDigest)))
	if set == nil {
		fmt.Fprintln(stdout, "   WARNING: the bundle carries no evaluation artifact; the counts below are the producer's claim and were not checked")
	} else {
		c, err := contextSummary(set)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "   context applied: %s\n", c)
	}
	if p := ep.Profile; p != nil {
		fmt.Fprintf(stdout, "   profile %s@%s (%s)\n", safe(p.Name), safe(p.Version), safe(p.Digest))
	}
	for _, e := range ep.Evaluations {
		fmt.Fprintf(stdout, "   policy %s@%s (%s), findings %s\n", safe(e.Policy), safe(e.PolicyVersion), safe(e.PolicyDigest), counts(e.FindingCounts))
	}
	for _, l := range skipped(ver.Artifacts["cbom"]) {
		fmt.Fprintf(stdout, "   scan coverage: %s\n", safe(l))
	}
	return nil
}

// checkSet compares the evaluation artifact with the signed predicate.
func checkSet(set *evalset.Set, p *evidence.EvaluationPredicate) error {
	first := set.Results[0]
	if set.ContextDigest != p.ContextDigest || first.EvaluationDate != p.EvaluationDate ||
		first.Engine != p.Engine || first.EngineVersion != p.EngineVersion || len(set.Results) != len(p.Evaluations) {
		return errors.New("evaluation artifact disagrees with the signed statement")
	}
	if !reflect.DeepEqual(predicateProfile(set.Profile), p.Profile) {
		return errors.New("evaluation artifact disagrees with the signed statement about the profile")
	}
	for i, r := range set.Results {
		e := p.Evaluations[i]
		d, err := policy.ResultDigest(r)
		if err != nil {
			return err
		}
		if r.Policy != e.Policy || r.PolicyVersion != e.PolicyVersion || r.PolicyDigest != e.PolicyDigest || d != e.ResultDigest ||
			!maps.Equal(severityCounts(r), e.FindingCounts) {
			return fmt.Errorf("evaluation artifact disagrees with the signed statement for policy %s", r.Policy)
		}
	}
	return nil
}

func reevaluate(ctx context.Context, ver *evidence.Verified, pred *evidence.EvaluationPredicate, set *evalset.Set, policyRoot string, override []string, trustRoot string, v *evidence.Verifier, stdout io.Writer) error {
	cbomBytes, ok := ver.Artifacts["cbom"]
	if !ok {
		return errors.New("reevaluate: bundle carries no CBOM artifact")
	}
	if set == nil {
		return errors.New("reevaluate: bundle carries no evaluation artifact")
	}
	if len(override) > 0 {
		want, err := evalset.ParseRefs(override)
		if err != nil {
			return fmt.Errorf("reevaluate: %w", err)
		}
		if !slices.Equal(want, set.Refs()) {
			return fmt.Errorf("reevaluate: policies %v requested but the evidence was produced with %v; a result from a different policy version is not comparable", want, set.Refs())
		}
	}
	out, err := set.Reproduce(ctx, policyRoot, cbomBytes, ver.CBOMDigest)
	if err != nil {
		return fmt.Errorf("reevaluate: %w", err)
	}
	if out.Digest != ver.ResultDigest {
		return fmt.Errorf("reevaluate: result digest %s differs from the signed %s", out.Digest, ver.ResultDigest)
	}
	fmt.Fprintf(stdout, "OK reevaluate: %v (engine %s %s, date %s, context %s) reproduces result %s\n",
		set.Refs(), pred.Engine, pred.EngineVersion, pred.EvaluationDate, set.ContextDigest, out.Digest)
	if err := reproduceReport(ver, out, pred, policyRoot, trustRoot, v, stdout); err != nil {
		return fmt.Errorf("reevaluate: %w", err)
	}
	return nil
}
