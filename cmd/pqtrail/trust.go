package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

func cmdTrust(args []string, stdout io.Writer) error {
	var sub string
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "init":
		return cmdTrustInit(args, stdout)
	case "sign":
		return cmdTrustSign(args, stdout)
	case "update":
		return cmdTrustUpdate(args, stdout)
	case "verify":
		return cmdTrustVerify(args, stdout)
	default:
		return usageError{"need trust init, sign, update or verify"}
	}
}

// trustDraftFlags are the fields shared by init and update.
type trustDraftFlags struct {
	fs                                      *flag.FlagSet
	out, origin                             *string
	critical, maxDays                       *int
	logVKeys, timeSources                   stringList
	approver, id, issuer, subject, severity stringList
}

func newTrustDraftFlags(name string) *trustDraftFlags {
	d := &trustDraftFlags{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	d.out = d.fs.String("out", "", "trust payload to write")
	d.origin = d.fs.String("log-origin", "", "transparency log origin")
	d.critical = d.fs.Int("critical-approvers", 2, "approvers required for a critical finding")
	d.maxDays = d.fs.Int("max-days", 90, "longest approval, in days (1..90)")
	d.fs.Var(&d.logVKeys, "log-vkey", "file holding one log verifier key; repeatable")
	d.fs.Var(&d.timeSources, "time-source", "file holding one cosignature/v1 witness vkey; repeatable")
	d.fs.Var(&d.approver, "approver", "directory of an approver's public keys; repeatable")
	d.fs.Var(&d.id, "id", "approver id, in the same order as --approver")
	d.fs.Var(&d.issuer, "issuer", "approver OIDC issuer, in the same order as --approver")
	d.fs.Var(&d.subject, "subject", "approver OIDC subject, in the same order as --approver")
	d.fs.Var(&d.severity, "max-severity", "highest severity this approver may approve")
	return d
}

func (d *trustDraftFlags) document(args []string) (trust.Document, string, error) {
	pos, err := parse(d.fs, args)
	if err != nil {
		return trust.Document{}, "", err
	}
	if len(pos) != 0 || *d.out == "" || *d.origin == "" || len(d.logVKeys) == 0 {
		return trust.Document{}, "", usageError{"need --out, --log-origin, --log-vkey and the approver flags"}
	}
	approvers, err := collectApprovers(d.approver, d.id, d.issuer, d.subject, d.severity)
	if err != nil {
		return trust.Document{}, "", err
	}
	vkeys, err := readVKeys(d.logVKeys)
	if err != nil {
		return trust.Document{}, "", err
	}
	times, err := readVKeys(d.timeSources)
	if err != nil {
		return trust.Document{}, "", err
	}
	sources := make([]trust.TimeSource, len(times))
	for i, v := range times {
		sources[i] = trust.TimeSource{Type: "cosignature/v1", VKey: v}
	}
	doc := trust.Document{
		Log:         trust.Log{Origin: *d.origin, VKeys: vkeys},
		TimeSources: sources,
		Approvers:   approvers,
		Policy:      trust.Policy{CriticalApprovers: *d.critical, MaxDays: *d.maxDays},
	}
	return doc, *d.out, nil
}

func collectApprovers(dirs, ids, issuers, subjects, severities []string) ([]trust.Approver, error) {
	n := len(dirs)
	if n == 0 || n != len(ids) || n != len(issuers) || n != len(subjects) || n != len(severities) {
		return nil, usageError{"--approver, --id, --issuer, --subject and --max-severity must be repeated together, in the same order"}
	}
	out := make([]trust.Approver, n)
	for i := range dirs {
		a, err := trust.PublicApprover(dirs[i], ids[i], issuers[i], subjects[i], severities[i])
		if err != nil {
			return nil, err
		}
		out[i] = a
	}
	return out, nil
}

func readVKeys(paths []string) ([]string, error) {
	out := make([]string, len(paths))
	for i, path := range paths {
		f, err := os.Open(path) // #nosec G304 G703 -- the operator named this verifier-key file.
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, 8193))
		cerr := f.Close()
		if err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
		if len(data) > 8192 {
			return nil, fmt.Errorf("vkey file %s is longer than 8192 bytes", path)
		}
		s := strings.TrimSpace(string(data))
		if s == "" || strings.ContainsAny(s, "\r\n") {
			return nil, fmt.Errorf("vkey file %s: want one line", path)
		}
		out[i] = s
	}
	return out, nil
}

func cmdTrustInit(args []string, stdout io.Writer) error {
	doc, out, err := newTrustDraftFlags("trust init").document(args)
	if err != nil {
		return err
	}
	payload, err := trust.Init(doc)
	if err != nil {
		return err
	}
	if err := writeNewFile(out, payload); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "trust payload written to %s\nroot %s\n", safe(out), trust.Digest(payload))
	return nil
}

func cmdTrustUpdate(args []string, stdout io.Writer) error {
	d := newTrustDraftFlags("trust update")
	prev := d.fs.String("prev", "", "previous trust version (payload or signed envelope)")
	doc, out, err := d.document(args)
	if err != nil {
		return err
	}
	if *prev == "" {
		return usageError{"need --prev"}
	}
	raw, err := readLimited(*prev, 4<<20)
	if err != nil {
		return err
	}
	payload, err := trustPayload(raw)
	if err != nil {
		return err
	}
	next, err := trust.Update(payload, doc)
	if err != nil {
		return err
	}
	if err := writeNewFile(out, next); err != nil {
		return err
	}
	parsed, err := trust.Parse(next)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "trust payload written to %s\nversion %d\nprevious %s\n", safe(out), parsed.Version, parsed.PreviousDigest)
	return nil
}

func cmdTrustSign(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("trust sign", flag.ContinueOnError)
	in := fs.String("in", "", "canonical payload or envelope to sign")
	out := fs.String("out", "", "signed envelope to write")
	keys := fs.String("keys", "", "approver private key directory")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *in == "" || *out == "" || *keys == "" {
		return usageError{"need --in, --out and --keys"}
	}
	raw, err := readLimited(*in, 4<<20)
	if err != nil {
		return err
	}
	s, err := trust.LoadSigner(*keys)
	if err != nil {
		return err
	}
	env, err := trust.Sign(raw, s)
	if err != nil {
		return err
	}
	if err := writeNewFile(*out, env); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed %s\n  %s\n  %s\n", safe(*out), s.Ed25519KeyID(), s.MLDSAKeyID())
	return nil
}

func cmdTrustVerify(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("trust verify", flag.ContinueOnError)
	root := fs.String("trust-root", "", "out-of-band sha256 of version 1")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *root == "" || len(pos) == 0 {
		return usageError{"need --trust-root and the version files, version 1 first"}
	}
	envs := make([][]byte, len(pos))
	for i, path := range pos {
		envs[i], err = readLimited(path, 4<<20)
		if err != nil {
			return err
		}
	}
	if err := trust.VerifyChain(envs, *root); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "trust chain OK\nversions %d\nroot %s\n", len(envs), *root)
	return nil
}

// trustPayload returns the canonical trust payload inside a DSSE envelope,
// or data itself when it is already that payload.
func trustPayload(data []byte) ([]byte, error) {
	env, err := evidence.ParseEnvelope(data)
	if err == nil {
		if env.PayloadType != trust.PayloadType {
			return nil, fmt.Errorf("%w: payload type", trust.ErrMalformed)
		}
		if _, err := trust.Parse(env.Payload); err != nil {
			return nil, err
		}
		return env.Payload, nil
	}
	if _, err := trust.Parse(data); err != nil {
		return nil, err
	}
	return data, nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- the operator named this trust file.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}

func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 G703 -- the operator named this output file.
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return nil
}
