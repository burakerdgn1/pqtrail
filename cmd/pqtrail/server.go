package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"

	"pqtrail/internal/evidence"
	"pqtrail/internal/httpapi"
	"pqtrail/internal/idp"
	"pqtrail/internal/store"
)

func cmdServer(ctx context.Context, args []string, stdout io.Writer) error {
	var sub string
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "migrate":
		return cmdServerMigrate(ctx, args, stdout)
	case "rebuild":
		return cmdServerRebuild(ctx, args, stdout)
	case "serve":
		return cmdServerServe(ctx, args, stdout)
	case "idp":
		return cmdServerIDP(ctx, args, stdout)
	case "":
		return usageError{"need migrate, rebuild, serve, or idp"}
	default:
		return usageError{"unknown server command " + sub}
	}
}

func cmdServerIDP(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("server idp", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8081", "loopback listen address")
	audience := fs.String("audience", "pqtrail", "OIDC audience")
	clientID := fs.String("client-id", "pqtrail-ui", "OIDC client id")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return usageError{"listen must be host:port"}
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return usageError{"idp listen address must be loopback"}
	}
	prov, err := idp.New(idp.Config{Audience: *audience, ClientID: *clientID, Now: time.Now})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	prov.SetIssuer("http://" + ln.Addr().String())
	fmt.Fprintf(stdout, "idp listening %s\n", ln.Addr())
	hs := &http.Server{
		Handler:           prov.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- hs.Serve(ln) }()
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shut)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func cmdServerServe(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("server serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8080", "listen address")
	issuer := fs.String("issuer", "", "OIDC issuer URL")
	audience := fs.String("audience", "", "OIDC audience")
	dsn := fs.String("database-url", "", "application database URL")
	edPath := fs.String("ed25519", "", "log Ed25519 public key PEM")
	mlPath := fs.String("mldsa65", "", "log ML-DSA-65 public key PEM")
	cpPath := fs.String("checkpoint", "", "log checkpoint verifier key")
	trustRoot := fs.String("trust-root", "", "out-of-band sha256 of trust version 1")
	logDir := fs.String("log", "", "transparency log directory")
	logKeysDir := fs.String("log-keys", "", "log private key directory")
	witnessURL := fs.String("witness-url", "", "witness URL asked for consume time")
	var witnesses stringList
	fs.Var(&witnesses, "witness", "witness.vkey of a trusted witness; its cosignature is accepted and any other witness line is rejected; repeatable")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *issuer == "" {
		return usageError{"need --issuer"}
	}
	if *audience == "" {
		return usageError{"need --audience"}
	}
	if *dsn == "" {
		return usageError{"need --database-url"}
	}
	if *edPath == "" || *mlPath == "" || *cpPath == "" {
		return usageError{"need --ed25519, --mldsa65, and --checkpoint"}
	}
	keys, err := scanKeys(*edPath, *mlPath, *cpPath, *trustRoot, witnesses)
	if err != nil {
		return err
	}
	if err := checkServeWitnesses(keys); err != nil {
		return err
	}
	st, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer st.Close()
	// Any one of these missing leaves SignConsumption and WitnessTime nil, so consume returns 503.
	// Configured --witness keys are attempts against this one URL. The trust file's
	// timeSources are the eligible set; one of those cosignatures is enough.
	var consumption *serveLog
	if *logDir != "" && *logKeysDir != "" && *witnessURL != "" {
		if len(witnesses) == 0 {
			return usageError{"need --witness"}
		}
		consumption, err = openServeLog(ctx, *logDir, *logKeysDir, *witnessURL, keys, st)
		if err != nil {
			return err
		}
		if err := reconcileOpenLog(ctx, st, consumption.lg); err != nil {
			return err
		}
		// Shows the witness what it has not seen yet: the server stopped before
		// a cosignature, the witness was away, or an older version logged it.
		if err := consumption.keepAtStart(ctx, stdout); err != nil {
			return err
		}
		defer func() {
			shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = consumption.Close(shut)
		}()
	}
	backed := postgresInventory{Store: st}
	cfg := httpapi.Config{
		Issuer:    *issuer,
		Audience:  *audience,
		Now:       time.Now,
		Directory: backed,
		Resources: backed,
		Inventory: backed,
		Approvals: st,
		Keys:      keys,
	}
	if consumption != nil {
		consumption.configure(&cfg, stdout)
	}
	api, err := httpapi.New(cfg)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "listening %s\n", ln.Addr())
	hs := &http.Server{
		Handler:           api.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- hs.Serve(ln) }()
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shut)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func cmdServerMigrate(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("server migrate", flag.ContinueOnError)
	dsn := fs.String("database-url", "", "admin database URL")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *dsn == "" {
		return usageError{"need --database-url"}
	}
	if err := store.Migrate(ctx, *dsn); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "schema version %d\n", store.SchemaVersion)
	return nil
}

func cmdServerRebuild(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("server rebuild", flag.ContinueOnError)
	dsn := fs.String("database-url", "", "application database URL")
	logDir := fs.String("log", "", "transparency log directory")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageError{"unexpected arguments"}
	}
	if *dsn == "" {
		return usageError{"need --database-url"}
	}
	if *logDir == "" {
		return usageError{"need --log"}
	}
	entries, err := logEntries(ctx, *logDir)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer st.Close()
	applied, err := st.Rebuild(ctx, entries)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "rebuilt %d\n  counted as applied: %d consumed patch approvals; migrate apply refuses them\n", len(entries), applied)
	return nil
}

// maxLogEntries matches the evidence package bound for a linear local read.
const maxLogEntries = 100000

func logEntries(ctx context.Context, dir string) ([]store.Entry, error) {
	if dir == "" {
		return nil, errors.New("pqtrail server: empty log directory")
	}
	f := client.FileFetcher{Root: dir}
	raw, err := f.ReadCheckpoint(ctx)
	if err != nil {
		return nil, fmt.Errorf("pqtrail server: checkpoint: %w", err)
	}
	size, err := checkpointSize(raw)
	if err != nil {
		return nil, err
	}
	if size > maxLogEntries {
		return nil, fmt.Errorf("pqtrail server: log has %d entries", size)
	}
	var out []store.Entry
	for i := uint64(0); i < size; i++ {
		entry, err := readLogEntry(ctx, f, i, size)
		if err != nil {
			return nil, err
		}
		got, ok, err := consumptionOrRevocation(i, entry)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, got)
		}
	}
	return out, nil
}

// consumptionOrRevocation reports whether raw is one of the four approval
// statements appended to the log. Scan and evaluation leaves are ignored.
// The leaf is the envelope itself, so rebuild can restore the row from it.
func consumptionOrRevocation(index uint64, raw []byte) (store.Entry, bool, error) {
	raw = bytes.Clone(raw)
	env, err := evidence.ParseEnvelope(raw)
	if err != nil {
		return store.Entry{}, false, fmt.Errorf("pqtrail server: log entry %d: %w", index, err)
	}
	st, err := evidence.ParseStatement(env.Payload)
	if err != nil {
		return store.Entry{}, false, fmt.Errorf("pqtrail server: log entry %d: %w", index, err)
	}
	switch st.PredicateType {
	case evidence.PredicateApprovalRequest:
		sum := sha256.Sum256(raw)
		return store.Entry{
			Index:     index,
			Leaf:      raw,
			Kind:      store.KindApprovalRequest,
			RequestID: hex.EncodeToString(sum[:]),
		}, true, nil
	case evidence.PredicateApproval, evidence.PredicateConsumption, evidence.PredicateRevocation:
	default:
		return store.Entry{}, false, nil
	}
	var kind string
	switch st.PredicateType {
	case evidence.PredicateApproval:
		kind = store.KindApproval
	case evidence.PredicateConsumption:
		kind = store.KindConsumption
	default:
		kind = store.KindRevocation
	}
	var pred struct {
		RequestDigest string `json:"requestDigest"`
	}
	if err := st.DecodePredicate(&pred); err != nil {
		return store.Entry{}, false, fmt.Errorf("pqtrail server: log entry %d: %w", index, err)
	}
	if pred.RequestDigest == "" {
		return store.Entry{}, false, fmt.Errorf("pqtrail server: log entry %d: missing request digest", index)
	}
	return store.Entry{
		Index: index,
		// The same envelope bytes the store appended. A merkle hash would not
		// match that row, and a rebuilt leaf could not be parsed again.
		Leaf:      raw,
		Kind:      kind,
		RequestID: pred.RequestDigest,
	}, true, nil
}

func readLogEntry(ctx context.Context, f client.FileFetcher, index, size uint64) ([]byte, error) {
	bundleIdx := index / layout.EntryBundleWidth
	b, err := client.GetEntryBundle(ctx, f.ReadEntryBundle, bundleIdx, size)
	if err != nil {
		return nil, fmt.Errorf("pqtrail server: entry %d: %w", index, err)
	}
	want := uint64(layout.EntryBundleWidth)
	if p := layout.PartialTileSize(0, bundleIdx, size); p != 0 {
		want = uint64(p)
	}
	if uint64(len(b.Entries)) != want {
		return nil, fmt.Errorf("pqtrail server: entry bundle %d has %d entries, want %d", bundleIdx, len(b.Entries), want)
	}
	off := index % layout.EntryBundleWidth
	if off >= uint64(len(b.Entries)) {
		return nil, fmt.Errorf("pqtrail server: entry %d is outside bundle %d", index, bundleIdx)
	}
	return b.Entries[off], nil
}

// checkpointSize reads the tree size from a signed-note checkpoint.
// It does not verify the signature; the caller is reading its own log.
func checkpointSize(raw []byte) (uint64, error) {
	i := bytes.Index(raw, []byte("\n\n"))
	if i < 0 {
		return 0, errors.New("pqtrail server: checkpoint has no signature block")
	}
	lines := bytes.Split(raw[:i+1], []byte("\n"))
	if len(lines) != 4 || len(lines[3]) != 0 {
		return 0, errors.New("pqtrail server: checkpoint body must be 3 lines")
	}
	sizeLine := lines[1]
	if len(sizeLine) == 0 || (len(sizeLine) > 1 && sizeLine[0] == '0') {
		return 0, errors.New("pqtrail server: non-canonical checkpoint size")
	}
	n, err := strconv.ParseUint(string(sizeLine), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("pqtrail server: checkpoint size: %w", err)
	}
	return n, nil
}
