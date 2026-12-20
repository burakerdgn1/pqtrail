package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/witness"
)

// cmdWitness runs the witness side of the trusted time source (ADR 0010).
func cmdWitness(ctx context.Context, args []string, stdout, _ io.Writer) error {
	var sub string
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	if sub != "keygen" && sub != "serve" {
		return usageError{"need witness keygen or witness serve"}
	}
	fs := flag.NewFlagSet("witness "+sub, flag.ContinueOnError)
	dir := fs.String("dir", "", "witness key directory")
	name := fs.String("name", "", "keygen: witness name, e.g. auditor.example/witness")
	state := fs.String("state", "", "serve: state file (latest cosigned checkpoint per log)")
	initState := fs.Bool("init", false, "serve: create the state file (first start only)")
	listen := fs.String("listen", "127.0.0.1:7381", "serve: listen address")
	var logKeys stringList
	fs.Var(&logKeys, "log-keys", "serve: public key directory of a log to witness; repeatable")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || *dir == "" {
		return usageError{"need --dir and no other arguments"}
	}
	if sub == "keygen" {
		if *name == "" {
			return usageError{"need --name"}
		}
		if err := witness.GenerateKeys(*dir, *name); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "witness keys written to %s; give %s to verifiers on a channel they trust\n", safe(*dir), witness.VKeyFile)
		return nil
	}
	if *state == "" || len(logKeys) == 0 {
		return usageError{"serve needs --state and --log-keys"}
	}
	key, err := witness.LoadKey(*dir)
	if err != nil {
		return err
	}
	cfg := witness.Config{Key: key, StatePath: *state, Init: *initState}
	for _, d := range logKeys {
		v, err := evidence.LoadVerifier(d)
		if err != nil {
			return fmt.Errorf("load log public keys from %s: %w", d, err)
		}
		cfg.Logs = append(cfg.Logs, v)
	}
	srv, err := witness.NewServer(cfg)
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *listen)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute}
	fmt.Fprintf(stdout, "witness %s listening on http://%s\n", safe(key.Name()), l.Addr())
	done := make(chan error, 1)
	go func() { done <- hs.Serve(l) }()
	select {
	case err = <-done:
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		err = hs.Shutdown(sctx)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// readVKey reads a witness.vkey file.
func readVKey(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- user-named input file
	if err != nil {
		return "", fmt.Errorf("--witness: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 4<<10))
	if err != nil {
		return "", fmt.Errorf("--witness: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// withWitnesses adds the witnesses named by vkey files to v.
func withWitnesses(v *evidence.Verifier, files []string) (*evidence.Verifier, error) {
	for _, p := range files {
		vkey, err := readVKey(p)
		if err != nil {
			return nil, err
		}
		if v, err = v.WithWitness(vkey); err != nil {
			return nil, fmt.Errorf("--witness %s: %w", p, err)
		}
	}
	return v, nil
}
