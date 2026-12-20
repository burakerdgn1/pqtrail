package witness

import (
	"bytes"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const (
	stateVersion  = "pqtrail-witness-state/v0.1"
	maxStateBytes = 1 << 20
)

// ErrState reports a missing, locked or unreadable state file.
var ErrState = errors.New("witness: state")

// state is everything a witness must remember: per log the latest tree it
// cosigned, and the latest time it put into a cosignature.
type state struct {
	Version string          `json:"version"`
	Time    int64           `json:"time"`
	Logs    map[string]head `json:"logs"`
}

type head struct {
	Size uint64 `json:"size"`
	Root []byte `json:"root"`
}

type store struct {
	path string
	lock *os.File
	cur  state
}

// openStore locks and reads the state file. A missing file is an error unless
// create is set: starting over silently would let a forked log be cosigned.
func openStore(path string, create bool) (*store, error) {
	lock, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- operator-named file.
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrState, err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor.
		_ = lock.Close()
		return nil, fmt.Errorf("%w: %s is in use by another witness: %w", ErrState, path, err)
	}
	s := &store{path: path, lock: lock, cur: state{Version: stateVersion, Logs: map[string]head{}}}
	if err := s.load(create); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return s, nil
}

func (s *store) load(create bool) error {
	f, err := os.Open(s.path) // #nosec G304 -- operator-named file.
	if errors.Is(err, os.ErrNotExist) {
		if !create {
			return fmt.Errorf("%w: %s does not exist (first start: --init)", ErrState, s.path)
		}
		return s.save(s.cur)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	if len(data) > maxStateBytes {
		return fmt.Errorf("%w: %s is over %d bytes", ErrState, s.path, maxStateBytes)
	}
	var st state
	if err := json.Unmarshal(data, &st, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrState, s.path, err)
	}
	if st.Version != stateVersion || st.Logs == nil {
		return fmt.Errorf("%w: %s: unknown format", ErrState, s.path)
	}
	s.cur = st
	return nil
}

// save writes st durably and atomically, then makes it current.
func (s *store) save(st state) error {
	var buf bytes.Buffer
	if err := json.MarshalWrite(&buf, st, json.Deterministic(true)); err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".witness-state-*")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after the rename
	_, err = tmp.Write(buf.Bytes())
	if serr := tmp.Sync(); err == nil {
		err = serr
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), s.path)
	}
	if err == nil {
		var d *os.File
		if d, err = os.Open(dir); err == nil { // #nosec G304 -- directory of the state file.
			err = d.Sync()
			_ = d.Close()
		}
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrState, err)
	}
	s.cur = st
	return nil
}
