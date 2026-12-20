package witness

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"

	"pqtrail/internal/evidence"
)

// AddCheckpointPath is the C2SP tlog-witness submission endpoint.
const AddCheckpointPath = "/add-checkpoint"

const (
	maxRequestBytes = 128 << 10
	maxProofLines   = 63
	sizeType        = "text/x.tlog.size"
)

// Config configures a witness server.
type Config struct {
	Key       *Key
	Logs      []*evidence.Verifier // public keys of the logs to witness
	StatePath string
	Init      bool             // create the state file if it does not exist
	Now       func() time.Time // nil: time.Now
}

// Server cosigns checkpoints over HTTP. It keeps its state file locked until
// Close.
type Server struct {
	key  *Key
	logs map[string]*evidence.Verifier
	now  func() time.Time

	mu    sync.Mutex // check and persist must be atomic
	store *store
}

// NewServer opens the state file and returns a witness for the given logs.
func NewServer(c Config) (*Server, error) {
	if c.Key == nil || len(c.Logs) == 0 || c.StatePath == "" {
		return nil, errors.New("witness: need a key, at least one log and a state file")
	}
	s := &Server{key: c.Key, logs: map[string]*evidence.Verifier{}, now: c.Now}
	if s.now == nil {
		s.now = time.Now
	}
	for _, v := range c.Logs {
		if _, dup := s.logs[v.Origin()]; dup {
			return nil, fmt.Errorf("witness: two logs named %q", v.Origin())
		}
		s.logs[v.Origin()] = v
	}
	var err error
	if s.store, err = openStore(c.StatePath, c.Init); err != nil {
		return nil, err
	}
	return s, nil
}

// Close releases the state file.
func (s *Server) Close() error { return s.store.lock.Close() }

// Handler serves add-checkpoint.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+AddCheckpointPath, s.addCheckpoint)
	return mux
}

type request struct {
	old        uint64
	proof      [][]byte
	checkpoint []byte
}

func parseRequest(body []byte) (*request, error) {
	head, cp, ok := bytes.Cut(body, []byte("\n\n"))
	if !ok {
		return nil, errors.New("no empty line before the checkpoint")
	}
	lines := strings.Split(string(head), "\n")
	num, ok := strings.CutPrefix(lines[0], "old ")
	if !ok {
		return nil, errors.New("missing old size line")
	}
	old, err := parseSize(num)
	if err != nil {
		return nil, err
	}
	if len(lines)-1 > maxProofLines {
		return nil, errors.New("consistency proof too long")
	}
	r := &request{old: old, checkpoint: cp}
	for _, l := range lines[1:] {
		h, err := base64.StdEncoding.Strict().DecodeString(l)
		if err != nil || len(h) != rfc6962.DefaultHasher.Size() || base64.StdEncoding.EncodeToString(h) != l {
			return nil, errors.New("malformed consistency proof line")
		}
		r.proof = append(r.proof, h)
	}
	return r, nil
}

func parseSize(s string) (uint64, error) {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != s {
		return 0, fmt.Errorf("non-canonical size %q", s)
	}
	return n, nil
}

type refusal struct {
	status int
	msg    string
}

func (s *Server) addCheckpoint(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	if err != nil {
		http.Error(w, "request body too large or unreadable", http.StatusBadRequest)
		return
	}
	line, known, ref := s.cosign(body)
	switch {
	case ref == nil:
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(line)
	case ref.status == http.StatusConflict && known != nil:
		w.Header().Set("Content-Type", sizeType)
		w.WriteHeader(ref.status)
		_, _ = fmt.Fprintf(w, "%d\n", *known)
	default:
		http.Error(w, ref.msg, ref.status)
	}
}

// cosign checks a request and, if it is consistent, records the new head
// before returning the signature line. known is the stored size on a conflict.
func (s *Server) cosign(body []byte) (line []byte, known *uint64, ref *refusal) {
	req, err := parseRequest(body)
	if err != nil {
		return nil, nil, &refusal{http.StatusBadRequest, err.Error()}
	}
	origin, _, _ := strings.Cut(string(req.checkpoint), "\n")
	v, ok := s.logs[origin]
	if !ok {
		return nil, nil, &refusal{http.StatusNotFound, "unknown log origin"}
	}
	cp, err := evidence.ParseSubmittedCheckpoint(req.checkpoint, v)
	if err != nil {
		return nil, nil, &refusal{http.StatusForbidden, "checkpoint not signed by the log's keys"}
	}
	if req.old > cp.Size {
		return nil, nil, &refusal{http.StatusBadRequest, "old size is larger than the checkpoint"}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	last := s.store.cur.Logs[origin]
	if req.old != last.Size {
		return nil, &last.Size, &refusal{http.StatusConflict, "old size is not the latest cosigned size"}
	}
	if err := checkConsistent(last, cp, req.proof); err != nil {
		return nil, nil, &refusal{http.StatusUnprocessableEntity, err.Error()}
	}
	now := s.now()
	if now.Unix() <= 0 || now.Unix() < s.store.cur.Time {
		return nil, nil, &refusal{http.StatusServiceUnavailable, "witness clock is behind its latest cosignature"}
	}
	next := state{Version: stateVersion, Time: now.Unix(), Logs: maps.Clone(s.store.cur.Logs)}
	next.Logs[origin] = head{Size: cp.Size, Root: cp.Root}
	if err := s.store.save(next); err != nil {
		return nil, nil, &refusal{http.StatusInternalServerError, "witness cannot persist its state"}
	}
	text := string(req.checkpoint[:bytes.LastIndex(req.checkpoint, []byte("\n\n"))+1])
	return s.key.line(text, now), nil, nil
}

func checkConsistent(last head, cp *evidence.Checkpoint, p [][]byte) error {
	if cp.Size == 0 && !bytes.Equal(cp.Root, rfc6962.DefaultHasher.EmptyRoot()) {
		return errors.New("empty tree with a wrong root hash")
	}
	if last.Size == 0 {
		if len(p) != 0 {
			return errors.New("proof given for an empty old tree")
		}
		return nil
	}
	if err := proof.VerifyConsistency(rfc6962.DefaultHasher, last.Size, cp.Size, p, last.Root, cp.Root); err != nil {
		return errors.New("checkpoint is not consistent with the latest cosigned one")
	}
	return nil
}
