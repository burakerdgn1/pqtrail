package witness

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	fnote "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"

	"pqtrail/internal/evidence"
)

const (
	maxResponseBytes = 16 << 10
	maxAttempts      = 3
)

var (
	// ErrRefused reports that the witness could not or would not cosign. The
	// two errors below come together with it and say why.
	ErrRefused = errors.New("witness: no cosignature")
	// ErrUnreachable reports that no working witness answered.
	ErrUnreachable = errors.New("witness unreachable")
	// ErrBehind reports that the witness has cosigned entries which this log
	// does not have: it is an old copy, it was rolled back, or it is a fork.
	ErrBehind = errors.New("the witness has seen a longer or another log")
)

// Client asks a witness server for cosignatures. It implements
// evidence.Cosigner.
type Client struct {
	endpoint string
	verifier note.Verifier
	http     *http.Client
}

// NewClient returns a client for the witness at baseURL whose key is vkey.
func NewClient(baseURL, vkey string) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%w: witness URL %q is not an http(s) URL", ErrRefused, baseURL)
	}
	v, err := fnote.NewVerifierForCosignatureV1(vkey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return &Client{
		endpoint: strings.TrimSuffix(u.String(), "/") + AddCheckpointPath,
		verifier: v,
		http: &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Cosign submits checkpoint, learning the witness's latest size from the
// conflict response, and returns the verified signature line.
func (c *Client) Cosign(ctx context.Context, checkpoint []byte, size uint64, proof evidence.ProofFunc) ([]byte, error) {
	var old uint64
	for range maxAttempts {
		p, err := proof(ctx, old)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrRefused, err)
		}
		var body bytes.Buffer
		fmt.Fprintf(&body, "old %d\n", old)
		for _, h := range p {
			fmt.Fprintln(&body, base64.StdEncoding.EncodeToString(h))
		}
		body.WriteByte('\n')
		body.Write(checkpoint)

		status, ctype, resp, err := c.post(ctx, body.Bytes())
		if err != nil {
			return nil, fmt.Errorf("%w: %w: %w", ErrRefused, ErrUnreachable, err)
		}
		switch {
		case status == http.StatusOK:
			return c.pick(checkpoint, resp)
		case status == http.StatusConflict && ctype == sizeType:
			if old, err = parseSize(strings.TrimSuffix(string(resp), "\n")); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrRefused, err)
			}
			if old > size {
				return nil, fmt.Errorf("%w: %w: it has seen %d entries, this log has %d (log rolled back or forked)", ErrRefused, ErrBehind, old, size)
			}
		case status == http.StatusUnprocessableEntity:
			return nil, fmt.Errorf("%w: %w: status %d: %.200q", ErrRefused, ErrBehind, status, resp)
		case status >= http.StatusInternalServerError:
			return nil, fmt.Errorf("%w: %w: status %d: %.200q", ErrRefused, ErrUnreachable, status, resp)
		default:
			return nil, fmt.Errorf("%w: status %d: %.200q", ErrRefused, status, resp)
		}
	}
	return nil, fmt.Errorf("%w: its latest size kept changing", ErrRefused)
}

func (c *Client) post(ctx context.Context, body []byte) (int, string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, "", nil, err
	}
	resp, err := c.http.Do(req) // #nosec G107 G704 -- the operator's witness URL.
	if err != nil {
		return 0, "", nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(data) > maxResponseBytes {
		return 0, "", nil, fmt.Errorf("response unreadable or over %d bytes", maxResponseBytes)
	}
	return resp.StatusCode, resp.Header.Get("Content-Type"), data, nil
}

// pick returns the line of the response signed by the expected witness.
func (c *Client) pick(checkpoint, resp []byte) ([]byte, error) {
	i := bytes.LastIndex(checkpoint, []byte("\n\n"))
	if i < 0 {
		return nil, fmt.Errorf("%w: checkpoint without signatures", ErrRefused)
	}
	for _, l := range bytes.SplitAfter(resp, []byte("\n")) {
		if !bytes.HasSuffix(l, []byte("\n")) {
			continue
		}
		msg := append(bytes.Clone(checkpoint[:i+2]), l...)
		if _, err := note.Open(msg, note.VerifierList(c.verifier)); err == nil {
			return l, nil
		}
	}
	return nil, fmt.Errorf("%w: response has no valid signature by %s", ErrRefused, c.verifier.Name())
}
