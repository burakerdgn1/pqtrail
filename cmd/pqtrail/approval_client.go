package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxApprovalResponse = 64 << 10

type approvalRequestBody struct {
	ProjectID string `json:"projectID"`
	Envelope  string `json:"envelope"`
}

type envelopeBody struct {
	Envelope string `json:"envelope"`
}

type consumeBody struct {
	ParametersDigest string `json:"parametersDigest"`
}

type acceptedBody struct {
	ID string `json:"id"`
}

func singleSegment(flagName, id string) error {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/?#") || !printable(id) {
		return usageError{flagName + " must be one path segment"}
	}
	return nil
}

// postApproval POSTs JSON to server+resource with a bearer token.
// A 202 response returns the accepted id. Any other status is an error whose
// text includes the problem detail and does not include the token.
// The local log is not involved.
func postApproval(ctx context.Context, server, token, resource string, body any) (string, error) {
	if strings.ContainsAny(token, "\r\n") || !printable(token) {
		return "", usageError{"--token must be a single printable line"}
	}
	endpoint, err := approvalEndpoint(server, resource)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		return "", err
	}
	payload := bytes.TrimRight(buf.Bytes(), "\n")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return "", errors.New(redactSecret(err.Error(), token))
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	key, err := idempotencyKey()
	if err != nil {
		return "", err
	}
	req.Header.Set("Idempotency-Key", key)
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req) // #nosec G107 G704 -- the operator named this server URL.
	if err != nil {
		return "", errors.New(redactSecret(err.Error(), token))
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxApprovalResponse+1))
	if err != nil {
		return "", errors.New(redactSecret(err.Error(), token))
	}
	if len(data) > maxApprovalResponse {
		return "", errors.New("response is too large")
	}
	if resp.StatusCode != http.StatusAccepted {
		return "", errors.New(redactSecret(fmt.Sprintf("HTTP %d: %s", resp.StatusCode, problemDetail(data)), token))
	}
	var accepted acceptedBody
	if err := json.Unmarshal(data, &accepted); err != nil || accepted.ID == "" {
		return "", errors.New("HTTP 202 response has no id")
	}
	if strings.Contains(accepted.ID, token) || !printable(accepted.ID) {
		return "", errors.New("HTTP 202 response has an unusable id")
	}
	return accepted.ID, nil
}

func approvalEndpoint(server, resource string) (string, error) {
	if !strings.HasPrefix(resource, "/") {
		return "", errors.New("approval path")
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", usageError{"--server must be an http or https URL"}
	}
	if u.Path != "" && u.Path != "/" {
		return "", usageError{"--server is the origin, without a path"}
	}
	u.Path = resource
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func problemDetail(body []byte) string {
	var p struct {
		Detail json.RawMessage `json:"detail"`
		Title  string          `json:"title"`
	}
	detail := ""
	if json.Unmarshal(body, &p) == nil {
		if len(p.Detail) > 0 && string(p.Detail) != "null" {
			var s string
			if json.Unmarshal(p.Detail, &s) == nil {
				detail = s
			} else {
				detail = string(p.Detail)
			}
		} else if p.Title != "" {
			detail = p.Title
		}
	}
	if detail == "" {
		detail = string(body)
	}
	if len(detail) > 500 {
		detail = detail[:500]
	}
	return detail
}

func idempotencyKey() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func redactSecret(text, secret string) string {
	if secret == "" {
		return text
	}
	return strings.ReplaceAll(text, secret, "*****")
}
