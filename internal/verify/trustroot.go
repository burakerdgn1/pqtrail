package verify

import (
	"fmt"

	json "encoding/json/v2"
)

// trustPayloadType is the DSSE payload type of a pqtrail trust document.
// The digest is sha256 of the exact payload bytes, the same value as
// trust.Digest. Approver signatures are not checked here.
const trustPayloadType = "application/vnd.pqtrail.trust+json"

// version1TrustDigest returns "sha256:" + lowercase hex(sha256(payload)) for
// the single version-1 trust envelope. The payload bytes are the decoded DSSE
// payload, not a re-encoding of the document.
func version1TrustDigest(envelopes [][]byte) (string, error) {
	var payload []byte
	found := 0
	for i, raw := range envelopes {
		body, err := trustPayloadBytes(raw)
		if err != nil {
			return "", fmt.Errorf("trust envelope %d: %w", i, err)
		}
		ver, ok, err := trustDocumentVersion(body)
		if err != nil {
			return "", fmt.Errorf("trust envelope %d: %w", i, err)
		}
		if !ok || ver != 1 {
			continue
		}
		found++
		payload = body
	}
	if found != 1 {
		return "", fmt.Errorf("%w: version 1", ErrWrongTrustRoot)
	}
	return DigestOf(payload), nil
}

func trustPayloadBytes(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxTrustEnvelopeBytes {
		return nil, fmt.Errorf("%w: trust envelope size", ErrTooLarge)
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedEnvelope, err)
	}
	if env.PayloadType != trustPayloadType {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedPayloadType, env.PayloadType)
	}
	if len(env.Payload) == 0 {
		return nil, fmt.Errorf("%w: empty trust payload", ErrMalformedEnvelope)
	}
	return env.Payload, nil
}

func trustDocumentVersion(payload []byte) (int, bool, error) {
	var doc struct {
		Version *int `json:"version"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return 0, false, fmt.Errorf("%w: trust payload: %w", ErrMalformedBundle, err)
	}
	if doc.Version == nil {
		return 0, false, nil
	}
	return *doc.Version, true, nil
}

// checkTrustRoot compares root to the version-1 trust payload when the bundle
// carries decisions. A bundle without decisions rejects a root.
func checkTrustRoot(version, root string, trust [][]byte) error {
	if version != BundleVersionDecisions {
		if root != "" {
			return fmt.Errorf("%w: trust root is for a bundle that carries decisions", ErrMalformedBundle)
		}
		return nil
	}
	if root == "" {
		return fmt.Errorf("%w: trust root is required", ErrMalformedBundle)
	}
	sum, err := version1TrustDigest(trust)
	if err != nil {
		return err
	}
	if sum != root {
		return fmt.Errorf("%w", ErrWrongTrustRoot)
	}
	return nil
}
