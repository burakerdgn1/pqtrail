// Package trust is the approver trust file (F4-2).
//
// A trust document is RFC 8785 (JCS) JSON with payload type
// application/vnd.pqtrail.trust+json, wrapped in a DSSE envelope. The
// envelope is built with evidence.PAE and evidence.Envelope; verification
// does not use evidence.VerifyEnvelope or evidence.SignPayload, because those
// follow the log key and ignore unknown key IDs. Every signature key ID must
// be an approver key from the document being checked or, for an update, from
// the previous version. Duplicate key IDs are rejected.
//
// An approver has signed only when both the Ed25519 and the ML-DSA-65
// signatures verify over PAE(payloadType, payload). ML-DSA uses
// evidence.MLDSAContext. Key IDs are evidence.KeyIDEd25519 and
// evidence.KeyIDMLDSA65. Sign sorts signatures by key ID before marshalling.
//
// # Keys
//
//	GenerateApproverKeys(dir) error
//	LoadSigner(dir) (*Signer, error)
//	PublicApprover(dir, id, issuer, subject, maxSeverity) (Approver, error)
//
// The directory is 0700 and holds only ed25519.key, ed25519.pub, mldsa65.key
// and mldsa65.pub, with the same PEM types as evidence. Private files are
// 0600. Generation refuses to overwrite. Loading a private key readable by
// group or others returns ErrInsecureKeyPermissions. PublicApprover reads
// only the two public PEM files, which is what trust init uses; the private
// key stays on the approver's machine. Public keys in the
// document are standard base64 of the raw 32-byte Ed25519 public key and of
// mldsa.PublicKey.Bytes() for ML-DSA-65.
//
// # Document
//
//	Init(Document) ([]byte, error)       // version 1, at least 3 approvers
//	Update(prev []byte, Document) ([]byte, error)
//	Parse(payload []byte) (*Document, error)
//	Marshal(*Document) ([]byte, error)
//	Digest(payload []byte) string        // "sha256:" + hex
//
// Init and Update return canonical payload bytes, not an envelope. Parse
// rejects unknown members and any payload that is not already canonical.
// Version 1 has an empty previousDigest. Later versions carry
// "sha256:" + hex(sha256(exact payload bytes of the previous version)) and
// at least two approvers. policy.criticalApprovers is an integer from 2
// through len(approvers). policy.maxDays is an integer from 1 through 90.
//
// # Chain
//
//	Sign(payloadOrEnvelope []byte, *Signer) ([]byte, error)
//	VerifyChain(envelopes [][]byte, root string) error
//
// Sign adds the caller's two signatures to a canonical payload or to an
// envelope of that payload. Signing again with the same key returns
// ErrDuplicateKey. A key that is not an approver is rejected at verify time.
//
// root is "sha256:" and 64 hex characters, the digest of version 1's exact
// payload bytes. Versions must be 1, 2, 3, … in order. Version 1 must be
// signed by every approver listed on it. A later version must be signed by
// at least two distinct approver identities from the previous version, and
// by every approver whose Ed25519 or ML-DSA-65 public key is not on that
// previous version. One approver's two algorithms count as one signature.
// A key that appears on neither version is rejected.
package trust
