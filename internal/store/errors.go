package store

import "errors"

// ErrConsumed means this request already has a committed consumption, or a
// pending one with another statement.
var ErrConsumed = errors.New("store: approval already consumed")

// ErrTarget means the envelope does not belong to the request or approval named in the path.
var ErrTarget = errors.New("store: target mismatch")

// ErrRevocationDenied means the signer may not revoke this request.
// The row is not written, so a later authorized revocation can still be stored.
var ErrRevocationDenied = errors.New("store: revocation not permitted")

// ErrStatementPending means this envelope already has a pending row and the
// log could not be consulted. Append is not called again. The row stays until
// a lookup says the leaf is in the log or absent.
var ErrStatementPending = errors.New("store: statement pending")

// ErrRevocationPending means a revocation of this request is pending.
// Its leaf may already be in the log. While that row is there, Consume does
// not append and the patch apply gate, claim and recheck refuse the request.
var ErrRevocationPending = errors.New("store: revocation pending")

// ErrPatchApplied means the request behind this approval has already claimed
// its one patch apply, under this approval id or another one, or that Rebuild
// counted it as applied.
var ErrPatchApplied = errors.New("store: request already applied")

// ErrRevoked means a revocation of this request is already committed.
// Consume does not append after it, and the patch is not applied.
var ErrRevoked = errors.New("store: approval revoked")
