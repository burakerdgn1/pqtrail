package store

import "errors"

// ErrConsumed means this request already has a pending or committed consumption.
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
// Consume does not append while that row is there.
var ErrRevocationPending = errors.New("store: revocation pending")
