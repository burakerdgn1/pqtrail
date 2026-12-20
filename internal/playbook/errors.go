package playbook

import "errors"

// Sentinel errors. Parse, LoadDir and Match wrap one of these.
var (
	ErrMalformed = errors.New("playbook: malformed input")
	ErrInvalid   = errors.New("playbook: invalid playbook")
	ErrTooLarge  = errors.New("playbook: input too large")
)
