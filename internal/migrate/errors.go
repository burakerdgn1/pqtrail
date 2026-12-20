package migrate

import "errors"

// Sentinel errors. Propose, Apply, SelectClient and ParsePatch wrap one of these.
var (
	ErrInvalid   = errors.New("migrate: invalid input")
	ErrPath      = errors.New("migrate: path escapes the repository")
	ErrPatch     = errors.New("migrate: malformed patch")
	ErrClient    = errors.New("migrate: model client")
	ErrNoPlaybook = errors.New("migrate: finding has no playbook")
)
