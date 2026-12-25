package approval

import "errors"

// Sentinel errors. Evaluate and the constructors wrap one of these.
var (
	ErrMalformed             = errors.New("approval: malformed input")
	ErrBadSignature          = errors.New("approval: bad signature")
	ErrWindow                = errors.New("approval: validity window exceeds policy")
	ErrTrustMismatch         = errors.New("approval: trust digest mismatch")
	ErrReplay                = errors.New("approval: replayed approval")
	ErrTwoConsumptions       = errors.New("approval: multiple consumptions")
	ErrConsumptionKind       = errors.New("approval: consumption of risk-acceptance")
	ErrParameters            = errors.New("approval: parameters digest mismatch")
	ErrUnapprovedConsumption = errors.New("approval: consumption without an accepted approval")
	// ErrConsumptionNotWitnessed: it is not known when the action was consumed.
	// The text is shown to the auditor as a check code.
	ErrConsumptionNotWitnessed = errors.New("consumption time not witnessed")
	ErrDeadline                = errors.New("approval: expires after deadline")
	ErrNotConsumed             = errors.New("approval: action not consumed")
)
