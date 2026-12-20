package trust

import "errors"

// Sentinel errors. Parse and verification failures wrap one of these.
var (
	ErrTooFewApprovers        = errors.New("trust: too few approvers")
	ErrDuplicateKey           = errors.New("trust: duplicate key")
	ErrDuplicateIdentity      = errors.New("trust: duplicate identity")
	ErrBadPolicy              = errors.New("trust: bad policy")
	ErrBadSignature           = errors.New("trust: bad signature")
	ErrMissingSignature       = errors.New("trust: missing signature")
	ErrWrongRoot              = errors.New("trust: wrong root")
	ErrSkippedVersion         = errors.New("trust: skipped version")
	ErrForkedVersion          = errors.New("trust: forked version")
	ErrSingleSigner           = errors.New("trust: single signer")
	ErrMissingPossession      = errors.New("trust: missing possession")
	ErrUnknownSigner          = errors.New("trust: unknown signer")
	ErrMalformed              = errors.New("trust: malformed input")
	ErrKeysExist              = errors.New("trust: key file already exists")
	ErrInsecureKeyPermissions = errors.New("trust: private key file permissions are wider than 0600")
	ErrInvalidKey             = errors.New("trust: invalid key")
)
