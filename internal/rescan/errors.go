package rescan

import "errors"

// Sentinel errors for Diff, ParseStatement and Sign/Append.
var (
	ErrMalformed           = errors.New("rescan: malformed input")
	ErrOtherPolicies       = errors.New("rescan: the scans were evaluated with different policies")
	ErrIdenticalScanID     = errors.New("rescan: identical scan ids")
	ErrSamePackage         = errors.New("rescan: same package bytes are not a second scan")
	ErrTamperedFingerprint = errors.New("rescan: tampered fingerprint")
	ErrIncompleteResolved  = errors.New("rescan: incomplete scan cannot mark findings resolved")
	ErrMissingFingerprint  = errors.New("rescan: finding has no fingerprint")
	ErrScanIdentity        = errors.New("rescan: scan identity is missing or does not match the package")
	ErrNilSigner           = errors.New("rescan: nil signer or appender")
)
