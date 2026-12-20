package evidence

import "pqtrail/internal/verify"

// Sentinel errors. Every parse and verification failure wraps one of these
// so callers (and tests) can classify failures with errors.Is.
// The values are the verify package sentinels, so errors.Is matches either name.
var (
	ErrKeysExist               = verify.ErrKeysExist
	ErrInsecureKeyPermissions  = verify.ErrInsecureKeyPermissions
	ErrInvalidKey              = verify.ErrInvalidKey
	ErrInvalidOrigin           = verify.ErrInvalidOrigin
	ErrUnsupportedPayloadType  = verify.ErrUnsupportedPayloadType
	ErrMalformedEnvelope       = verify.ErrMalformedEnvelope
	ErrMissingSignature        = verify.ErrMissingSignature
	ErrBadSignature            = verify.ErrBadSignature
	ErrDuplicateSignature      = verify.ErrDuplicateSignature
	ErrTooManySignatures       = verify.ErrTooManySignatures
	ErrMalformedStatement      = verify.ErrMalformedStatement
	ErrMalformedPredicate      = verify.ErrMalformedPredicate
	ErrMalformedBundle         = verify.ErrMalformedBundle
	ErrNonCanonicalBundle      = verify.ErrNonCanonicalBundle
	ErrTooLarge                = verify.ErrTooLarge
	ErrMalformedCheckpoint     = verify.ErrMalformedCheckpoint
	ErrCheckpointSignature     = verify.ErrCheckpointSignature
	ErrCheckpointOrigin        = verify.ErrCheckpointOrigin
	ErrLeafHashMismatch        = verify.ErrLeafHashMismatch
	ErrIndexOutOfRange         = verify.ErrIndexOutOfRange
	ErrInclusionProof          = verify.ErrInclusionProof
	ErrLogRead                 = verify.ErrLogRead
	ErrLogCheckpoint           = verify.ErrLogCheckpoint
	ErrLogRollback             = verify.ErrLogRollback
	ErrConsistencyProof        = verify.ErrConsistencyProof
	ErrLogEntryMismatch        = verify.ErrLogEntryMismatch
	ErrSubjectChain            = verify.ErrSubjectChain
	ErrArtifactDigest          = verify.ErrArtifactDigest
	ErrUnexpectedPredicateType = verify.ErrUnexpectedPredicateType
	ErrLogClosed               = verify.ErrLogClosed
	ErrUnknownSignature        = verify.ErrUnknownSignature
	ErrNoWitness               = verify.ErrNoWitness
	ErrLegacyBundle            = verify.ErrLegacyBundle
	ErrWitnessNotIndependent   = verify.ErrWitnessNotIndependent
	ErrWrongTrustRoot          = verify.ErrWrongTrustRoot
)
