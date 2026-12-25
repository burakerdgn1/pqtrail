package verify

import "errors"

// Sentinel errors. Every parse and verification failure wraps one of these
// so callers (and tests) can classify failures with errors.Is.
var (
	// Keys.
	ErrKeysExist               = errors.New("evidence: key file already exists")
	ErrInsecureKeyPermissions  = errors.New("evidence: private key file permissions are wider than 0600")
	ErrInvalidKey              = errors.New("evidence: invalid key material")
	ErrInvalidOrigin           = errors.New("evidence: invalid log origin name")
	ErrUnsupportedPayloadType  = errors.New("evidence: unsupported DSSE payload type")
	ErrMalformedEnvelope       = errors.New("evidence: malformed DSSE envelope")
	ErrMissingSignature        = errors.New("evidence: required signature missing")
	ErrBadSignature            = errors.New("evidence: signature verification failed")
	ErrDuplicateSignature      = errors.New("evidence: duplicate signature for key")
	ErrTooManySignatures       = errors.New("evidence: too many signatures")
	ErrMalformedStatement      = errors.New("evidence: malformed in-toto statement")
	ErrMalformedPredicate      = errors.New("evidence: malformed predicate")
	ErrMalformedBundle         = errors.New("evidence: malformed bundle")
	ErrNonCanonicalBundle      = errors.New("evidence: bundle is not in canonical encoding")
	ErrTooLarge                = errors.New("evidence: input exceeds size limit")
	ErrMalformedCheckpoint     = errors.New("evidence: malformed checkpoint")
	ErrCheckpointSignature     = errors.New("evidence: checkpoint signature verification failed")
	ErrCheckpointOrigin        = errors.New("evidence: checkpoint origin mismatch")
	ErrLeafHashMismatch        = errors.New("evidence: leaf hash does not match envelope")
	ErrIndexOutOfRange         = errors.New("evidence: log index outside checkpoint tree")
	ErrInclusionProof          = errors.New("evidence: inclusion proof verification failed")
	ErrLogRead                 = errors.New("evidence: cannot read log")
	ErrLogCheckpoint           = errors.New("evidence: log checkpoint invalid")
	ErrLogRollback             = errors.New("evidence: log checkpoint is older than bundle checkpoint")
	ErrConsistencyProof        = errors.New("evidence: log consistency verification failed")
	ErrLogEntryMismatch        = errors.New("evidence: log entry does not match envelope")
	ErrSubjectChain            = errors.New("evidence: statement subjects do not chain")
	ErrArtifactDigest          = errors.New("evidence: artifact digest mismatch")
	ErrUnexpectedPredicateType = errors.New("evidence: unexpected predicate type")
	ErrLogClosed               = errors.New("evidence: log is closed")
	ErrUnknownSignature        = errors.New("evidence: checkpoint has a signature line that is not from a trusted key")
	ErrNoWitness               = errors.New("evidence: no cosignature by a trusted witness")
	ErrLegacyBundle            = errors.New("evidence: legacy bundle without a post-quantum checkpoint signature")
	ErrWitnessNotIndependent   = errors.New("evidence: witness key is one of the log's own keys")
	ErrWrongTrustRoot          = errors.New("evidence: trust root does not match version 1")
	// Report evidence time. RecordedEvidenceTime returns these; it does not
	// read Verified.Time.
	ErrNoReport        = errors.New("evidence: no report statement")
	ErrNoEvidenceTime  = errors.New("evidence: report records no evidence time")
	ErrBadEvidenceTime = errors.New("evidence: evidence time is not UTC RFC3339")
)

// errorCode is the stable class of err: the Error text of the first sentinel
// errors.Is matches. Callers compare this, not the human error string.
func errorCode(err error) string {
	if err == nil {
		return ""
	}
	for _, s := range []error{
		ErrKeysExist,
		ErrInsecureKeyPermissions,
		ErrInvalidKey,
		ErrInvalidOrigin,
		ErrUnsupportedPayloadType,
		ErrMalformedEnvelope,
		ErrMissingSignature,
		ErrBadSignature,
		ErrDuplicateSignature,
		ErrTooManySignatures,
		ErrMalformedStatement,
		ErrMalformedPredicate,
		ErrMalformedBundle,
		ErrNonCanonicalBundle,
		ErrTooLarge,
		ErrMalformedCheckpoint,
		ErrCheckpointSignature,
		ErrCheckpointOrigin,
		ErrLeafHashMismatch,
		ErrIndexOutOfRange,
		ErrInclusionProof,
		ErrLogRead,
		ErrLogCheckpoint,
		ErrLogRollback,
		ErrConsistencyProof,
		ErrLogEntryMismatch,
		ErrSubjectChain,
		ErrArtifactDigest,
		ErrUnexpectedPredicateType,
		ErrLogClosed,
		ErrUnknownSignature,
		ErrNoWitness,
		ErrLegacyBundle,
		ErrWitnessNotIndependent,
		ErrWrongTrustRoot,
		ErrNoReport,
		ErrNoEvidenceTime,
		ErrBadEvidenceTime,
		ErrDecisionNotWitnessed,
		ErrEvidenceAfterWitness,
		ErrEvidenceTooOld,
		ErrRevokedInLog,
	} {
		if errors.Is(err, s) {
			return s.Error()
		}
	}
	return ""
}
