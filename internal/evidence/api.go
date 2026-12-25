package evidence

import "pqtrail/internal/verify"

// Types and sentinels live in internal/verify so a js/wasm build does not
// import the POSIX log driver. These aliases keep the existing call sites.

type (
	Bundle              = verify.Bundle
	BundleEntry         = verify.BundleEntry
	BundleInput         = verify.BundleInput
	DecisionInput       = verify.DecisionInput
	EntryCheckpoint     = verify.EntryCheckpoint
	Envelope            = verify.Envelope
	Signature           = verify.Signature
	Statement           = verify.Statement
	Subject             = verify.Subject
	Tool                = verify.Tool
	CBOMPredicate       = verify.CBOMPredicate
	PolicyEvaluation    = verify.PolicyEvaluation
	EvaluationProfile   = verify.EvaluationProfile
	EvaluationPredicate = verify.EvaluationPredicate
	ReportPredicate     = verify.ReportPredicate
	Checkpoint          = verify.Checkpoint
	WitnessStamp        = verify.WitnessStamp
	Verifier            = verify.Verifier
	Verified            = verify.Verified
	VerifiedEntry       = verify.VerifiedEntry
)

const (
	BundleVersion            = verify.BundleVersion
	LegacyBundleVersion      = verify.LegacyBundleVersion
	BundleVersionDecisions   = verify.BundleVersionDecisions
	BundleVersionUseID       = verify.BundleVersionUseID
	EntryCBOM                = verify.EntryCBOM
	EntryEvaluation          = verify.EntryEvaluation
	EntryReport              = verify.EntryReport
	PayloadType              = verify.PayloadType
	MLDSAContext             = verify.MLDSAContext
	StatementType            = verify.StatementType
	PredicateCBOM            = verify.PredicateCBOM
	PredicateEvaluation      = verify.PredicateEvaluation
	PredicateReport          = verify.PredicateReport
	PredicateApprovalRequest = verify.PredicateApprovalRequest
	PredicateApproval        = verify.PredicateApproval
	PredicateConsumption     = verify.PredicateConsumption
	PredicateRevocation      = verify.PredicateRevocation
	SubjectCBOM              = verify.SubjectCBOM
	SubjectResult            = verify.SubjectResult
	SubjectReport            = verify.SubjectReport
	maxBundleBytes           = verify.MaxBundleBytes
	maxDecisionEntries       = verify.MaxDecisionEntries
	maxTrustEnvelopes        = verify.MaxTrustEnvelopes
	maxTrustEnvelopeBytes    = verify.MaxTrustEnvelopeBytes
)

var entryOrder = []string{EntryCBOM, EntryEvaluation, EntryReport}

func ParseDigest(d string) (string, error) { return verify.ParseDigest(d) }
func DigestOf(data []byte) string          { return verify.DigestOf(data) }
func DecisionsDigest(leafHashes [][]byte) (string, error) {
	return verify.DecisionsDigest(leafHashes)
}
func NewStatement(predicateType string, subjects []Subject, predicate any) (*Statement, error) {
	return verify.NewStatement(predicateType, subjects, predicate)
}
func NewCBOMStatement(cbomDigest string, p CBOMPredicate) (*Statement, error) {
	return verify.NewCBOMStatement(cbomDigest, p)
}
func NewEvaluationStatement(resultDigest, cbomDigest string, p EvaluationPredicate) (*Statement, error) {
	return verify.NewEvaluationStatement(resultDigest, cbomDigest, p)
}
func NewReportStatement(reportDigest, resultDigest string, p ReportPredicate) (*Statement, error) {
	return verify.NewReportStatement(reportDigest, resultDigest, p)
}
func ParseStatement(data []byte) (*Statement, error) { return verify.ParseStatement(data) }

func PAE(payloadType string, payload []byte) []byte { return verify.PAE(payloadType, payload) }
func ParseEnvelope(data []byte) (*Envelope, error)  { return verify.ParseEnvelope(data) }
func VerifyEnvelope(v *Verifier, e *Envelope) (*Statement, error) {
	return verify.VerifyEnvelope(v, e)
}
func ParseBundle(data []byte) (*Bundle, error) { return verify.ParseBundle(data) }
func EnvelopeLeafHash(e *Envelope) ([]byte, error) {
	return verify.EnvelopeLeafHash(e)
}

func leafHash(entry []byte) []byte { return verify.LeafHash(entry) }
