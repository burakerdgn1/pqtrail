package approval

import (
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

// Predicate URLs. evidence will grow the same literals later; they are
// duplicated here so this package does not wait on that change.
const (
	PredicateRequest     = "https://pqtrail.dev/approval-request/v0.1"
	PredicateApproval    = "https://pqtrail.dev/approval/v0.1"
	PredicateConsumption = "https://pqtrail.dev/consumption/v0.1"
	PredicateRevocation  = "https://pqtrail.dev/revocation/v0.1"

	VersionRequest     = "pqtrail-approval-request/v0.1"
	VersionApproval    = "pqtrail-approval/v0.1"
	VersionConsumption = "pqtrail-consumption/v0.1"
	VersionRevocation  = "pqtrail-revocation/v0.1"

	KindRiskAcceptance = "risk-acceptance"
	KindAction         = "action"
)

const (
	subjectRequest     = "approval-request"
	subjectApproval    = "approval"
	subjectRevocation  = "revocation"
	subjectConsumption = "consumption"
)

// Status is the decision for one request after every envelope verified.
type Status string

const (
	StatusAccepted     Status = "accepted"
	StatusExpired      Status = "expired"
	StatusRevoked      Status = "revoked"
	StatusInsufficient Status = "insufficient"
	StatusNotYet       Status = "not-yet"
	StatusConsumed     Status = "consumed"
	StatusNoTime       Status = "no-time"
	StatusUnmatched    Status = "unmatched"
)

// Identity is the requester, approver, or revoker named in a predicate.
type Identity struct {
	ID      string `json:"id"`
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

// Action is the single use authorized by an action request.
type Action struct {
	Type             string `json:"type"`
	ParametersDigest string `json:"parametersDigest"`
	Target           string `json:"target"`
}

// Request is the approval-request predicate.
type Request struct {
	Version     string   `json:"version"`
	Kind        string   `json:"kind"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	Action      *Action  `json:"action,omitempty"`
	Severity    string   `json:"severity"`
	Deadline    string   `json:"deadline,omitempty"`
	Issued      string   `json:"issued"`
	Expires     string   `json:"expires"`
	Reason      string   `json:"reason"`
	TrustDigest string   `json:"trustDigest"`
	Requester   Identity `json:"requester"`
}

// Approval is the approval predicate.
type Approval struct {
	Version       string   `json:"version"`
	RequestDigest string   `json:"requestDigest"`
	TrustDigest   string   `json:"trustDigest"`
	Approver      Identity `json:"approver"`
}

// Revocation has the same JSON shape as Approval and a different version,
// so an approval value cannot be reused as a revocation.
type Revocation struct {
	Version       string   `json:"version"`
	RequestDigest string   `json:"requestDigest"`
	TrustDigest   string   `json:"trustDigest"`
	Approver      Identity `json:"approver"`
}

// Consumption is signed by the log key. It has no approver.
type Consumption struct {
	Version          string `json:"version"`
	RequestDigest    string `json:"requestDigest"`
	ParametersDigest string `json:"parametersDigest"`
	TrustDigest      string `json:"trustDigest"`
}

// FindingRef is the current view of one finding. Severity and Deadline are
// the values in force at evidence time, not the values recorded on the request.
type FindingRef struct {
	Fingerprint string
	Severity    string
	Deadline    string
}

// Input is one offline evaluation. Time is the evidence time T. The zero
// time means no trusted witness. Log is required when Consumptions is non-empty.
type Input struct {
	Trust        *trust.Document
	TrustDigest  string
	Time         time.Time
	Log          *evidence.Verifier
	Findings     []FindingRef
	Requests     []*evidence.Envelope
	Approvals    []*evidence.Envelope
	Revocations  []*evidence.Envelope
	Consumptions []*evidence.Envelope
}

// Outcome is the decision for one request, in the same order as Input.Requests.
type Outcome struct {
	Status          Status
	Kind            string
	Fingerprint     string
	RequestDigest   string
	Severity        string
	CurrentSeverity string
	Expires         string
	Requester       Identity
	Approvers       []Identity
	Revoker         *Identity
	Reason          string
}
