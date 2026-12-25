package approval

import (
	"time"

	"pqtrail/internal/evidence"
	"pqtrail/internal/trust"
)

// Predicate URLs. evidence will grow the same literals later; they are
// duplicated here so this package does not wait on that change.
//
// PredicateConsumption stays v0.1 for both consumption versions on purpose: an
// older verifier that searches the log finds consumptions by this type, and
// must still see the new records as consumptions.
const (
	PredicateRequest     = "https://pqtrail.dev/approval-request/v0.1"
	PredicateApproval    = "https://pqtrail.dev/approval/v0.1"
	PredicateConsumption = "https://pqtrail.dev/consumption/v0.1"
	PredicateRevocation  = "https://pqtrail.dev/revocation/v0.1"

	VersionRequest    = "pqtrail-approval-request/v0.1"
	VersionApproval   = "pqtrail-approval/v0.1"
	VersionRevocation = "pqtrail-revocation/v0.1"

	// VersionConsumption has no useID, VersionConsumptionV02 requires one.
	VersionConsumption    = "pqtrail-consumption/v0.1"
	VersionConsumptionV02 = "pqtrail-consumption/v0.2"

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

// Passes reports whether a decision with status s keeps decision-validity
// passed. It is an allowlist: every other status, also an unknown one, fails.
func (s Status) Passes() bool {
	switch s {
	case StatusAccepted, StatusConsumed, StatusUnmatched:
		return true
	default:
		return false
	}
}

// Note is the information line of a status that passes without accepting a
// finding or allowing an action, and "" for every other status.
func (s Status) Note() string {
	switch s {
	case StatusConsumed:
		return "consumed: action already applied"
	case StatusUnmatched:
		return "unmatched: finding not in this scan"
	default:
		return ""
	}
}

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
//
// UseID is the random id of one use of the approval, 32 lowercase hex
// characters. A retry of a use carries the same one, a new use a new one.
// Records of the old format do not have it.
type Consumption struct {
	Version          string `json:"version"`
	RequestDigest    string `json:"requestDigest"`
	ParametersDigest string `json:"parametersDigest"`
	TrustDigest      string `json:"trustDigest"`
	UseID            string `json:"useID,omitempty"`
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
//
// A consumed action is judged at the time of its consumption, not at Time.
// ConsumptionTimes[i] is the earliest trusted witness time on a checkpoint that
// holds Consumptions[i]; zero is unknown, nil is unknown for all. Every
// envelope of the input must be in the log that was cosigned at Time, so Time
// counts as well: the earlier of the two is used.
//
// ApprovalIndexes and ConsumptionIndexes are the log indexes of Approvals and
// Consumptions. They are required with a consumption: only an approval that was
// logged before it counts for it. The dates cannot show that somebody approved
// an action after it was consumed.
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

	ConsumptionTimes   []time.Time
	ApprovalIndexes    []uint64
	ConsumptionIndexes []uint64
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
	// Revoked is set when the input holds an effective revocation, also when
	// Status was decided without it.
	Revoked bool
	Reason  string
}

// Verdict is the status a verifier acts on. An effective revocation in the
// input is not hidden by a status that Evaluate decides without it: a consumed
// action and an acceptance whose finding is absent are revoked then.
func (o Outcome) Verdict() Status {
	if o.Revoked && o.Status.Passes() {
		return StatusRevoked
	}
	return o.Status
}
