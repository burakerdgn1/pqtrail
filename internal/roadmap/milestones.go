package roadmap

import "pqtrail/internal/policy"

// PolicyBaFin is the policy whose evaluation adds the BaFin milestones.
const PolicyBaFin = "bafin-am-11-2026"

// Milestone is an organisational expectation with a date.
type Milestone struct {
	ID     string        `json:"id"`
	Date   string        `json:"date"`
	Title  string        `json:"title"`
	Passed bool          `json:"passed"` // the evaluation date lies after Date
	Source policy.Source `json:"source"`
}

// bafinMilestones returns the organisational milestones listed in
// docs/plan/F2.md plus governance by the end of 2027, which the plan omits. IDs, dates, titles and sections equal those in
// policy/bafin-am-11-2026/rules.rego and were checked against
// docs/sources/BaFin-AM-11-2026.txt; tests enforce both. The migration
// deadlines (end of 2030 and 2035) reach the roadmap through findings.
func bafinMilestones(date string) []Milestone {
	ms := []Milestone{
		{ID: "BAFIN-AM-M-ROADMAP", Date: "2027-06-30", Source: policy.Source{Section: "3.1, Abs. 2"},
			Title: "First PQC roadmap approved by the management body (priorities, responsibilities, verifiable milestones)"},
		{ID: "BAFIN-AM-M-GOVERNANCE", Date: "2027-12-31", Source: policy.Source{Section: "3.1, Abs. 2"},
			Title: "Governance in place: regular board attention to quantum risks, PQC migration strategy part of the DOR strategy and the ICT risk management framework, functions involved, coordination assigned"},
		{ID: "BAFIN-AM-M-INVENTORY", Date: "2028-12-31", Source: policy.Source{Section: "3.3, Abs. 2"},
			Title: "Complete cryptographic inventory"},
		{ID: "BAFIN-AM-M-THIRD-PARTY", Date: "2028-12-31", Source: policy.Source{Section: "3.7, Abs. 2"},
			Title: "Reliable PQC migration plans obtained from ICT third-party providers supporting critical or important functions; timely migration secured by contract"},
		{ID: "BAFIN-AM-M-RISK-ASSESSMENT", Date: "2029-12-31", Source: policy.Source{Section: "3.2, Abs. 2"},
			Title: "Complete documented assessment of the relevant quantum risks"},
		{ID: "BAFIN-AM-M-MIGRATION-PLAN", Date: "2029-12-31", Source: policy.Source{Section: "3.4 (Migrationsplanung und Kontinuität), Abs. 2"},
			Title: "Detailed, risk-prioritised migration plan for all relevant systems and data"},
	}
	for i := range ms {
		ms[i].Source.Document = "BaFin Aufsichtsmitteilung 11/2026 (BA)"
		ms[i].Source.Version = "2026-12-07"
		ms[i].Passed = date > ms[i].Date
	}
	return ms
}
