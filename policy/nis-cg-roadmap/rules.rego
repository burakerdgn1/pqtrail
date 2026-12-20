# NIS Cooperation Group: Coordinated Implementation Roadmap for the
# Transition to Post-Quantum Cryptography (version 2025-06).
#
# SECONDARY CITATION: the primary EU text was not available. The rules encode
# only the summary in BaFin AM 11/2026 (BA), Ziff. 2 Abs. 2: "Die EU-Roadmap
# der NIS-Kooperationsgruppe empfiehlt die Umstellung von
# Hochrisiko-Anwendungsfällen bis Ende 2030 und von Anwendungsfällen mit
# mittlerem Risiko bis Ende 2035 sowie die weitestmögliche Migration anderer
# Systeme". It also states that the roadmap is a risk-oriented planning aid
# and sets no directly applicable statutory deadlines. The summary does not
# define the risk classes; their mapping from context criticality is a
# pqtrail decision, and so is every severity. See UNVERIFIED.md.
#
# Input:  {"bom": <CycloneDX 1.7 CBOM>, "evaluation_date": "YYYY-MM-DD",
#          "context": {...} (optional, docs/plan/F2.md)}
# Output: data.pqtrail.nis_cg_roadmap.findings (set of finding objects)
package pqtrail.nis_cg_roadmap

source := {
	"document": "NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography (as summarised in BaFin AM 11/2026 §2)",
	"version": "2025-06",
	"section": "via BaFin AM 11/2026 §2, Abs. 2",
	"page": "",
}

high_risk_deadline := "2030-12-31"

medium_risk_deadline := "2035-12-31"

evaluation_date := input.evaluation_date

# deadline_passed holds when the evaluation date lies after the deadline.
# Both are YYYY-MM-DD, so lexical order is chronological order.
deadline_passed(deadline) if {
	deadline != ""
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, evaluation_date)
	evaluation_date > deadline
}

effective_severity(base, deadline) := "critical" if {
	deadline_passed(deadline)
} else := base

effective_message(msg, deadline) := sprintf("%s Deadline %s has passed (evaluation date %s).", [msg, deadline, evaluation_date]) if {
	deadline_passed(deadline)
} else := msg

finding(rule_id, severity, deadline, msg, a) := {
	"rule_id": rule_id,
	"severity": effective_severity(severity, deadline),
	"deadline": deadline,
	"message": effective_message(msg, deadline),
	"asset_ref": asset_ref(a),
	"criticality": criticality(a),
	"source": source,
	"locations": locations(a),
}

# High-risk use cases: context criticality "critical" or "high".
findings contains f if {
	some a in crypto_assets
	quantum_vulnerable(a)
	criticality(a) in {"critical", "high"}
	f := finding(
		"NIS-CG-HIGH-RISK", "high", high_risk_deadline,
		sprintf("%s is quantum-vulnerable and pqtrail maps its criticality %q to a high-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating high-risk use cases by the end of 2030.", [object.get(a, "name", ""), criticality(a)]),
		a,
	)
}

# Medium-risk use cases: criticality "normal" (also the default without
# context).
findings contains f if {
	some a in crypto_assets
	quantum_vulnerable(a)
	criticality(a) == "normal"
	f := finding(
		"NIS-CG-MEDIUM-RISK", "medium", medium_risk_deadline,
		sprintf("%s is quantum-vulnerable and pqtrail maps its criticality \"normal\" to a medium-risk use case. The NIS CG roadmap, as summarised by BaFin, recommends migrating medium-risk use cases by the end of 2035.", [object.get(a, "name", "")]),
		a,
	)
}

# Criticality "none" (tests / examples): informational, never escalated and
# without a deadline, because the summary dates only the two risk classes.
findings contains f if {
	some a in crypto_assets
	quantum_vulnerable(a)
	criticality(a) == "none"
	f := {
		"rule_id": "NIS-CG-NONE",
		"severity": "info",
		"deadline": "",
		"message": sprintf("%s is quantum-vulnerable but has criticality \"none\" (tests / examples). For systems outside the two risk classes the NIS CG roadmap, as summarised by BaFin, recommends migration as far as possible.", [object.get(a, "name", "")]),
		"asset_ref": asset_ref(a),
		"criticality": "none",
		"source": source,
		"locations": locations(a),
	}
}

# Assets whose quantum vulnerability cannot be assessed. The summary says
# nothing about them; the finding states a limit of pqtrail's measurement, so
# that a missing finding is never mistaken for a passed check.
not_assessed_source := {
	"document": "pqtrail policy nis-cg-roadmap",
	"version": "2025-06",
	"section": "assets that cannot be assessed",
	"page": "",
}

not_assessed_severity(a) := "info" if {
	criticality(a) == "none"
} else := "medium"

findings contains f if {
	some a in crypto_assets
	f := {
		"rule_id": "NIS-CG-NOT-ASSESSED",
		"severity": not_assessed_severity(a),
		"deadline": "",
		"message": sprintf("Not assessed: %s. Manual review required.", [not_assessed_reason(a)]),
		"asset_ref": asset_ref(a),
		"criticality": criticality(a),
		"source": not_assessed_source,
		"locations": locations(a),
	}
}
