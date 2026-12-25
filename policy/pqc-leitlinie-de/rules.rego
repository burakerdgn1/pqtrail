# "Nationale Umsetzung der EU-Roadmap zur Umstellung auf Post-Quanten-
# Kryptografie: Gemeinsame Leitlinie von BMDS, BMI und BSI", 11.09.2026: the
# German national guideline on the migration to post-quantum cryptography.
#
# The guideline takes over the time frames of the EU roadmap (Section 2, p. 5).
# These rules cite the guideline itself, not the text of the NIS Cooperation
# Group. It gives recommendations: it calls its dates "dringende Empfehlungen"
# and says that making them binding needs a further decision (Section 4.1,
# p. 6). It names factors of the risk but gives no measurable criterion for its
# classes (Section 4.5, p. 7-8): their mapping from context criticality is a
# pqtrail decision, and so is every severity. The authorities have not reviewed
# this policy. See UNVERIFIED.md.
#
# Page numbers are those printed in the PDF
# (docs/sources/BSI-Leitlinie-Umstellung-PQC-2026-09-11-de.pdf).
#
# Input:  {"bom": <CycloneDX 1.7 CBOM>, "evaluation_date": "YYYY-MM-DD",
#          "context": {...} (optional, docs/plan/F2.md)}
# Output: data.pqtrail.pqc_leitlinie_de.findings (set of finding objects)
package pqtrail.pqc_leitlinie_de

guideline_document := "Nationale Umsetzung der EU-Roadmap zur Umstellung auf Post-Quanten-Kryptografie: Gemeinsame Leitlinie von BMDS, BMI und BSI"

guideline_version := "2026-09-11"

guideline(section, page) := {
	"document": guideline_document,
	"version": guideline_version,
	"section": section,
	"page": page,
}

recommends := "The German national guideline on the PQC migration (BMDS, BMI and BSI, 2026-09-11) recommends"

# Section 4.1, p. 6: "Die in dieser Roadmap enthaltenen Fristen sind dringende
# Empfehlungen".
urgent := "the guideline calls its dates urgent recommendations (Section 4.1, p. 6)"

# "bis Ende 2030" and "bis Ende 2035" (Section 3, p. 5); Abbildung 2 on the same
# page gives the days, "Zum 31.12.2030" and "Zum 31.12.2035".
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

finding(rule_id, severity, deadline, msg, a, source) := {
	"rule_id": rule_id,
	"severity": effective_severity(severity, deadline),
	"deadline": deadline,
	"message": effective_message(msg, deadline),
	"asset_ref": asset_ref(a),
	"criticality": criticality(a),
	"source": source,
	"locations": locations(a),
}

# High risk: context criticality "critical" or "high". Section 3, p. 5:
# "Anwendungsfälle mit hohem Risiko sollten bis Ende 2030 quantensicher sein."
findings contains f if {
	some a in crypto_assets
	quantum_vulnerable(a)
	criticality(a) in {"critical", "high"}
	f := finding(
		"LEITLINIE-HIGH-RISK", "high", high_risk_deadline,
		sprintf("%s is quantum-vulnerable. %s that use cases with high risk be quantum-safe by the end of 2030 (Section 3, p. 5); %s. Reading criticality %q as high risk is a pqtrail decision, not a statement of the guideline.", [object.get(a, "name", ""), recommends, urgent, criticality(a)]),
		a, guideline("3", "5"),
	)
}

# Medium risk: criticality "normal" (also the default without context).
# Section 3, p. 5: "Analog sollte dies für Anwendungsfälle mit mittlerem Risiko
# bis Ende 2035 umgesetzt sein."
findings contains f if {
	some a in crypto_assets
	quantum_vulnerable(a)
	criticality(a) == "normal"
	f := finding(
		"LEITLINIE-MEDIUM-RISK", "medium", medium_risk_deadline,
		sprintf("%s is quantum-vulnerable. %s that use cases with medium risk be quantum-safe by the end of 2035 (Section 3, p. 5); %s. Reading criticality \"normal\" as medium risk is a pqtrail decision, not a statement of the guideline.", [object.get(a, "name", ""), recommends, urgent]),
		a, guideline("3", "5"),
	)
}

# Criticality "none" (tests / examples): informational, never escalated and
# without a deadline. The guideline's class "niedrig" / "gering" (Section 3 and
# Abbildung 2, p. 5) is for use cases; it is to be finished "so weit wie
# möglich" by 31.12.2035. Test code is not such a use case for pqtrail.
findings contains f if {
	some a in crypto_assets
	quantum_vulnerable(a)
	criticality(a) == "none"
	f := {
		"rule_id": "LEITLINIE-NONE",
		"severity": "info",
		"deadline": "",
		"message": sprintf("%s is quantum-vulnerable but has criticality \"none\" (tests / examples). %s completing the migration by 31.12.2035, for use cases with low risk as far as possible (Section 3, Abbildung 2, p. 5). Not counting criticality \"none\" as a use case with low risk, and so giving it no date, is a pqtrail decision.", [object.get(a, "name", ""), recommends]),
		"asset_ref": asset_ref(a),
		"criticality": "none",
		"source": guideline("3, Abbildung 2", "5"),
		"locations": locations(a),
	}
}

# Assets whose quantum vulnerability cannot be assessed. The guideline
# recommends an inventory (Section 4.3, p. 7) but says nothing about such
# assets; the finding states a limit of pqtrail's measurement, so that a missing
# finding is never mistaken for a passed check.
not_assessed_source := {
	"document": "pqtrail policy pqc-leitlinie-de",
	"version": "2026-09-11",
	"section": "assets that cannot be assessed",
	"page": "",
}

not_assessed_severity(a) := "info" if {
	criticality(a) == "none"
} else := "medium"

findings contains f if {
	some a in crypto_assets
	f := {
		"rule_id": "LEITLINIE-NOT-ASSESSED",
		"severity": not_assessed_severity(a),
		"deadline": "",
		"message": sprintf("Not assessed: %s. Manual review required.", [not_assessed_reason(a)]),
		"asset_ref": asset_ref(a),
		"criticality": criticality(a),
		"source": not_assessed_source,
		"locations": locations(a),
	}
}
