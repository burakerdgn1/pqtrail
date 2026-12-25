# BaFin Aufsichtsmitteilung 11/2026 (BA), 07.12.2026: "IKT-Risiken in
# Finanzunternehmen beim Übergang zur Post-Quanten-Kryptografie". Policy
# version 2026-12-07.2; what changed against the earlier versions is in
# README.md.
#
# Input:  {"bom": <CycloneDX 1.7 CBOM>, "evaluation_date": "YYYY-MM-DD",
#          "context": {...} (optional, docs/plan/F2.md)}
# The AM does not grade findings: every severity is pqtrail's own judgement,
# not a statement of BaFin.
#
# Output: data.pqtrail.bafin_am_11_2026.findings (set of finding objects)
#         data.pqtrail.bafin_am_11_2026.milestones (organisational milestones)
#
# Citations are section number + paragraph ("Abs.") of the HTML text
# (docs/sources/BaFin-AM-11-2026.txt); the source has no page numbers.
# The source numbers two sections "3.4" (Priorisierung; Migrationsplanung
# und Kontinuität), so the heading is part of the citation. The AM applies
# until 31.12.2028 (Ziff. 1.3). Items that could not be verified in the text
# are not encoded; see UNVERIFIED.md.
package pqtrail.bafin_am_11_2026

am_document := "BaFin Aufsichtsmitteilung 11/2026 (BA)"

am_version := "2026-12-07"

am(section) := {"document": am_document, "version": am_version, "section": section, "page": ""}

# Validity of the AM itself (Ziff. 1.3 Abs. 1).
valid_until := "2028-12-31"

priority_deadline := "2030-12-31"

full_deadline := "2035-12-31"

inventory_deadline := "2028-12-31"

sec_priority := "3.4 (Priorisierung), Abs. 2"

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

# The AM applies until valid_until (Ziff. 1.3 Abs. 1); later evaluations keep
# their result but say so.
validity_note := sprintf(" Note: AM 11/2026 applies only until %s (Ziff. 1.3); check for a successor.", [valid_until]) if {
	deadline_passed(valid_until)
} else := ""

# The AM addresses undertakings in scope of DORA (Ziff. 1.2 Abs. 1).
# organization.sector is free text, so it only adds a note and never lowers
# a severity.
scope_note := sprintf(" Note: AM 11/2026 addresses only BaFin-supervised undertakings in scope of DORA (Ziff. 1.2); the context gives sector %q.", [sector]) if {
	sector := object.get(input, ["context", "organization", "sector"], "")
	is_string(sector)
	not lower(trim_space(sector)) in {"", "finance"}
} else := ""

with_notes(msg) := concat("", [msg, validity_note, scope_note])

finding(rule_id, severity, deadline, msg, a, source) := {
	"rule_id": rule_id,
	"severity": effective_severity(severity, deadline),
	"deadline": deadline,
	"message": with_notes(effective_message(msg, deadline)),
	"asset_ref": asset_ref(a),
	"criticality": criticality(a),
	"source": source,
	"locations": locations(a),
}

# Info findings never escalate (criticality "none", BAFIN-AM-HYBRID).
info_finding(rule_id, deadline, msg, a, source) := {
	"rule_id": rule_id,
	"severity": "info",
	"deadline": deadline,
	"message": with_notes(msg),
	"asset_ref": asset_ref(a),
	"criticality": criticality(a),
	"source": source,
	"locations": locations(a),
}

# ---------------------------------------------------------------------------
# Prioritisation (Ziff. 3.4 Priorisierung, Abs. 2): "besonders kritische
# Systeme und Funktionen sowie langfristig schützenswerte Daten vorrangig
# bis Ende 2030 ... Migration aller übrigen betroffenen Systeme bis
# spätestens Ende 2035". The AM defines neither "besonders kritisch" nor
# "langfristig schützenswert"; the mapping from context criticality and
# Mosca's inequality is a pqtrail decision (UNVERIFIED.md). Mosca stands for
# the joint assessment of "Schutzdauer, Migrationsvorlauf und plausiblen
# Bedrohungsszenarien" (Ziff. 3.2 Abs. 2).
# ---------------------------------------------------------------------------

priority_group(a) if criticality(a) in {"critical", "high"}

priority_group(a) if {
	criticality(a) != "none"
	mosca_at_risk(a)
}

priority_reason(a) := sprintf("criticality %q", [criticality(a)]) if {
	criticality(a) in {"critical", "high"}
} else := "data shelf life plus migration time exceed the quantum threat horizon (Mosca)" if {
	is_algorithm(a)
} else := "the time it must stay trustworthy, taken from the data shelf life of the context, plus migration time exceed the quantum threat horizon (Mosca)"

priority_source(a) := am(sec_priority) if {
	criticality(a) in {"critical", "high"}
} else := am(sprintf("%s; 3.2, Abs. 2", [sec_priority]))

findings contains f if {
	some a in crypto_assets
	quantum_vulnerable(a)
	priority_group(a)
	f := finding(
		"BAFIN-AM-PRIORITY", "high", priority_deadline,
		sprintf("%s is quantum-vulnerable and pqtrail maps it to the priority group (%s). BaFin expects particularly critical systems and functions and data needing long-term protection to be migrated with priority by the end of 2030.", [object.get(a, "name", ""), priority_reason(a)]),
		a, priority_source(a),
	)
}

findings contains f if {
	some a in crypto_assets
	quantum_vulnerable(a)
	criticality(a) == "normal"
	not priority_group(a)
	f := finding(
		"BAFIN-AM-MIGRATION", "medium", full_deadline,
		sprintf("%s is quantum-vulnerable; BaFin expects the migration of all remaining affected systems to be completed by the end of 2035 at the latest.", [object.get(a, "name", "")]),
		a, am(sec_priority),
	)
}

findings contains f if {
	some a in crypto_assets
	quantum_vulnerable(a)
	criticality(a) == "none"
	f := info_finding(
		"BAFIN-AM-NONE", full_deadline,
		sprintf("%s is quantum-vulnerable but has criticality \"none\" (tests / examples). The AM does not address test code; pqtrail reports it for information, with the general 2035 horizon.", [object.get(a, "name", "")]),
		a, am(sec_priority),
	)
}

# ---------------------------------------------------------------------------
# Inventory (Ziff. 3.3 Abs. 2): complete cryptographic inventory by the end
# of 2028, including "die Kennzeichnung quantenanfälliger Verfahren und
# ungeklärter Sachverhalte" and "die Erfassung von Algorithmen, Parametern,
# Protokoll-/Bibliotheksversionen, Zertifikaten". Every asset whose quantum
# vulnerability cannot be assessed is such an open item. A single asset does
# not show whether the inventory is complete, so the message is limited to the
# asset. The other expectations of Ziff. 3.3 are not measured (UNVERIFIED.md).
# ---------------------------------------------------------------------------

inventory_message(a) := sprintf("This asset could not be assessed: %s. It should be marked in the cryptographic inventory as an open item: BaFin expects a cryptographic inventory by the end of 2028 in which quantum-vulnerable mechanisms and unresolved matters are marked. This finding concerns this asset only and is no statement about the inventory as a whole. Manual review required.", [not_assessed_reason(a)])

findings contains f if {
	some a in crypto_assets
	criticality(a) != "none"
	f := finding("BAFIN-AM-INVENTORY", "medium", inventory_deadline, inventory_message(a), a, am("3.3, Abs. 2"))
}

findings contains f if {
	some a in crypto_assets
	criticality(a) == "none"
	f := info_finding("BAFIN-AM-INVENTORY", inventory_deadline, inventory_message(a), a, am("3.3, Abs. 2"))
}

# ---------------------------------------------------------------------------
# Crypto-agility (Ziff. 3.6 Abs. 2, last bullet): "die Prüfung hybrider
# Ansätze, die klassische und quantenresistente Kryptografie kombinieren".
# Only hybrid assets match; pure PQ assets get no finding.
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	resolved(a)
	is_hybrid(a)
	f := info_finding(
		"BAFIN-AM-HYBRID", "",
		sprintf("%s combines classical and quantum-resistant cryptography; BaFin expects hybrid approaches to be examined as part of crypto-agility (it does not prescribe their use).", [object.get(a, "name", "")]),
		a, am("3.6, Abs. 2"),
	)
}

# ---------------------------------------------------------------------------
# Certificates (Ziff. 3.2 Abs. 2, first bullet): the risk assessment is to
# distinguish "harvest now, decrypt later" from forged signatures on
# long-lived trust anchors and certificate infrastructures. Priority and
# migration findings apply to certificates as to other assets.
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	asset_type(a) == "certificate"
	quantum_vulnerable(a)
	f := info_finding(
		"BAFIN-AM-CERT-SIGNATURE-RISK", "",
		sprintf("%s is a certificate with a quantum-vulnerable signature. BaFin expects the quantum risk assessment (complete by the end of 2029) to treat forged signatures on long-lived trust anchors and certificate infrastructures as a risk distinct from \"harvest now, decrypt later\". The scan does not determine whether this is such a trust anchor.", [object.get(a, "name", "")]),
		a, am("3.2, Abs. 2"),
	)
}

# ---------------------------------------------------------------------------
# Organisational milestones (not asset-bound; consumed by the roadmap).
# Each date and section was checked against the source text.
# ---------------------------------------------------------------------------

milestones := [
	{
		"id": "BAFIN-AM-M-ROADMAP",
		"date": "2027-06-30",
		"title": "First PQC roadmap approved by the management body (priorities, responsibilities, verifiable milestones)",
		"source": am("3.1, Abs. 2"),
	},
	{
		"id": "BAFIN-AM-M-GOVERNANCE",
		"date": "2027-12-31",
		"title": "Governance in place: regular board attention to quantum risks, PQC migration strategy part of the DOR strategy and the ICT risk management framework, functions involved, coordination assigned",
		"source": am("3.1, Abs. 2"),
	},
	{
		"id": "BAFIN-AM-M-INVENTORY",
		"date": "2028-12-31",
		"title": "Complete cryptographic inventory",
		"source": am("3.3, Abs. 2"),
	},
	{
		"id": "BAFIN-AM-M-THIRD-PARTY",
		"date": "2028-12-31",
		"title": "Reliable PQC migration plans obtained from ICT third-party providers supporting critical or important functions; timely migration secured by contract",
		"source": am("3.7, Abs. 2"),
	},
	{
		"id": "BAFIN-AM-M-RISK-ASSESSMENT",
		"date": "2029-12-31",
		"title": "Complete documented assessment of the relevant quantum risks",
		"source": am("3.2, Abs. 2"),
	},
	{
		"id": "BAFIN-AM-M-MIGRATION-PLAN",
		"date": "2029-12-31",
		"title": "Detailed, risk-prioritised migration plan for all relevant systems and data",
		"source": am("3.4 (Migrationsplanung und Kontinuität), Abs. 2"),
	},
	{
		"id": "BAFIN-AM-M-PRIORITY-MIGRATION",
		"date": priority_deadline,
		"title": "Particularly critical systems and functions and long-term protected data migrated",
		"source": am(sec_priority),
	},
	{
		"id": "BAFIN-AM-M-FULL-MIGRATION",
		"date": full_deadline,
		"title": "Migration of all remaining affected systems completed",
		"source": am(sec_priority),
	},
]
