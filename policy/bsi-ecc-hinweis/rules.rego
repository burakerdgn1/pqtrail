# BSI, topic page of TR-02102, section "Aktuelle Anwendungshinweise der
# TR-02102 aufgrund neuer KI-Fortschritte" (state of the page: 2026-12-18): the
# precautionary recommendation on elliptic curves with 256 bits.
#
# ADVISORY policy. The text recommends ("empfiehlt", "rät", "sollte"), as a
# precaution ("vorsorglich") and by risk. It gives no date ("zeitnah"), so no
# finding has a deadline and none escalates. Every severity is pqtrail's own
# judgement, not a statement of BSI. BSI has not reviewed this policy.
#
# The text has no page numbers: citations are the section heading and the
# paragraph ("Abs.") after it, counted from 1, in the German text, which
# prevails (docs/sources/BSI-TR-02102-Anwendungshinweise-2026-12-18-de.html).
# The text names no curves; see UNVERIFIED.md.
#
# Input:  {"bom": <CycloneDX 1.7 CBOM>, "evaluation_date": "YYYY-MM-DD",
#          "context": {...} (optional, docs/plan/F2.md)}
# Output: data.pqtrail.bsi_ecc_hinweis.findings (set of finding objects)
package pqtrail.bsi_ecc_hinweis

note(paragraph) := {
	"document": "BSI TR-02102 Anwendungshinweise (Webseite)",
	"version": "2026-12-18",
	"section": sprintf("Aktuelle Anwendungshinweise der TR-02102 aufgrund neuer KI-Fortschritte, %s", [paragraph]),
	"page": "",
}

# Findings that are not backed by a statement of BSI.
pqtrail_source(section) := {
	"document": "pqtrail policy bsi-ecc-hinweis",
	"version": "2026-12-18",
	"section": section,
	"page": "",
}

finding(rule_id, severity, msg, a, source) := {
	"rule_id": rule_id,
	"severity": severity,
	"deadline": "",
	"message": msg,
	"asset_ref": asset_ref(a),
	"criticality": criticality(a),
	"source": source,
	"locations": locations(a),
}

severity_256(a) := "info" if {
	criticality(a) == "none"
} else := "low"

# Abs. 5: "Insbesondere sollten elliptische Kurven mit einer Schlüssellänge von
# 256 Bit vorsorglich durch Kurven mit einer Schlüssellänge von mindestens 384
# Bit zeitnah abgelöst werden." Abs. 2: "Eine akute Gefährdung ergibt sich aus
# den Veröffentlichungen nach derzeitiger Einschätzung nicht."
findings contains f if {
	some a in crypto_assets
	ec_asset(a)
	names := curves_256(a)
	count(names) > 0
	f := finding(
		"BSI-ECC-256", severity_256(a),
		sprintf("%s uses an elliptic curve with 256 bits (%s). BSI recommends, as a precaution, to replace such curves promptly by curves of at least 384 bits if a direct move to quantum-safe cryptography is not possible soon, prioritised by risk (Abs. 5). This does not replace the migration to quantum-safe cryptography and should not delay it. By BSI's present assessment there is no acute threat (Abs. 2). The text gives no date.", [object.get(a, "name", ""), concat(", ", names)]),
		a, note("Abs. 5"),
	)
}

findings contains f if {
	some a in crypto_assets
	ec_asset(a)
	count(curves_25519(a)) > 0
	f := finding(
		"BSI-ECC-CURVE25519", "info",
		sprintf("%s uses Curve25519, whose field has 255 bits. BSI's note of 2026-12-18 speaks of curves with 256 bits and does not name Curve25519 (X25519, Ed25519); whether its precautionary recommendation covers this curve is open. This is an observation of pqtrail, not a statement of BSI.", [object.get(a, "name", "")]),
		a, pqtrail_source("Curve25519"),
	)
}

findings contains f if {
	some a in crypto_assets
	ec_asset(a)
	f := finding(
		"BSI-ECC-CURVE-UNKNOWN", "info",
		sprintf("%s is an elliptic-curve asset: %s. BSI's note of 2026-12-18 recommends, as a precaution, to replace curves with 256 bits; whether this asset uses one has to be checked by hand. This is a limit of pqtrail's measurement, not a statement of BSI.", [object.get(a, "name", ""), undetermined(a)]),
		a, pqtrail_source("curve not determined"),
	)
}
