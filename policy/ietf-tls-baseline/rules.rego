# What the IETF RFCs explicitly forbid for TLS (MUST NOT), and nothing else.
#
# Input and output are as for tr-02102-1;
# data.pqtrail.ietf_tls_baseline.findings. Sources: RFC 7465, RFC 7568,
# RFC 8996, RFC 9325 (docs/sources/). No finding does not mean compliant; see
# UNVERIFIED.md.
#
# The RFCs do not grade their prohibitions: every severity is pqtrail's own
# judgement.
package pqtrail.ietf_tls_baseline

rfc(number, section) := {"document": sprintf("RFC %s", [number]), "version": number, "section": section, "page": ""}

location(o) := {"location": object.get(o, "location", ""), "line": object.get(o, "line", 0)}

# A group asset may be shared with non-TLS uses; only the TLS ones are listed.
locations(a) := [location(o) | some o in tls_occurrences(a)] if {
	is_tls_group(a)
} else := [location(o) | some o in object.get(a, ["evidence", "occurrences"], [])]

criticality_field(a) := {"criticality": c} if {
	c := input.context.assets[object.get(a, "bom-ref", "")].criticality
	c in {"none", "normal", "high", "critical"}
} else := {}

finding(rule_id, severity, msg, a, source) := object.union(
	{
		"rule_id": rule_id,
		"severity": severity,
		"deadline": "",
		"message": msg,
		"asset_ref": object.get(a, "bom-ref", ""),
		"source": source,
		"locations": locations(a),
	},
	criticality_field(a),
)

protocols contains a if {
	some a in crypto_assets
	is_tls_protocol(a)
	not unresolved(a)
}

# ---------------------------------------------------------------------------
# Protocol versions
# ---------------------------------------------------------------------------

version_rule := {
	"2": ["SSL2", "critical", "SSL 2.0 must not be negotiated.", "9325", "3.1.1"],
	"2.0": ["SSL2", "critical", "SSL 2.0 must not be negotiated.", "9325", "3.1.1"],
	"3": ["SSL3", "critical", "SSL 3.0 must not be used.", "7568", "3"],
	"3.0": ["SSL3", "critical", "SSL 3.0 must not be used.", "7568", "3"],
	"1.0": ["TLS10", "high", "TLS 1.0 must not be used.", "8996", "4"],
	"1.1": ["TLS11", "high", "TLS 1.1 must not be used.", "8996", "5"],
}

findings contains f if {
	some a in protocols
	some v in versions(a)
	rule := version_rule[v]
	f := finding(sprintf("IETF-TLS-%s", [rule[0]]), rule[1], rule[2], a, rfc(rule[3], rule[4]))
}

# ---------------------------------------------------------------------------
# Cipher suites (IANA names)
# ---------------------------------------------------------------------------

suite_rule := {
	"RC4": ["_RC4_", "RC4 cipher suites must not be offered or selected", "7465", "2"],
	"NULL": ["_NULL(_|$)", "Cipher suites with NULL encryption must not be negotiated", "9325", "4.1"],
	# Triple DES has 112 bits and is therefore not matched.
	"WEAK": ["EXPORT|_(DES|DES40)_", "Cipher suites with less than 112 bits of security must not be negotiated", "9325", "4.1"],
}

findings contains f if {
	some a in protocols
	some id, rule in suite_rule
	names := sort([s |
		some s in suites(a)
		startswith(s, "TLS_")
		regex.match(rule[0], s)
	])
	count(names) > 0
	f := finding(
		sprintf("IETF-TLS-%s", [id]), "critical",
		sprintf("%s: %s.", [rule[1], concat(", ", names)]),
		a, rfc(rule[2], rule[3]),
	)
}

# ---------------------------------------------------------------------------
# Key agreement curves of less than 224 bits
# ---------------------------------------------------------------------------

findings contains f if {
	some a in crypto_assets
	is_tls_group(a)
	not unresolved(a)
	regex.match(`^ecdh-(p-192|secp(112|128|160|192)[rk][12]|sect(113|131|163|193)[rk][12]|brainpoolp(160|192)[rt]1)$`, group_name(a))
	f := finding(
		"IETF-TLS-CURVE", "high",
		sprintf("Curves of less than 224 bits must not be used: %s.", [a.name]),
		a, rfc("9325", "4.5"),
	)
}
