# BSI TR-02102-2 (version 2026-01) rules for TLS assets of pqtrail CBOMs:
# protocol versions, cipher suites and key agreement groups. Policy version
# 2026-01.1: against 2026-01 only the rules for the three hybrid groups that
# BSI's web page on TR-02102 names (state of the page: 2026-12-18) changed; see
# README.md.
#
# Input and output are as for tr-02102-1; data.pqtrail.tr02102_2.findings.
#
# Page numbers refer to the English edition (BSI-TR-02102-2-en.pdf); section
# numbers are identical in the German edition. What the text does not state is
# not encoded; see UNVERIFIED.md.
#
# The web page has no page numbers: citations are the section heading and the
# paragraph ("Abs.") after it, counted from 1, in the German text, which
# prevails (docs/sources/BSI-TR-02102-Anwendungshinweise-2026-12-18-de.html).
#
# The TR does not grade its recommendations: every severity is pqtrail's own
# judgement, not a statement of the BSI. "Use up to" a year means until the end
# of that year (Section 3.1.1); "2032+" is encoded without a deadline.
package pqtrail.tr02102_2

policy_version := "2026-01.1"

tr(section, page) := {"document": "BSI TR-02102-2", "version": "2026-01", "section": section, "page": page}

# The note on TLS 1.3 in the section on TR-02102-2 of the web page.
web_note := {
	"document": "BSI TR-02102 Anwendungshinweise (Webseite)",
	"version": "2026-12-18",
	"section": "BSI TR-02102-2, Abs. 2 (Hinweis zu TLS 1.3)",
	"page": "",
}

pqtrail_source(section) := {"document": "pqtrail policy tr-02102-2", "version": policy_version, "section": section, "page": ""}

deadline_passed(deadline) if {
	deadline != ""
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, input.evaluation_date)
	input.evaluation_date > deadline
}

effective_severity(base, deadline) := "critical" if {
	deadline_passed(deadline)
} else := base

effective_message(msg, deadline) := sprintf("%s Deadline %s has passed (evaluation date %s).", [msg, deadline, input.evaluation_date]) if {
	deadline_passed(deadline)
} else := msg

location(o) := {"location": object.get(o, "location", ""), "line": object.get(o, "line", 0)}

# A group asset may be shared with non-TLS uses; only the TLS ones are listed.
locations(a) := [location(o) | some o in tls_occurrences(a)] if {
	is_tls_group(a)
} else := [location(o) | some o in object.get(a, ["evidence", "occurrences"], [])]

criticality_field(a) := {"criticality": c} if {
	c := input.context.assets[object.get(a, "bom-ref", "")].criticality
	c in {"none", "normal", "high", "critical"}
} else := {}

finding(rule_id, severity, deadline, msg, a, source) := object.union(
	{
		"rule_id": rule_id,
		"severity": effective_severity(severity, deadline),
		"deadline": deadline,
		"message": effective_message(msg, deadline),
		"asset_ref": object.get(a, "bom-ref", ""),
		"source": source,
		"locations": locations(a),
	},
	criticality_field(a),
)

in_scope(a) if is_tls_protocol(a)

in_scope(a) if is_tls_group(a)

findings contains f if {
	some a in crypto_assets
	in_scope(a)
	unresolved(a)
	f := finding(
		"TR02102-2-UNRESOLVED", "medium", "",
		"Cannot be evaluated: the TLS setting is not statically determined. Manual review required.",
		a, pqtrail_source("unresolved assets"),
	)
}

# ---------------------------------------------------------------------------
# Protocol versions (Section 3.2, Table 2)
# ---------------------------------------------------------------------------

protocols contains a if {
	some a in crypto_assets
	is_tls_protocol(a)
	not unresolved(a)
}

findings contains f if {
	some a in protocols
	"1.3" in versions(a)
	f := finding(
		"TR02102-2-TLS13", "info", "",
		"TLS 1.3 is recommended and should be used in preference.",
		a, tr("3.2 (Table 2)", "6"),
	)
}

findings contains f if {
	some a in protocols
	"1.2" in versions(a)
	f := finding(
		"TR02102-2-TLS12", "low", "2031-12-31",
		"TLS 1.2 is only recommended until the end of 2031.",
		a, tr("3.2 (Table 2)", "6"),
	)
}

findings contains f if {
	some a in protocols
	some v in versions(a)
	v in {"1.0", "1.1", "2.0", "3.0", "2", "3"}
	f := finding(
		"TR02102-2-VERSION", "high", "",
		sprintf("Protocol version %s is not recommended (TLS 1.0, TLS 1.1, SSL 2.0 and SSL 3.0 are not).", [v]),
		a, tr("3.2", "6"),
	)
}

findings contains f if {
	some a in protocols
	some v in versions(a)
	not v in {"1.0", "1.1", "1.2", "1.3", "2.0", "3.0", "2", "3"}
	f := finding(
		"TR02102-2-VERSION-UNKNOWN", "medium", "",
		sprintf("Unknown protocol version %q; it cannot be assessed. Manual review required.", [v]),
		a, pqtrail_source("unknown values"),
	)
}

findings contains f if {
	some a in protocols
	count(versions(a)) == 0
	count(suites(a)) == 0
	f := finding(
		"TR02102-2-NOTHING-STATED", "low", "",
		"The TLS asset states neither a version nor cipher suites. Manual review required.",
		a, pqtrail_source("unknown values"),
	)
}

# ---------------------------------------------------------------------------
# Cipher suites (Tables 3, 4, 5 and 13)
# ---------------------------------------------------------------------------

# Suite -> last year of use; "" for "2032+".
suite_table := object.union_n([
	{s: "" | some s in ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_AES_128_CCM_SHA256"]},
	{s: "2031" | some s in suites_2031},
	{s: "2029" | some s in suites_2029},
	{s: "2026" | some s in suites_2026},
])

suites_2031 := array.concat(
	[sprintf("TLS_ECDHE_%s_WITH_%s", [auth, enc]) |
		some auth in ["ECDSA", "RSA"]
		some enc in ["AES_128_CBC_SHA256", "AES_256_CBC_SHA384", "AES_128_GCM_SHA256", "AES_256_GCM_SHA384"]
	],
	[
		"TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
		"TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
		"TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
		"TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
		"TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256",
	],
)

suites_2029 := array.concat(
	[sprintf("TLS_DHE_%s_WITH_%s", [auth, enc]) |
		some auth in ["DSS", "RSA"]
		some enc in ["AES_128_CBC_SHA256", "AES_256_CBC_SHA256", "AES_128_GCM_SHA256", "AES_256_GCM_SHA384"]
	],
	[
		"TLS_DHE_RSA_WITH_AES_128_CCM",
		"TLS_DHE_RSA_WITH_AES_256_CCM",
		"TLS_DHE_PSK_WITH_AES_128_CBC_SHA256",
		"TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
		"TLS_DHE_PSK_WITH_AES_128_GCM_SHA256",
		"TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
		"TLS_DHE_PSK_WITH_AES_128_CCM",
		"TLS_DHE_PSK_WITH_AES_256_CCM",
	],
)

suites_2026 := array.concat(
	array.concat(
		[sprintf("TLS_ECDH_%s_WITH_%s", [auth, enc]) |
			some auth in ["ECDSA", "RSA"]
			some enc in ["AES_128_CBC_SHA256", "AES_256_CBC_SHA384", "AES_128_GCM_SHA256", "AES_256_GCM_SHA384"]
		],
		[sprintf("TLS_DH_%s_WITH_%s", [auth, enc]) |
			some auth in ["DSS", "RSA"]
			some enc in ["AES_128_CBC_SHA256", "AES_256_CBC_SHA256", "AES_128_GCM_SHA256", "AES_256_GCM_SHA384"]
		],
	),
	[
		"TLS_RSA_PSK_WITH_AES_128_CBC_SHA256",
		"TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
		"TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
		"TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
	],
)

iana_name(s) if regex.match(`^TLS_([A-Za-z0-9_]+_WITH_|AES_|CHACHA20_|SM4_)[A-Za-z0-9_]+$`, s)

# The classes of suites that are reported on their own; the first that fits.
suite_class(s) := "NULL" if {
	regex.match(`_NULL(_|$)`, s)
} else := "ANON" if {
	contains(s, "_anon_")
} else := "EXPORT" if {
	contains(s, "EXPORT")
} else := "RC4" if {
	contains(s, "_RC4_")
} else := "3DES" if {
	regex.match(`_(3DES|DES|DES40)_`, s)
} else := "NOT-LISTED" if {
	not suite_table[s]
}

class_rule := {
	"NULL": ["critical", "Cipher suites without encryption (NULL) are not recommended", "3.3.1, 3.4.4", "7, 14"],
	"ANON": ["critical", "Cipher suites without authentication (anonymous) are not among the recommended suites", "3.3.1, 3.4.4", "7, 14"],
	"EXPORT": ["critical", "EXPORT cipher suites are not among the recommended suites", "3.3.1, 3.4.4", "7, 14"],
	"RC4": ["critical", "RC4 cipher suites are not among the recommended suites (nor is RC4 itself, TR-02102-1 Section 3.2)", "3.3.1, 3.4.4", "7, 14"],
	"3DES": ["high", "DES / 3DES cipher suites are not among the recommended suites (nor are these block ciphers, TR-02102-1 Section 3.1)", "3.3.1, 3.4.4", "7, 14"],
	"NOT-LISTED": ["medium", "Cipher suites not listed in Tables 3, 4, 5 or 13 (not listed does not by itself mean insecure, Section 1)", "1, 3.3.1, 3.4.4", "4, 7, 14"],
}

findings contains f if {
	some a in protocols
	some class, rule in class_rule
	names := sort([s | some s in suites(a); iana_name(s); suite_class(s) == class])
	count(names) > 0
	f := finding(
		sprintf("TR02102-2-SUITE-%s", [class]), rule[0], "",
		sprintf("%s: %s.", [rule[1], concat(", ", names)]),
		a, tr(rule[2], rule[3]),
	)
}

findings contains f if {
	some a in protocols
	names := sort([s | some s in suites(a); not iana_name(s)])
	count(names) > 0
	f := finding(
		"TR02102-2-SUITE-UNRECOGNISED", "medium", "",
		sprintf("Not an IANA cipher suite name, so it cannot be assessed: %s. Manual review required.", [concat(", ", names)]),
		a, pqtrail_source("unknown values"),
	)
}

# Listed suites, one finding per last year of use.
listed(a, year) := sort([s | some s in suites(a); suite_table[s] == year; not suite_class(s)])

findings contains f if {
	some a in protocols
	names := listed(a, "")
	count(names) > 0
	f := finding(
		"TR02102-2-SUITE", "info", "",
		sprintf("Recommended TLS 1.3 cipher suites: %s.", [concat(", ", names)]),
		a, tr("3.4.4 (Table 13)", "14"),
	)
}

year_source := {
	"2031": tr("3.3.1.1, 3.3.1.3 (Tables 3, 5)", "7, 8, 9"),
	"2029": tr("3.3.1.1, 3.3.1.3 (Tables 3, 5)", "7, 8, 9"),
	"2026": tr("3.3.1.2, 3.3.1.3 (Tables 4, 5)", "8, 9"),
}

findings contains f if {
	some a in protocols
	some year, source in year_source
	names := listed(a, year)
	count(names) > 0
	f := finding(
		"TR02102-2-SUITE-PERIOD", "low", sprintf("%s-12-31", [year]),
		sprintf("TLS 1.2 cipher suites recommended only until the end of %s: %s.", [year, concat(", ", names)]),
		a, source,
	)
}

findings contains f if {
	some a in protocols
	names := sort([s | some s in suites(a); suite_table[s]; contains(s, "_CBC_")])
	count(names) > 0
	f := finding(
		"TR02102-2-CBC-ETM", "low", "",
		sprintf("CBC cipher suites are recommended only together with the Encrypt-then-MAC extension (RFC 7366), which the asset does not show: %s.", [concat(", ", names)]),
		a, tr("3.3.1 (notes), 3.3.4.5", "8, 9, 11"),
	)
}

# ---------------------------------------------------------------------------
# Key agreement groups (Tables 6 and 10; the web page for hybrid groups)
# ---------------------------------------------------------------------------

groups contains a if {
	some a in crypto_assets
	is_tls_group(a)
	not unresolved(a)
}

ec_groups := {
	"ecdh-p-256", "ecdh-p-384", "ecdh-p-521",
	"ecdh-brainpoolp256r1", "ecdh-brainpoolp384r1", "ecdh-brainpoolp512r1",
}

ffdhe_groups := {"dh-3072", "dh-4096"}

# Web page: "Die supported groups SecP256r1MLKEM768 und SecP384r1MLKEM1024 aus
# RFC 10024 werden in der nächsten Version der TR-02102-2 empfohlen und können
# auch ab sofort TR-konform in TLS 1.3 eingesetzt werden."
announced_hybrids := {"secp256r1mlkem768", "secp384r1mlkem1024"}

# Web page, next sentence: "Zusätzlich zu diesen beiden Gruppen kann auch
# X25519MLKEM768 eingesetzt werden."
usable_hybrids := {"x25519mlkem768"}

named_hybrids := announced_hybrids | usable_hybrids

# The TLS versions that an occurrence states (server probe); empty for code.
stated_versions(o) := {v |
	some m in regex.find_all_string_submatch_n(`(?:^| )versions=([^ ]+)`, object.get(o, "additionalContext", ""), 1)
	some v in split(m[1], ",")
}

# The note is about TLS 1.3. An occurrence with no stated version is included
# and the message says so.
tls13_uses(a) := [o |
	some o in tls_occurrences(a)
	covered_by_note(stated_versions(o))
]

covered_by_note(vs) if count(vs) == 0

covered_by_note(vs) if "1.3" in vs

other_uses(a) := [o |
	some o in tls_occurrences(a)
	count(stated_versions(o) - {"1.3"}) > 0
]

version_note(uses) := " The TLS version is not known from this asset; BSI's note is about TLS 1.3 only." if {
	some o in uses
	count(stated_versions(o)) == 0
} else := ""

at_uses(f, uses) := object.union(f, {"locations": [location(o) | some o in uses]})

findings contains f if {
	some a in groups
	group_name(a) in ec_groups
	f := finding(
		"TR02102-2-GROUP", "low", "2031-12-31",
		sprintf("%s is a recommended group; the sole use of classical key agreement is only recommended until the end of 2031.", [a.name]),
		a, tr("3.3.2, 3.4.2 (Tables 6, 10)", "9, 12"),
	)
}

# The asset does not say for which TLS version: the earlier date of the two
# tables applies.
findings contains f if {
	some a in groups
	group_name(a) in ffdhe_groups
	f := finding(
		"TR02102-2-GROUP", "low", "2029-12-31",
		sprintf("%s (ffdhe) is a recommended group: in TLS 1.2 until the end of 2029, in TLS 1.3 until the end of 2031. The TLS version is not known from this asset, so the earlier date applies.", [a.name]),
		a, tr("3.3.2, 3.4.2 (Tables 6, 10)", "9, 12"),
	)
}

findings contains f if {
	some a in groups
	group_name(a) in announced_hybrids
	uses := tls13_uses(a)
	count(uses) > 0
	f := at_uses(
		finding(
			"TR02102-2-GROUP-HYBRID", "info", "",
			sprintf("%s (RFC 10024) is a quantum-safe hybrid group that can be used in TLS 1.3 now in line with the TR, according to BSI's web page of 2026-12-18. BSI will recommend it in the next version of TR-02102-2; it is not in Table 10 of version 2026-01.%s", [a.name, version_note(uses)]),
			a, web_note,
		),
		uses,
	)
}

findings contains f if {
	some a in groups
	group_name(a) in usable_hybrids
	uses := tls13_uses(a)
	count(uses) > 0
	f := at_uses(
		finding(
			"TR02102-2-GROUP-HYBRID-USABLE", "info", "",
			sprintf("%s can also be used in TLS 1.3, in addition to SecP256r1MLKEM768 and SecP384r1MLKEM1024, according to BSI's web page of 2026-12-18. The page does not announce a recommendation for it, as it does for those two groups, and it is not in Table 10 of TR-02102-2 version 2026-01.%s", [a.name, version_note(uses)]),
			a, web_note,
		),
		uses,
	)
}

findings contains f if {
	some a in groups
	group_name(a) in named_hybrids
	uses := other_uses(a)
	count(uses) > 0
	vs := sort({v | some o in uses; some v in (stated_versions(o) - {"1.3"})})
	f := at_uses(
		finding(
			"TR02102-2-GROUP-NOT-LISTED", "low", "",
			sprintf("Group %s was seen with TLS %s. It is not among the BSI recommendations (Tables 6 and 10), and BSI's web page of 2026-12-18 names it for TLS 1.3 only; it is not prohibited (TR-02102-2 forbids no group by name, and not listed does not by itself mean insecure, Section 1).", [a.name, concat(", ", vs)]),
			a, tr("1, 3.3.2, 3.4.2 (Tables 6, 10)", "4, 9, 12"),
		),
		uses,
	)
}

findings contains f if {
	some a in groups
	n := group_name(a)
	not n in ((ec_groups | ffdhe_groups) | named_hybrids)
	not below_rfc_minimum(n)
	f := finding(
		"TR02102-2-GROUP-NOT-LISTED", "low", "",
		sprintf("Group %s is not among the BSI recommendations (Tables 6 and 10); it is not prohibited (TR-02102-2 forbids no group by name, and not listed does not by itself mean insecure, Section 1).%s", [a.name, unlisted_note(n)]),
		a, tr("1, 3.3.2, 3.4.2 (Tables 6, 10)", "4, 9, 12"),
	)
}

# Groups that RFC 9325 rules out: the message must not call them permitted.
findings contains f if {
	some a in groups
	n := group_name(a)
	below_rfc_minimum(n)
	f := finding(
		"TR02102-2-GROUP-NOT-LISTED", "medium", "",
		sprintf("Group %s is not among the BSI recommendations (Tables 6 and 10) and is below the minimum size of RFC 9325 Section 4.5.", [a.name]),
		a, tr("1, 3.3.2, 3.4.2 (Tables 6, 10)", "4, 9, 12"),
	)
}

below_rfc_minimum(n) if regex.match(`^ecdh-(p-192|secp(112|128|160|192)[rk][12]|sect(113|131|163|193)[rk][12]|brainpoolp(160|192)[rt]1)$`, n)

below_rfc_minimum(n) if {
	some m in regex.find_all_string_submatch_n(`^dh-([0-9]+)$`, n, 1)
	to_number(m[1]) < 2048
}

unlisted_note(n) := " The TR intends to recommend quantum-safe mechanisms only in hybrid use." if {
	n in pq_groups
} else := ""
