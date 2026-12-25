# The TLS 1.3 note on the BSI web page of 2026-12-18: what it says, and what it
# does not say.
package pqtrail.tr02102_2_test

import data.pqtrail.tr02102_2

# "opa test <this directory>" mounts data.json at the root.
metadata := data.pqtrail.policy

web := {
	"document": "BSI TR-02102 Anwendungshinweise (Webseite)",
	"version": "2026-12-18",
	"section": "BSI TR-02102-2, Abs. 2 (Hinweis zu TLS 1.3)",
	"page": "",
}

probe(name, versions) := group(name, "kem", sprintf("tls:key-exchange versions=%s", [versions]))

# The single finding of an asset.
sole(a) := f if {
	fs := run(a, date)
	count(fs) == 1
	some f in fs
}

test_rfc_10024_groups_can_be_used_in_line_with_the_tr if {
	every name in ["SecP256r1MLKEM768", "SecP384r1MLKEM1024"] {
		f := sole(probe(name, "1.3"))
		f.rule_id == "TR02102-2-GROUP-HYBRID"
		f.severity == "info"
		f.deadline == ""
		f.source == web
		every s in ["RFC 10024", "in TLS 1.3 now", "in line with the TR", "next version of TR-02102-2", "not in Table 10"] {
			contains(f.message, s)
		}
	}
}

test_x25519mlkem768_can_also_be_used if {
	f := sole(probe("X25519MLKEM768", "1.3"))
	f.rule_id == "TR02102-2-GROUP-HYBRID-USABLE"
	f.severity == "info"
	f.deadline == ""
	f.source == web
	contains(f.message, "can also be used in TLS 1.3")
	contains(f.message, "does not announce a recommendation")

	# The page says this of the other two groups only.
	not contains(f.message, "in line with the TR")
	not contains(f.message, "RFC 10024")
}

test_hybrid_findings_do_not_escalate if {
	every name in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] {
		{f.severity | some f in run(probe(name, "1.3"), "2040-01-01")} == {"info"}
	}
}

# Code does not show the version that is negotiated.
test_unknown_tls_version_is_said if {
	every name in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] {
		f := sole(group(name, "kem", "node:tls.connect"))
		f.severity == "info"
		contains(f.message, "The TLS version is not known from this asset")
		not contains(sole(probe(name, "1.3")).message, "not known")
	}
}

# The page speaks of TLS 1.3 only.
test_other_tls_versions_are_not_covered if {
	every name in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"] {
		f := sole(probe(name, "1.2"))
		f.rule_id == "TR02102-2-GROUP-NOT-LISTED"
		f.severity == "low"
		f.source.document == "BSI TR-02102-2"
		contains(f.message, "for TLS 1.3 only")
		contains(f.message, "TLS 1.2")
		not contains(f.message, "can be used")
	}
}

test_mixed_versions_give_both_with_their_places if {
	{f.rule_id | some f in run(probe("X25519MLKEM768", "1.2,1.3"), date)} == {"TR02102-2-GROUP-HYBRID-USABLE", "TR02102-2-GROUP-NOT-LISTED"}
	a := object.union(probe("X25519MLKEM768", "1.3"), {"evidence": {"occurrences": [
		{"location": "tls://a:443", "additionalContext": "tls:key-exchange versions=1.3 sni=a"},
		{"location": "tls://b:443", "additionalContext": "tls:key-exchange versions=1.2 sni=b"},
	]}})
	{[f.rule_id, f.locations] | some f in run(a, date)} == {
		["TR02102-2-GROUP-HYBRID-USABLE", [{"location": "tls://a:443", "line": 0}]],
		["TR02102-2-GROUP-NOT-LISTED", [{"location": "tls://b:443", "line": 0}]],
	}
}

# Names that the page does not contain get what version 2026-01 gave them.
test_groups_the_page_does_not_name if {
	every name in [
		"X25519Kyber768Draft00", "SecP256r1Kyber768Draft00", "X25519MLKEM512", "X25519MLKEM1024", "X448MLKEM1024",
		"SecP256r1MLKEM1024", "SecP384r1MLKEM768", "SecP521r1MLKEM1024", "X25519MLKEM768Draft00",
		"curveSM2MLKEM768", "ML-KEM-768", "ML-KEM-1024", "X25519",
	] {
		f := sole(probe(name, "1.3"))
		f.rule_id == "TR02102-2-GROUP-NOT-LISTED"
		f.severity == "low"
		f.source.document == "BSI TR-02102-2"
	}
}

# The web page changes no classical group and no protocol version.
test_other_rules_keep_the_tr_as_source if {
	every a in [code_group("ECDH-P-256"), code_group("DH-3072"), protocol("TLS 1.3", {"version": "1.3"}), protocol("TLS 1.2", {"version": "1.2"})] {
		every f in run(a, date) {
			f.source.document == "BSI TR-02102-2"
			f.source.version == "2026-01"
		}
	}
}

test_metadata_and_declared_sources if {
	metadata.name == "tr-02102-2"
	metadata.version == "2026-01.1"
	declared := {[s.document, s.version] | some s in metadata.sources}
	cited := {[f.source.document, f.source.version] |
		some a in [probe("X25519MLKEM768", "1.3"), code_group("X25519"), protocol("UNRESOLVED", {})]
		some f in run(a, date)
	}
	cited == declared
	tr02102_2.policy_version == metadata.version
}
