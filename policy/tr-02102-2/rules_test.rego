package pqtrail.tr02102_2_test

import data.pqtrail.tr02102_2

date := "2026-12-17"

run(a, d) := out if {
	out := tr02102_2.findings with input as {"bom": {"components": [a]}, "evaluation_date": d}
}

ids(a) := {f.rule_id | some f in run(a, date)}

protocol(name, extra) := {
	"type": "cryptographic-asset", "bom-ref": "p", "name": name,
	"cryptoProperties": {"assetType": "protocol", "protocolProperties": object.union({"type": "tls"}, extra)},
}

suites(names) := protocol("TLS", {"cipherSuites": [{"name": n} | some n in names]})

group(name, primitive, context) := {
	"type": "cryptographic-asset", "bom-ref": "g", "name": name,
	"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive}},
	"evidence": {"occurrences": [{"location": "s.js", "line": 3, "additionalContext": context}]},
}

code_group(name) := group(name, "key-agree", "node:tls.createServer")

test_versions if {
	ids(protocol("TLS 1.3", {"version": "1.3"})) == {"TR02102-2-TLS13"}
	ids(protocol("TLS 1.2", {"version": "1.2"})) == {"TR02102-2-TLS12"}
	ids(protocol("TLS 1.1", {"version": "1.1"})) == {"TR02102-2-VERSION"}
	ids(protocol("TLS 1.0", {"version": "1.0"})) == {"TR02102-2-VERSION"}
	ids(protocol("TLS 9", {"version": "9.9"})) == {"TR02102-2-VERSION-UNKNOWN"}
	ids(protocol("TLS", {})) == {"TR02102-2-NOTHING-STATED"}
}

test_contradicting_version_keeps_the_weak_reading if {
	"TR02102-2-VERSION" in ids(protocol("TLS 1.0", {"version": "1.3"}))
}

test_tls12_deadline if {
	some f in run(protocol("TLS 1.2", {"version": "1.2"}), "2032-01-01")
	f.severity == "critical"
}

test_suite_classes if {
	every c in [
		["TLS_RSA_WITH_RC4_128_SHA", "RC4"],
		["TLS_RSA_WITH_3DES_EDE_CBC_SHA", "3DES"],
		["TLS_RSA_WITH_DES_CBC_SHA", "3DES"],
		["TLS_RSA_WITH_NULL_SHA256", "NULL"],
		["TLS_NULL_WITH_NULL_NULL", "NULL"],
		["TLS_DH_anon_WITH_AES_128_GCM_SHA256", "ANON"],
		["TLS_RSA_EXPORT_WITH_RC4_40_MD5", "EXPORT"],
		["TLS_RSA_WITH_AES_128_GCM_SHA256", "NOT-LISTED"],
		["TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "NOT-LISTED"],
		["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "NOT-LISTED"],
		["TLS_CHACHA20_POLY1305_SHA256", "NOT-LISTED"],
		["TLS_PSK_WITH_AES_128_GCM_SHA256", "NOT-LISTED"],
	] {
		ids(suites([c[0]])) == {sprintf("TR02102-2-SUITE-%s", [c[1]])}
	}
}

test_recommended_suites if {
	ids(suites(["TLS_AES_256_GCM_SHA384"])) == {"TR02102-2-SUITE"}
	ids(suites(["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"])) == {"TR02102-2-SUITE-PERIOD"}
	ids(suites(["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"])) == {"TR02102-2-SUITE-PERIOD", "TR02102-2-CBC-ETM"}
	ids(suites(["ECDHE-RSA-AES128-GCM-SHA256"])) == {"TR02102-2-SUITE-UNRECOGNISED"}
}

test_suite_periods if {
	a := suites(["TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"])
	{f.deadline | some f in run(a, date)} == {"2026-12-31", "2029-12-31"}
	{f.severity | some f in run(a, "2027-01-01")} == {"critical", "low"}
}

test_table_sizes if {
	count(tr02102_2.suites_2031) == 15
	count(tr02102_2.suites_2029) == 16
	count(tr02102_2.suites_2026) == 20
}

test_groups if {
	ids(code_group("ECDH-P-256")) == {"TR02102-2-GROUP"}
	ids(code_group("ECDH-brainpoolP384r1")) == {"TR02102-2-GROUP"}
	ids(code_group("DH-3072")) == {"TR02102-2-GROUP"}
	ids(code_group("DH-2048")) == {"TR02102-2-GROUP-NOT-LISTED"}
	ids(code_group("X25519")) == {"TR02102-2-GROUP-NOT-LISTED"}
	ids(group("SecP256r1MLKEM768", "kem", "node:https.createServer")) == {"TR02102-2-GROUP-HYBRID"}
	ids(group("SecP384r1MLKEM1024", "kem", "tls:key-exchange versions=1.3")) == {"TR02102-2-GROUP-HYBRID"}
	ids(group("X25519MLKEM768", "kem", "tls:key-exchange versions=1.3")) == {"TR02102-2-GROUP-NOT-LISTED"}
	ids(group("ML-KEM-768", "kem", "node:tls.connect")) == {"TR02102-2-GROUP-NOT-LISTED"}
	ids(group("UNRESOLVED", "key-agree", "node:tls.connect")) == {"TR02102-2-UNRESOLVED"}
}

test_only_tls_uses_are_assessed if {
	count(ids(group("ECDH-P-256", "key-agree", "node:crypto.createECDH"))) == 0
	count(ids(group("AES-128-GCM", "ae", "tls:cipher-suite versions=1.2"))) == 0
	a := object.union(code_group("ECDH-P-256"), {"evidence": {"occurrences": [
		{"location": "a.js", "line": 1, "additionalContext": "node:crypto.createECDH"},
		{"location": "b.js", "line": 2, "additionalContext": "node:tls.connect"},
	]}})
	{f.locations | some f in run(a, date)} == {[{"location": "b.js", "line": 2}]}
}

test_unresolved_protocol if {
	ids(protocol("UNRESOLVED", {})) == {"TR02102-2-UNRESOLVED"}
}

test_other_protocols_are_out_of_scope if {
	a := {"type": "cryptographic-asset", "name": "SSH", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "ssh"}}}
	count(ids(a)) == 0
}

test_sources_listed if {
	every a in [protocol("TLS 1.2", {"version": "1.2"}), suites(["TLS_RSA_WITH_RC4_128_SHA"]), code_group("X25519")] {
		every f in run(a, date) {
			f.source.document == "BSI TR-02102-2"
			f.source.section != ""
			f.source.page != ""
		}
	}
}

test_unlisted_groups_are_low_and_not_prohibited if {
	every name in ["X25519", "X448", "DH-2048", "ECDH-secp256k1"] {
		some f in run(code_group(name), date)
		f.severity == "low"
		contains(f.message, "not among the BSI recommendations")
		contains(f.message, "it is not prohibited")
	}
	every a in [group("X25519MLKEM768", "kem", "node:tls.connect"), group("ML-KEM-768", "kem", "node:tls.connect")] {
		some f in run(a, date)
		f.severity == "low"
		contains(f.message, "it is not prohibited")
	}
}

test_groups_below_rfc_minimum_are_not_called_permitted if {
	every name in ["ECDH-P-192", "ECDH-secp160r1", "ECDH-brainpoolP160r1", "DH-1024"] {
		some f in run(code_group(name), date)
		f.severity == "medium"
		not contains(f.message, "prohibited")
	}
}
