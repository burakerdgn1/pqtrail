package pqtrail.ietf_tls_baseline_test

import data.pqtrail.ietf_tls_baseline as policy

run(a) := out if {
	out := policy.findings with input as {"bom": {"components": [a]}, "evaluation_date": "2026-12-17"}
}

ids(a) := {f.rule_id | some f in run(a)}

cites(a) := {[f.rule_id, f.source.document, f.source.section] | some f in run(a)}

protocol(name, extra) := {
	"type": "cryptographic-asset", "bom-ref": "p", "name": name,
	"cryptoProperties": {"assetType": "protocol", "protocolProperties": object.union({"type": "tls"}, extra)},
}

suite(name) := protocol("TLS", {"cipherSuites": [{"name": name}]})

group(name, context) := {
	"type": "cryptographic-asset", "bom-ref": "g", "name": name,
	"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "key-agree"}},
	"evidence": {"occurrences": [{"location": "s.js", "line": 3, "additionalContext": context}]},
}

test_rfc7465_rc4 if {
	cites(suite("TLS_RSA_WITH_RC4_128_SHA")) == {["IETF-TLS-RC4", "RFC 7465", "2"]}
}

test_rfc7568_ssl3 if {
	cites(protocol("SSL 3.0", {"version": "3.0"})) == {["IETF-TLS-SSL3", "RFC 7568", "3"]}
}

test_rfc8996_tls10_and_tls11 if {
	cites(protocol("TLS 1.0", {"version": "1.0"})) == {["IETF-TLS-TLS10", "RFC 8996", "4"]}
	cites(protocol("TLS 1.1", {"version": "1.1"})) == {["IETF-TLS-TLS11", "RFC 8996", "5"]}
}

test_rfc9325_ssl2 if {
	cites(protocol("SSL 2.0", {"version": "2.0"})) == {["IETF-TLS-SSL2", "RFC 9325", "3.1.1"]}
}

test_rfc9325_null_and_weak_suites if {
	cites(suite("TLS_RSA_WITH_NULL_SHA256")) == {["IETF-TLS-NULL", "RFC 9325", "4.1"]}
	cites(suite("TLS_RSA_WITH_DES_CBC_SHA")) == {["IETF-TLS-WEAK", "RFC 9325", "4.1"]}
	ids(suite("TLS_RSA_EXPORT_WITH_RC4_40_MD5")) == {"IETF-TLS-RC4", "IETF-TLS-WEAK"}
}

test_rfc9325_curves if {
	cites(group("ECDH-P-192", "node:tls.connect")) == {["IETF-TLS-CURVE", "RFC 9325", "4.5"]}
	ids(group("ECDH-secp160k1", "tls:key-exchange versions=1.2")) == {"IETF-TLS-CURVE"}
	count(ids(group("ECDH-P-192", "node:crypto.createECDH"))) == 0
}

# SHOULD NOT and "not recommended" are not prohibitions.
test_only_prohibitions if {
	count(ids(protocol("TLS 1.2", {"version": "1.2"}))) == 0
	count(ids(protocol("TLS 1.3", {"version": "1.3"}))) == 0
	count(ids(protocol("UNRESOLVED", {}))) == 0
	count(ids(suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA"))) == 0
	count(ids(suite("TLS_RSA_WITH_AES_128_CBC_SHA"))) == 0
	count(ids(suite("TLS_DH_anon_WITH_AES_128_GCM_SHA256"))) == 0
	every name in ["X25519", "ECDH-P-224", "ECDH-P-256", "DH-2048"] {
		count(ids(group(name, "node:tls.connect"))) == 0
	}
}
