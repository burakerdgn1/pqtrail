package pqtrail.bsi_ecc_hinweis_test

import data.pqtrail.bsi_ecc_hinweis as ecc

default_date := "2027-01-15"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

typed(name, cp) := {
	"type": "cryptographic-asset",
	"bom-ref": "crypto:test",
	"name": name,
	"cryptoProperties": cp,
	"evidence": {"occurrences": [{"location": "src/a.ts", "line": 3, "offset": 14}]},
	"properties": [{"name": "pqtrail:resolution", "value": "resolved"}],
}

asset(name, ap) := typed(name, {"assetType": "algorithm", "algorithmProperties": ap})

certificate(name) := typed(name, {"assetType": "certificate", "certificateProperties": {}})

key(name) := typed(name, {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key"}})

sig(name, curve) := asset(name, {"primitive": "signature", "algorithmFamily": "ECDSA", "ellipticCurve": curve})

ka(name, curve) := asset(name, {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": curve})

run_with(a, extra) := fs if {
	fs := ecc.findings with input as object.union({"bom": {"components": [a]}, "evaluation_date": default_date}, extra)
}

run(a) := run_with(a, {})

crit(c) := {"context": {"assets": {"crypto:test": {"criticality": c, "mosca": {"atRisk": true}}}}}

ids(fs) := {f.rule_id | some f in fs}

only(fs) := f if {
	count(fs) == 1
	some f in fs
}

ecdsa_p256 := sig("ECDSA-P-256", "nist/P-256")

ecdsa_p384 := sig("ECDSA-P-384", "nist/P-384")

ed25519 := asset("Ed25519", {"primitive": "signature", "algorithmFamily": "EdDSA", "ellipticCurve": "other/Ed25519"})

x25519 := ka("X25519", "other/Curve25519")

ecdsa_no_curve := asset("ECDSA-SHA-256", {"primitive": "signature", "algorithmFamily": "ECDSA"})

heading := "Aktuelle Anwendungshinweise der TR-02102 aufgrund neuer KI-Fortschritte"

# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------

metadata := data.pqtrail.policy

test_metadata_declares_cited_sources if {
	metadata.name == "bsi-ecc-hinweis"
	metadata.version == "2026-12-18.1"
	cited := {[f.source.document, f.source.version] |
		some a in [ecdsa_p256, ed25519, ecdsa_no_curve]
		some f in run(a)
	}
	cited == {[s.document, s.version] | some s in metadata.sources}
	count(cited) == 2
}

# ---------------------------------------------------------------------------
# BSI-ECC-256
# ---------------------------------------------------------------------------

test_ecc256_shape if {
	f := only(run(ecdsa_p256))
	f.rule_id == "BSI-ECC-256"
	f.severity == "low"
	f.deadline == ""
	f.asset_ref == "crypto:test"
	f.criticality == "normal"
	f.locations == [{"location": "src/a.ts", "line": 3}]
	f.source == {
		"document": "BSI TR-02102 Anwendungshinweise (Webseite)",
		"version": "2026-12-18",
		"section": sprintf("%s, Abs. 5", [heading]),
		"page": "",
	}
}

test_ecc256_message if {
	m := only(run(ecdsa_p256)).message
	every s in [
		"as a precaution", "promptly", "at least 384 bits",
		"if a direct move to quantum-safe cryptography is not possible soon",
		"prioritised by risk", "does not replace the migration to quantum-safe cryptography",
		"no acute threat", "gives no date", "Abs. 5", "Abs. 2",
	] {
		contains(m, s)
	}
	not regex.match(`(?i)\b(must|shall|required|requires|mandatory|compliant|insecure|broken)\b`, m)
}

test_ecc256_every_spelling_of_the_curve if {
	every c in [
		"nist/P-256", "secg/secp256r1", "x962/prime256v1", "secg/secp256k1", "x963/ansip256k1",
		"brainpool/brainpoolP256r1", "brainpool/brainpoolP256t1", "anssi/FRP256v1",
		"gost/id-tc26-gost-3410-2012-256-paramSetA", "oakley/256-bit Random ECP Group", "P-256",
	] {
		only(run(sig("ECDSA", c))).rule_id == "BSI-ECC-256"
		only(run(asset("ECDSA", {"primitive": "signature", "curve": c}))).rule_id == "BSI-ECC-256"
	}
}

test_ecc256_from_the_name if {
	every n in [
		"ECDSA-P-256", "ECDSA-P256-SHA256", "ECDH-secp256k1", "ECDH-prime256v1", "ECDSA-brainpoolP256t1",
		"ecdsa-sha2-nistp256", "NIST P-256", "secp256r1", "secp256r1tls13", "brainpoolP256r1tls13",
	] {
		only(run(asset(n, {"primitive": "signature"}))).rule_id == "BSI-ECC-256"
	}
	only(run(certificate("X.509 ECDSA-P-256"))).rule_id == "BSI-ECC-256"
	only(run(key("private-key ECDSA-P-256"))).rule_id == "BSI-ECC-256"
}

# Groups of the TLS probe and the code scanner are algorithm assets with a
# curve; an imported one may carry the IANA name only.
test_ecc256_tls_group if {
	occ := {"evidence": {"occurrences": [{"location": "tls://127.0.0.1:443", "additionalContext": "tls:key-exchange versions=1.3"}]}}
	every a in [ka("ECDH-P-256", "nist/P-256"), asset("secp256r1", {"primitive": "key-agree"})] {
		f := only(run(object.union(a, occ)))
		f.rule_id == "BSI-ECC-256"
		f.locations == [{"location": "tls://127.0.0.1:443", "line": 0}]
	}
	only(run(object.union(asset("x25519", {"primitive": "key-agree"}), occ))).rule_id == "BSI-ECC-CURVE25519"
}

test_ecc256_never_escalates if {
	every d in ["2026-12-18", "2030-12-31", "2099-01-01"] {
		f := only(run_with(ecdsa_p256, {"evaluation_date": d}))
		f.severity == "low"
		f.deadline == ""
	}
}

test_ecc256_criticality if {
	every c in ["normal", "high", "critical"] {
		f := only(run_with(ecdsa_p256, crit(c)))
		f.severity == "low"
		f.criticality == c
	}
	f := only(run_with(ecdsa_p256, crit("none")))
	f.rule_id == "BSI-ECC-256"
	f.severity == "info"
	f.criticality == "none"
}

# Contradicting fields: the shorter curve counts.
test_ecc256_contradicting_curves if {
	ids(run(sig("ECDSA-P-384", "nist/P-256"))) == {"BSI-ECC-256"}
	ids(run(sig("ECDSA-P-256", "nist/P-384"))) == {"BSI-ECC-256"}
	ids(run(sig("ECDSA-P-256", "other/Curve25519"))) == {"BSI-ECC-256", "BSI-ECC-CURVE25519"}
}

# A classical asset that only mentions a post-quantum scheme stays classical.
test_ecc256_conflicting_asset if {
	ids(run(asset("ECDH-P-256", {"primitive": "kem", "algorithmFamily": "ML-KEM"}))) == {"BSI-ECC-256"}
	ids(run(ka("ECDH-P-256 (pre-ML-KEM-768 legacy)", "nist/P-256"))) == {"BSI-ECC-256"}
}

# ---------------------------------------------------------------------------
# No finding
# ---------------------------------------------------------------------------

test_no_finding_384_bits_or_more if {
	every c in ["nist/P-384", "secg/secp384r1", "brainpool/brainpoolP384r1", "nist/P-521", "brainpool/brainpoolP512r1", "nist/B-409"] {
		run(sig("ECDSA", c)) == set()
	}
	every n in ["ECDSA-P-384", "ECDH-P-521", "brainpoolP384r1tls13"] {
		run(asset(n, {"primitive": "key-agree"})) == set()
	}
	run(asset("Ed448", {"primitive": "signature", "algorithmFamily": "EdDSA", "ellipticCurve": "other/Ed448"})) == set()
	run(asset("X448", {"primitive": "key-agree"})) == set()
}

# The note names neither shorter curves nor sizes between 256 and 384 bits
# (UNVERIFIED.md).
test_no_finding_other_sizes if {
	every c in ["nist/P-224", "nist/P-192", "x962/prime239v1", "nist/K-283", "brainpool/brainpoolP320r1"] {
		run(sig("ECDSA", c)) == set()
	}
}

test_no_finding_pq_and_hybrid if {
	every a in [
		asset("X25519MLKEM768", {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768", "ellipticCurve": "other/Curve25519"}),
		asset("X25519MLKEM768", {"primitive": "kem"}),
		asset("SecP256r1MLKEM768", {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768", "ellipticCurve": "nist/P-256"}),
		asset("ML-DSA-65-ECDSA-P256", {"primitive": "signature"}),
		asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ML-KEM"}),
		asset("ML-DSA-65", {"primitive": "signature", "algorithmFamily": "ML-DSA"}),
		certificate("X.509 ML-DSA-65"),
	] {
		run(a) == set()
	}
}

test_no_finding_not_elliptic if {
	every a in [
		asset("RSA-2048", {"primitive": "pke", "parameterSetIdentifier": "2048"}),
		asset("DH-2048", {"primitive": "key-agree", "algorithmFamily": "FFDH"}),
		asset("DSA-SHA-256", {"primitive": "signature", "algorithmFamily": "DSA"}),
		asset("SHA-256", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "256"}),
		asset("AES-256-GCM", {"primitive": "ae", "algorithmFamily": "AES", "parameterSetIdentifier": "256"}),
		asset("HMAC-SHA-256", {"primitive": "mac", "algorithmFamily": "HMAC"}),
		asset("HKDF-P-256", {"primitive": "kdf"}),
		certificate("X.509 RSASSA-PKCS1-SHA-256"),
	] {
		run(a) == set()
	}
}

test_no_finding_unresolved_or_other_component if {
	run(asset("UNRESOLVED", {"primitive": "signature"})) == set()
	run(object.union(ecdsa_p256, {"properties": [{"name": "pqtrail:resolution", "value": "unresolved"}]})) == set()
	run({"type": "file", "bom-ref": "f", "name": "ECDSA-P-256"}) == set()
	ecc.findings == set() with input as {"bom": {}, "evaluation_date": default_date}
}

# A protocol asset names versions and suites, no groups (UNVERIFIED.md).
test_no_finding_tls_protocol if {
	run(typed("TLS 1.2", {
		"assetType": "protocol",
		"protocolProperties": {"type": "tls", "version": "1.2", "cipherSuites": [{"name": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}]},
	})) == set()
}

# ---------------------------------------------------------------------------
# BSI-ECC-CURVE25519
# ---------------------------------------------------------------------------

test_curve25519 if {
	every a in [
		ed25519, x25519,
		asset("Ed25519", {"primitive": "signature"}),
		asset("X25519", {"primitive": "key-agree"}),
		asset("ssh-ed25519", {"primitive": "signature"}),
		asset("ECDH-Curve25519", {"primitive": "key-agree"}),
		certificate("X.509 Ed25519"),
		key("private-key Ed25519"),
	] {
		f := only(run(a))
		f.rule_id == "BSI-ECC-CURVE25519"
		f.severity == "info"
		f.deadline == ""
		f.source == {"document": "pqtrail policy bsi-ecc-hinweis", "version": "2026-12-18", "section": "Curve25519", "page": ""}
		contains(f.message, "does not name Curve25519")
		contains(f.message, "255 bits")
		contains(f.message, "not a statement of BSI")
	}
}

# ---------------------------------------------------------------------------
# BSI-ECC-CURVE-UNKNOWN
# ---------------------------------------------------------------------------

test_curve_unknown if {
	every a in [
		ecdsa_no_curve,
		asset("ECDSA", {"primitive": "signature"}),
		asset("ECDH", {"primitive": "key-agree", "algorithmFamily": "ECDH"}),
		asset("ecdsa-with-SHA256", {"primitive": "signature"}),
		asset("ecdsaWithSHA256", {"primitive": "signature"}),
		asset("SHA256withECDSA", {"primitive": "signature"}),
		asset("ECDH-ES+A256KW", {"primitive": "key-agree"}),
		asset("ECDSA-256", {"primitive": "signature"}),
		asset("ECIES", {"primitive": "pke"}),
		asset("EdDSA", {"primitive": "signature", "algorithmFamily": "EdDSA"}),
		asset("EC", {}),
		certificate("X.509 ECDSA-SHA-256"),
	] {
		f := only(run(a))
		f.rule_id == "BSI-ECC-CURVE-UNKNOWN"
		f.severity == "info"
		f.deadline == ""
		f.source == {"document": "pqtrail policy bsi-ecc-hinweis", "version": "2026-12-18", "section": "curve not determined", "page": ""}
		contains(f.message, "curve not determined")
		contains(f.message, "not a statement of BSI")
	}
}

# A curve whose name does not state a size, or states the field size of a
# pairing-friendly curve.
test_curve_size_not_stated if {
	every c in ["oscaa/SM2", "other/Pallas", "wtls/wap-wsg-idm-ecid-wtls12", "bls/BLS12-381", "bn/bn254"] {
		f := only(run(asset("Custom", {"primitive": "signature", "ellipticCurve": c})))
		f.rule_id == "BSI-ECC-CURVE-UNKNOWN"
		contains(f.message, "size of its curve not determined")
	}
	only(run(asset("SM2", {"primitive": "signature"}))).rule_id == "BSI-ECC-CURVE-UNKNOWN"
}

test_info_findings_stay_info if {
	every a in [ed25519, ecdsa_no_curve] {
		every c in ["none", "normal", "critical"] {
			f := only(run_with(a, object.union(crit(c), {"evaluation_date": "2099-01-01"})))
			f.severity == "info"
			f.criticality == c
		}
	}
}

# ---------------------------------------------------------------------------
# Context and nesting
# ---------------------------------------------------------------------------

test_context_empty_equals_absent if {
	every c in [{}, {"assets": {}}, {"assets": {"crypto:test": {}}}, {"assets": {"crypto:test": {"criticality": "bogus"}}}, null] {
		run_with(ecdsa_p256, {"context": c}) == run(ecdsa_p256)
	}
}

test_nested_components if {
	deep := object.union(ecdsa_p256, {"bom-ref": "deep"})
	every bom in [
		{"components": [{"type": "library", "name": "l", "components": [deep]}]},
		{"metadata": {"component": {"type": "application", "name": "a", "components": [deep]}}},
	] {
		fs := ecc.findings with input as {"bom": bom, "evaluation_date": default_date}
		only(fs).asset_ref == "deep"
	}
}

# Mixed inventory: one finding per elliptic-curve asset below 384 bits.
test_mixed_inventory if {
	named := [
		object.union(ecdsa_p256, {"bom-ref": "a"}),
		object.union(ecdsa_p384, {"bom-ref": "b"}),
		object.union(x25519, {"bom-ref": "c"}),
		object.union(ecdsa_no_curve, {"bom-ref": "d"}),
	]
	fs := ecc.findings with input as {"bom": {"components": named}, "evaluation_date": default_date}
	{[f.asset_ref, f.rule_id] | some f in fs} == {
		["a", "BSI-ECC-256"],
		["c", "BSI-ECC-CURVE25519"],
		["d", "BSI-ECC-CURVE-UNKNOWN"],
	}
}
