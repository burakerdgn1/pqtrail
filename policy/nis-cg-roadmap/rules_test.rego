package pqtrail.nis_cg_roadmap_test

import data.pqtrail.nis_cg_roadmap as nis

default_date := "2026-12-15"

asset_props(name, ap, props) := {
	"type": "cryptographic-asset",
	"bom-ref": "crypto:test",
	"name": name,
	"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap},
	"evidence": {"occurrences": [{"location": "src/a.ts", "line": 3, "offset": 14}]},
	"properties": array.concat([{"name": "pqtrail:resolution", "value": "resolved"}], props),
}

asset(name, ap) := asset_props(name, ap, [])

ctx(crit) := {"quantumThreatYear": 2030, "assets": {"crypto:test": {"criticality": crit, "mosca": {"atRisk": true}}}}

run_ctx(a, c, date) := fs if {
	fs := nis.findings with input as {"bom": {"components": [a]}, "evaluation_date": date, "context": c}
}

run_at(a, date) := fs if {
	fs := nis.findings with input as {"bom": {"components": [a]}, "evaluation_date": date}
}

run(a) := run_at(a, default_date)

ids(fs) := {f.rule_id | some f in fs}

pick(fs, rule_id) := [f | some f in fs; f.rule_id == rule_id][0]

rsa2048 := asset_props("RSA-2048", {"primitive": "pke", "parameterSetIdentifier": "2048"}, [{"name": "pqtrail:keySize", "value": "2048"}])

ecdsa := asset("ECDSA-P-256", {"primitive": "signature", "algorithmFamily": "ECDSA", "ellipticCurve": "nist/P-256"})

ecdh := asset("ECDH-P-256", {"primitive": "key-agree", "algorithmFamily": "ECDH"})

ed25519 := asset("Ed25519", {"primitive": "signature", "algorithmFamily": "EdDSA"})

x25519 := asset("X25519", {"primitive": "key-agree"})

x448 := asset("X448", {"primitive": "key-agree"})

dh := asset("DH-2048", {"primitive": "key-agree", "algorithmFamily": "FFDH"})

dsa := asset("DSA-2048", {"primitive": "signature", "algorithmFamily": "DSA"})

classical := [rsa2048, ecdsa, ecdh, ed25519, x25519, x448, dh, dsa]

mlkem := asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ML-KEM"})

hybrid := asset("X25519MLKEM768", {"primitive": "kem"})

sha256 := asset("SHA-256", {"primitive": "hash", "algorithmFamily": "SHA-2"})

aes := asset("AES-256-GCM", {"primitive": "ae", "algorithmFamily": "AES"})

unresolved := {
	"type": "cryptographic-asset",
	"bom-ref": "crypto:test",
	"name": "UNRESOLVED",
	"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "unknown"}},
	"properties": [{"name": "pqtrail:resolution", "value": "unresolved"}],
}

# NIS-CG-HIGH-RISK

test_high_risk_shape if {
	f := pick(run_ctx(rsa2048, ctx("critical"), default_date), "NIS-CG-HIGH-RISK")
	f.severity == "high"
	f.deadline == "2030-12-31"
	f.criticality == "critical"
	f.asset_ref == "crypto:test"
	f.locations == [{"location": "src/a.ts", "line": 3}]
	f.source == {
		"document": "NIS Cooperation Group: Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography (as summarised in BaFin AM 11/2026 §2)",
		"version": "2025-06",
		"section": "via BaFin AM 11/2026 §2, Abs. 2",
		"page": "",
	}
}

test_high_risk_critical_and_high if {
	every a in classical {
		ids(run_ctx(a, ctx("critical"), default_date)) == {"NIS-CG-HIGH-RISK"}
		ids(run_ctx(a, ctx("high"), default_date)) == {"NIS-CG-HIGH-RISK"}
	}
}

test_high_risk_escalates_after_deadline if {
	f := pick(run_ctx(ecdsa, ctx("high"), "2031-01-01"), "NIS-CG-HIGH-RISK")
	f.severity == "critical"
	contains(f.message, "has passed")
}

test_high_risk_negative if {
	not "NIS-CG-HIGH-RISK" in ids(run_ctx(rsa2048, ctx("normal"), default_date))
	not "NIS-CG-HIGH-RISK" in ids(run(rsa2048))
	every a in [mlkem, hybrid, sha256, aes] {
		ids(run_ctx(a, ctx("critical"), default_date)) == set()
	}
}

# Mosca atRisk does not move an asset into the high-risk group (the NIS CG
# summary only distinguishes risk classes of use cases).
test_high_risk_ignores_mosca if {
	ids(run_ctx(rsa2048, ctx("normal"), default_date)) == {"NIS-CG-MEDIUM-RISK"}
}

# NIS-CG-MEDIUM-RISK

test_medium_risk_normal if {
	f := pick(run_ctx(ecdh, ctx("normal"), default_date), "NIS-CG-MEDIUM-RISK")
	f.severity == "medium"
	f.deadline == "2035-12-31"
	f.criticality == "normal"
}

test_medium_risk_without_context if {
	every a in classical {
		ids(run(a)) == {"NIS-CG-MEDIUM-RISK"}
	}
	pick(run(rsa2048), "NIS-CG-MEDIUM-RISK").criticality == "normal"
}

test_medium_risk_escalates_after_deadline if {
	f := pick(run_at(rsa2048, "2036-01-01"), "NIS-CG-MEDIUM-RISK")
	f.severity == "critical"
}

test_medium_risk_not_escalated_on_deadline if {
	f := pick(run_at(rsa2048, "2035-12-31"), "NIS-CG-MEDIUM-RISK")
	f.severity == "medium"
}

test_medium_risk_negative if {
	not "NIS-CG-MEDIUM-RISK" in ids(run_ctx(rsa2048, ctx("critical"), default_date))
	every a in [mlkem, hybrid, sha256, aes] {
		ids(run(a)) == set()
	}
}

# NIS-CG-NONE

test_none_info if {
	fs := run_ctx(rsa2048, ctx("none"), "2036-01-01")
	ids(fs) == {"NIS-CG-NONE"}
	f := pick(fs, "NIS-CG-NONE")
	f.severity == "info"
	f.criticality == "none"

	# The summary gives no date for "other systems".
	f.deadline == ""
}

test_none_negative if {
	not "NIS-CG-NONE" in ids(run_ctx(rsa2048, ctx("normal"), default_date))
	ids(run_ctx(sha256, ctx("none"), default_date)) == set()
}

# ---------------------------------------------------------------------------
# Classification edge cases
# ---------------------------------------------------------------------------

test_classify_further_classical_families if {
	every a in [
		asset("ElGamal", {"primitive": "pke", "algorithmFamily": "ElGamal"}),
		asset("ECMQV", {"primitive": "key-agree", "algorithmFamily": "MQV"}),
		asset("X3DH", {"primitive": "key-agree", "algorithmFamily": "X3DH"}),
		asset("BLS12-381", {"primitive": "signature", "algorithmFamily": "BLS"}),
		asset("SM2", {"primitive": "signature", "ellipticCurve": "oscaa/SM2"}),
	] {
		nis.quantum_vulnerable(a)
	}
}

test_classify_pq_names if {
	every n in ["X25519Kyber768Draft00", "sntrup761x25519-sha512", "Dilithium3", "Falcon-512", "FN-DSA-512", "HQC-192", "SPHINCS+-SHA2-192s", "SLHDSA-192s", "FrodoKEM-976"] {
		a := asset(n, {"primitive": "kem"})
		nis.is_pq(a)
		not nis.quantum_vulnerable(a)
	}
}

test_classify_hybrid_with_classical_family if {
	a := asset("X25519MLKEM768", {"primitive": "key-agree", "algorithmFamily": "ECDH"})
	nis.is_hybrid(a)
	not nis.quantum_vulnerable(a)
}

test_classify_symmetric_not_vulnerable if {
	every a in [asset("GOST-Hash", {"primitive": "hash", "algorithmFamily": "GOST"}), asset("HKDF-SHA-256", {"primitive": "kdf"}), sha256, aes] {
		not nis.quantum_vulnerable(a)
	}
}

# Malformed or empty context behaves like no context.
test_context_empty_equals_absent if {
	every c in [{}, {"assets": {}}, {"assets": {"crypto:test": {}}}, null] {
		run_ctx(rsa2048, c, default_date) == run(rsa2048)
	}
}

test_empty_bom if {
	nis.findings == set() with input as {"bom": {}, "evaluation_date": default_date}
}

# ---------------------------------------------------------------------------
# Secondary citation is visible in every finding
# ---------------------------------------------------------------------------

test_every_finding_shows_secondary_source if {
	every c in ["critical", "high", "normal", "none"] {
		fs := run_ctx(rsa2048, ctx(c), default_date)
		count(fs) == 1
		every f in fs {
			contains(f.source.document, "as summarised in BaFin AM 11/2026")
			startswith(f.source.section, "via BaFin AM 11/2026 §2")
			contains(f.message, "as summarised by BaFin")
		}
	}
}

# The risk class is a pqtrail mapping, not a statement of the roadmap.
test_risk_class_mapping_named if {
	contains(pick(run_ctx(rsa2048, ctx("high"), default_date), "NIS-CG-HIGH-RISK").message, "pqtrail maps")
	contains(pick(run(rsa2048), "NIS-CG-MEDIUM-RISK").message, "pqtrail maps")
}

# The summary is not sector specific.
test_organization_has_no_effect if {
	c := object.union(ctx("normal"), {"organization": {"sector": "energy", "protectionNeed": "very-high"}})
	run_ctx(rsa2048, c, default_date) == run_ctx(rsa2048, ctx("normal"), default_date)
}
