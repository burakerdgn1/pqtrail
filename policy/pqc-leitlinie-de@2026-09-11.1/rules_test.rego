package pqtrail.pqc_leitlinie_de_test

import data.pqtrail.pqc_leitlinie_de as leitlinie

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
	fs := leitlinie.findings with input as {"bom": {"components": [a]}, "evaluation_date": date, "context": c}
}

run_at(a, date) := fs if {
	fs := leitlinie.findings with input as {"bom": {"components": [a]}, "evaluation_date": date}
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

# LEITLINIE-HIGH-RISK

test_high_risk_shape if {
	f := pick(run_ctx(rsa2048, ctx("critical"), default_date), "LEITLINIE-HIGH-RISK")
	f.severity == "high"
	f.deadline == "2030-12-31"
	f.criticality == "critical"
	f.asset_ref == "crypto:test"
	f.locations == [{"location": "src/a.ts", "line": 3}]
	f.source == {
		"document": "Nationale Umsetzung der EU-Roadmap zur Umstellung auf Post-Quanten-Kryptografie: Gemeinsame Leitlinie von BMDS, BMI und BSI",
		"version": "2026-09-11",
		"section": "3",
		"page": "5",
	}
}

test_high_risk_critical_and_high if {
	every a in classical {
		ids(run_ctx(a, ctx("critical"), default_date)) == {"LEITLINIE-HIGH-RISK"}
		ids(run_ctx(a, ctx("high"), default_date)) == {"LEITLINIE-HIGH-RISK"}
	}
}

test_high_risk_escalates_after_deadline if {
	f := pick(run_ctx(ecdsa, ctx("high"), "2031-01-01"), "LEITLINIE-HIGH-RISK")
	f.severity == "critical"
	contains(f.message, "has passed")
}

test_high_risk_not_escalated_on_deadline if {
	f := pick(run_ctx(ecdsa, ctx("high"), "2030-12-31"), "LEITLINIE-HIGH-RISK")
	f.severity == "high"
}

test_high_risk_negative if {
	not "LEITLINIE-HIGH-RISK" in ids(run_ctx(rsa2048, ctx("normal"), default_date))
	not "LEITLINIE-HIGH-RISK" in ids(run(rsa2048))
	every a in [mlkem, hybrid, sha256, aes] {
		ids(run_ctx(a, ctx("critical"), default_date)) == set()
	}
}

# Mosca atRisk does not move an asset into the high-risk group: the guideline
# names factors of the risk (Section 4.5) but no criterion.
test_high_risk_ignores_mosca if {
	ids(run_ctx(rsa2048, ctx("normal"), default_date)) == {"LEITLINIE-MEDIUM-RISK"}
}

# LEITLINIE-MEDIUM-RISK

test_medium_risk_normal if {
	f := pick(run_ctx(ecdh, ctx("normal"), default_date), "LEITLINIE-MEDIUM-RISK")
	f.severity == "medium"
	f.deadline == "2035-12-31"
	f.criticality == "normal"
}

test_medium_risk_without_context if {
	every a in classical {
		ids(run(a)) == {"LEITLINIE-MEDIUM-RISK"}
	}
	pick(run(rsa2048), "LEITLINIE-MEDIUM-RISK").criticality == "normal"
}

test_medium_risk_escalates_after_deadline if {
	f := pick(run_at(rsa2048, "2036-01-01"), "LEITLINIE-MEDIUM-RISK")
	f.severity == "critical"
}

test_medium_risk_not_escalated_on_deadline if {
	f := pick(run_at(rsa2048, "2035-12-31"), "LEITLINIE-MEDIUM-RISK")
	f.severity == "medium"
}

test_medium_risk_negative if {
	not "LEITLINIE-MEDIUM-RISK" in ids(run_ctx(rsa2048, ctx("critical"), default_date))
	every a in [mlkem, hybrid, sha256, aes] {
		ids(run(a)) == set()
	}
}

# LEITLINIE-NONE

test_none_info if {
	fs := run_ctx(rsa2048, ctx("none"), "2036-01-01")
	ids(fs) == {"LEITLINIE-NONE"}
	f := pick(fs, "LEITLINIE-NONE")
	f.severity == "info"
	f.criticality == "none"

	# Test code is not a use case with low risk (pqtrail decision).
	f.deadline == ""
}

test_none_negative if {
	not "LEITLINIE-NONE" in ids(run_ctx(rsa2048, ctx("normal"), default_date))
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
		leitlinie.quantum_vulnerable(a)
	}
}

# Each name with the primitive of its purpose. In the previous policy version
# the signature schemes passed with "kem" as well; that contradiction is now
# rejected (pr467_test.rego).
test_classify_pq_names if {
	every row in [
		["X25519Kyber768Draft00", "kem"], ["sntrup761x25519-sha512", "kem"], ["Dilithium3", "signature"],
		["Falcon-512", "signature"], ["FN-DSA-512", "signature"], ["HQC-192", "kem"],
		["SPHINCS+-SHA2-192s", "signature"], ["SLHDSA-192s", "signature"], ["FrodoKEM-976", "kem"],
	] {
		a := asset(row[0], {"primitive": row[1]})
		leitlinie.is_pq(a)
		not leitlinie.quantum_vulnerable(a)
	}
}

test_classify_hybrid_with_classical_family if {
	a := asset("X25519MLKEM768", {"primitive": "key-agree", "algorithmFamily": "ECDH"})
	leitlinie.is_hybrid(a)
	not leitlinie.quantum_vulnerable(a)
}

test_classify_symmetric_not_vulnerable if {
	every a in [asset("GOST-Hash", {"primitive": "hash", "algorithmFamily": "GOST"}), asset("HKDF-SHA-256", {"primitive": "kdf"}), sha256, aes] {
		not leitlinie.quantum_vulnerable(a)
	}
}

# Malformed or empty context behaves like no context.
test_context_empty_equals_absent if {
	every c in [{}, {"assets": {}}, {"assets": {"crypto:test": {}}}, null] {
		run_ctx(rsa2048, c, default_date) == run(rsa2048)
	}
}

test_empty_bom if {
	leitlinie.findings == set() with input as {"bom": {}, "evaluation_date": default_date}
}

# ---------------------------------------------------------------------------
# Citation and wording
# ---------------------------------------------------------------------------

metadata := data.pqtrail.policy

test_metadata_declares_sources if {
	metadata.name == "pqc-leitlinie-de"
	metadata.version == "2026-09-11.1"
	declared := {[s.document, s.version] | some s in metadata.sources}
	declared == {[s.document, s.version] | some s in [leitlinie.guideline("3", "5"), leitlinie.not_assessed_source]}
}

# Every finding on a vulnerable asset names the German guideline, says
# "recommends" and never presents the text as the NIS CG roadmap or as an
# obligation.
test_every_finding_is_a_recommendation_of_the_guideline if {
	every c in ["critical", "high", "normal", "none"] {
		fs := run_ctx(rsa2048, ctx(c), "2036-01-01")
		count(fs) == 1
		every f in fs {
			f.source.version == "2026-09-11"
			f.source.page != ""
			contains(f.message, "The German national guideline on the PQC migration (BMDS, BMI and BSI, 2026-09-11) recommends")
			not regex.match(`(?i)NIS|roadmap|\b(must|shall|required|requires|mandatory|compliant)\b`, f.message)
		}
	}
}

test_deadlines_named_as_urgent_recommendations if {
	every c in ["high", "normal"] {
		every f in run_ctx(rsa2048, ctx(c), default_date) {
			contains(f.message, "urgent recommendations (Section 4.1, p. 6)")
		}
	}
}

test_none_source if {
	f := pick(run_ctx(rsa2048, ctx("none"), default_date), "LEITLINIE-NONE")
	f.source.section == "3, Abbildung 2"
	f.source.page == "5"

	# Abbildung 2: low risk "so weit wie möglich" by 31.12.2035.
	contains(f.message, "by 31.12.2035, for use cases with low risk as far as possible (Section 3, Abbildung 2, p. 5)")
}

# The risk class is a pqtrail mapping, not a statement of the guideline.
test_risk_class_mapping_named if {
	contains(pick(run_ctx(rsa2048, ctx("high"), default_date), "LEITLINIE-HIGH-RISK").message, "is a pqtrail decision")
	contains(pick(run(rsa2048), "LEITLINIE-MEDIUM-RISK").message, "is a pqtrail decision")
	contains(pick(run_ctx(rsa2048, ctx("none"), default_date), "LEITLINIE-NONE").message, "is a pqtrail decision")
}

# The guideline addresses administrations and undertakings alike (Section 2).
test_organization_has_no_effect if {
	c := object.union(ctx("normal"), {"organization": {"sector": "energy", "protectionNeed": "very-high"}})
	run_ctx(rsa2048, c, default_date) == run_ctx(rsa2048, ctx("normal"), default_date)
}
