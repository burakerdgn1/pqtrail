package pqtrail.bafin_am_11_2026_test

import data.pqtrail.bafin_am_11_2026 as am

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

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

ctx(crit, at_risk) := {
	"quantumThreatYear": 2030,
	"assets": {"crypto:test": {
		"criticality": crit,
		"dataShelfLifeYears": 5,
		"migrationYears": 3,
		"mosca": {"x": 5, "y": 3, "z": 4, "atRisk": at_risk},
	}},
}

run_ctx(a, c, date) := fs if {
	fs := am.findings with input as {"bom": {"components": [a]}, "evaluation_date": date, "context": c}
}

run(a) := fs if {
	fs := am.findings with input as {"bom": {"components": [a]}, "evaluation_date": default_date}
}

ids(fs) := {f.rule_id | some f in fs}

pick(fs, rule_id) := [f | some f in fs; f.rule_id == rule_id][0]

rsa2048 := asset_props("RSA-2048", {"primitive": "pke", "parameterSetIdentifier": "2048"}, [{"name": "pqtrail:keySize", "value": "2048"}])

ecdsa := asset("ECDSA-P-256", {"primitive": "signature", "algorithmFamily": "ECDSA", "ellipticCurve": "nist/P-256"})

ecdh := asset("ECDH-P-256", {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "nist/P-256"})

ed25519 := asset("Ed25519", {"primitive": "signature", "algorithmFamily": "EdDSA", "ellipticCurve": "other/Ed25519"})

x25519 := asset("X25519", {"primitive": "key-agree", "ellipticCurve": "other/Curve25519"})

x448 := asset("X448", {"primitive": "key-agree", "ellipticCurve": "other/Curve448"})

dh := asset("DH-2048", {"primitive": "key-agree", "algorithmFamily": "FFDH", "parameterSetIdentifier": "2048"})

dsa := asset("DSA-2048", {"primitive": "signature", "algorithmFamily": "DSA"})

rs256 := asset("RSASSA-PKCS1-SHA-256", {"primitive": "signature", "algorithmFamily": "RSASSA-PKCS1"})

mlkem := asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768"})

mldsa := asset("ML-DSA-65", {"primitive": "signature", "algorithmFamily": "ML-DSA", "parameterSetIdentifier": "65"})

hybrid := asset("X25519MLKEM768", {"primitive": "kem"})

hybrid_sig := asset("ML-DSA-65-Ed25519", {"primitive": "signature"})

sha256 := asset("SHA-256", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "256"})

aes := asset("AES-256-GCM", {"primitive": "ae", "algorithmFamily": "AES", "mode": "gcm"})

hmac := asset("HMAC-SHA-256", {"primitive": "mac", "algorithmFamily": "HMAC"})

unresolved := {
	"type": "cryptographic-asset",
	"bom-ref": "crypto:test",
	"name": "UNRESOLVED",
	"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "unknown"}},
	"evidence": {"occurrences": [{"location": "src/b.ts", "line": 7, "offset": 1}]},
	"properties": [{"name": "pqtrail:resolution", "value": "unresolved"}, {"name": "pqtrail:api", "value": "node:crypto.sign"}],
}

# ---------------------------------------------------------------------------
# Output shape
# ---------------------------------------------------------------------------

test_finding_shape if {
	f := pick(run_ctx(rsa2048, ctx("critical", false), default_date), "BAFIN-AM-PRIORITY")
	f.severity == "high"
	f.deadline == "2030-12-31"
	f.asset_ref == "crypto:test"
	f.criticality == "critical"
	f.source == {"document": "BaFin Aufsichtsmitteilung 11/2026 (BA)", "version": "2026-12-07", "section": "3.4 (Priorisierung), Abs. 2", "page": ""}
	f.locations == [{"location": "src/a.ts", "line": 3}]
}

# ---------------------------------------------------------------------------
# BAFIN-AM-PRIORITY (2030 group)
# ---------------------------------------------------------------------------

test_priority_critical if {
	ids(run_ctx(rsa2048, ctx("critical", false), default_date)) == {"BAFIN-AM-PRIORITY"}
}

test_priority_high if {
	f := pick(run_ctx(ecdsa, ctx("high", false), default_date), "BAFIN-AM-PRIORITY")
	f.severity == "high"
	f.criticality == "high"
}

test_priority_mosca_at_risk if {
	fs := run_ctx(ecdh, ctx("normal", true), default_date)
	ids(fs) == {"BAFIN-AM-PRIORITY"}
	f := pick(fs, "BAFIN-AM-PRIORITY")
	f.criticality == "normal"
	contains(f.message, "Mosca")
}

test_priority_all_classical_families if {
	every a in [rsa2048, ecdsa, ecdh, ed25519, x25519, x448, dh, dsa, rs256] {
		ids(run_ctx(a, ctx("critical", false), default_date)) == {"BAFIN-AM-PRIORITY"}
	}
}

test_priority_escalates_after_deadline if {
	f := pick(run_ctx(rsa2048, ctx("high", false), "2031-01-01"), "BAFIN-AM-PRIORITY")
	f.severity == "critical"
	contains(f.message, "has passed")
}

test_priority_not_escalated_on_deadline if {
	f := pick(run_ctx(rsa2048, ctx("high", false), "2030-12-31"), "BAFIN-AM-PRIORITY")
	f.severity == "high"
}

test_priority_negative_normal_not_at_risk if {
	not "BAFIN-AM-PRIORITY" in ids(run_ctx(rsa2048, ctx("normal", false), default_date))
}

test_priority_negative_pq if {
	ids(run_ctx(mlkem, ctx("critical", true), default_date)) == set()
}

test_priority_negative_hybrid if {
	not "BAFIN-AM-PRIORITY" in ids(run_ctx(hybrid, ctx("critical", true), default_date))
}

test_priority_negative_symmetric_hash_mac if {
	every a in [sha256, aes, hmac] {
		ids(run_ctx(a, ctx("critical", true), default_date)) == set()
	}
}

# ---------------------------------------------------------------------------
# BAFIN-AM-MIGRATION (2035 group)
# ---------------------------------------------------------------------------

test_migration_normal if {
	fs := run_ctx(rsa2048, ctx("normal", false), default_date)
	ids(fs) == {"BAFIN-AM-MIGRATION"}
	f := pick(fs, "BAFIN-AM-MIGRATION")
	f.severity == "medium"
	f.deadline == "2035-12-31"
	f.criticality == "normal"
	f.source.section == "3.4 (Priorisierung), Abs. 2"
}

test_migration_without_context if {
	fs := run(ecdsa)
	ids(fs) == {"BAFIN-AM-MIGRATION"}
	pick(fs, "BAFIN-AM-MIGRATION").criticality == "normal"
}

test_migration_without_context_all_families if {
	every a in [rsa2048, ecdsa, ecdh, ed25519, x25519, x448, dh, dsa, rs256] {
		ids(run(a)) == {"BAFIN-AM-MIGRATION"}
	}
}

test_migration_asset_missing_from_context if {
	c := {"quantumThreatYear": 2030, "assets": {"crypto:other": {"criticality": "critical"}}}
	ids(run_ctx(rsa2048, c, default_date)) == {"BAFIN-AM-MIGRATION"}
}

test_migration_unknown_criticality_is_normal if {
	ids(run_ctx(rsa2048, ctx("bogus", false), default_date)) == {"BAFIN-AM-MIGRATION"}
}

test_migration_escalates_after_deadline if {
	f := pick(run_at_2036(rsa2048), "BAFIN-AM-MIGRATION")
	f.severity == "critical"
}

run_at_2036(a) := fs if {
	fs := am.findings with input as {"bom": {"components": [a]}, "evaluation_date": "2036-01-01"}
}

test_migration_negative_priority if {
	not "BAFIN-AM-MIGRATION" in ids(run_ctx(rsa2048, ctx("critical", false), default_date))
	not "BAFIN-AM-MIGRATION" in ids(run_ctx(rsa2048, ctx("normal", true), default_date))
}

test_migration_negative_non_vulnerable if {
	every a in [sha256, aes, hmac, mlkem, mldsa] {
		ids(run(a)) == set()
	}
}

# ---------------------------------------------------------------------------
# BAFIN-AM-NONE (criticality "none")
# ---------------------------------------------------------------------------

test_none_info if {
	fs := run_ctx(rsa2048, ctx("none", false), default_date)
	ids(fs) == {"BAFIN-AM-NONE"}
	f := pick(fs, "BAFIN-AM-NONE")
	f.severity == "info"
	f.criticality == "none"
	f.deadline == "2035-12-31"
}

test_none_ignores_mosca if {
	ids(run_ctx(rsa2048, ctx("none", true), default_date)) == {"BAFIN-AM-NONE"}
}

test_none_never_escalates if {
	f := pick(run_ctx(rsa2048, ctx("none", false), "2036-01-01"), "BAFIN-AM-NONE")
	f.severity == "info"
}

test_none_negative if {
	not "BAFIN-AM-NONE" in ids(run_ctx(rsa2048, ctx("normal", false), default_date))
	ids(run_ctx(sha256, ctx("none", false), default_date)) == set()
}

# ---------------------------------------------------------------------------
# BAFIN-AM-INVENTORY (UNRESOLVED)
# ---------------------------------------------------------------------------

test_inventory_unresolved if {
	fs := run(unresolved)
	ids(fs) == {"BAFIN-AM-INVENTORY"}
	f := pick(fs, "BAFIN-AM-INVENTORY")
	f.severity == "medium"
	f.deadline == "2028-12-31"
	f.source.section == "3.3, Abs. 2"
	f.locations == [{"location": "src/b.ts", "line": 7}]
}

# One asset says nothing about the inventory as a whole (Ziff. 3.3 Abs. 2 asks
# for unresolved matters to be marked).
test_inventory_message_is_about_this_asset if {
	every a in [unresolved, asset("ACME-SCHEME", {"primitive": "kem"})] {
		every date in [default_date, "2029-01-01"] {
			m := pick(run_ctx(a, ctx("normal", false), date), "BAFIN-AM-INVENTORY").message
			contains(m, "This asset could not be assessed")
			contains(m, "marked in the cryptographic inventory as an open item")
			contains(m, "no statement about the inventory as a whole")
			not contains(lower(m), "inventory incomplete")
			not contains(lower(m), "inventory is incomplete")
		}
	}
}

test_inventory_not_escalated_on_deadline if {
	f := pick(run_ctx(unresolved, ctx("normal", false), "2028-12-31"), "BAFIN-AM-INVENTORY")
	f.severity == "medium"
	f.deadline == "2028-12-31"
}

test_inventory_escalates_after_2028 if {
	fs := am.findings with input as {"bom": {"components": [unresolved]}, "evaluation_date": "2029-01-01"}
	f := pick(fs, "BAFIN-AM-INVENTORY")
	f.severity == "critical"
}

test_inventory_negative_resolved if {
	not "BAFIN-AM-INVENTORY" in ids(run(rsa2048))
	not "BAFIN-AM-INVENTORY" in ids(run(sha256))
}

# ---------------------------------------------------------------------------
# BAFIN-AM-HYBRID (3.6)
# ---------------------------------------------------------------------------

test_hybrid_kem if {
	fs := run(hybrid)
	ids(fs) == {"BAFIN-AM-HYBRID"}
	f := pick(fs, "BAFIN-AM-HYBRID")
	f.severity == "info"
	f.deadline == ""
	f.source.section == "3.6, Abs. 2"
}

test_hybrid_signature if {
	ids(run(hybrid_sig)) == {"BAFIN-AM-HYBRID"}
}

test_hybrid_negative_pure_pq if {
	ids(run(mlkem)) == set()
	ids(run(mldsa)) == set()
}

test_hybrid_negative_classical if {
	not "BAFIN-AM-HYBRID" in ids(run(x25519))
}

# ---------------------------------------------------------------------------
# Multiple assets and non-crypto components
# ---------------------------------------------------------------------------

test_ignores_non_crypto_components if {
	fs := am.findings with input as {"bom": {"components": [{"type": "file", "bom-ref": "file:a", "name": "RSA-2048"}]}, "evaluation_date": default_date}
	fs == set()
}

test_per_asset_context if {
	a := object.union(rsa2048, {"bom-ref": "crypto:a"})
	b := object.union(ecdsa, {"bom-ref": "crypto:b"})
	c := {"assets": {"crypto:a": {"criticality": "critical"}, "crypto:b": {"criticality": "normal", "mosca": {"atRisk": false}}}}
	fs := am.findings with input as {"bom": {"components": [a, b]}, "evaluation_date": default_date, "context": c}
	{[f.asset_ref, f.rule_id] | some f in fs} == {["crypto:a", "BAFIN-AM-PRIORITY"], ["crypto:b", "BAFIN-AM-MIGRATION"]}
}

# ---------------------------------------------------------------------------
# Milestones
# ---------------------------------------------------------------------------

test_milestones if {
	got := {[m.id, m.date, m.source.section] | some m in am.milestones}
	got == {
		["BAFIN-AM-M-ROADMAP", "2027-06-30", "3.1, Abs. 2"],
		["BAFIN-AM-M-GOVERNANCE", "2027-12-31", "3.1, Abs. 2"],
		["BAFIN-AM-M-INVENTORY", "2028-12-31", "3.3, Abs. 2"],
		["BAFIN-AM-M-THIRD-PARTY", "2028-12-31", "3.7, Abs. 2"],
		["BAFIN-AM-M-RISK-ASSESSMENT", "2029-12-31", "3.2, Abs. 2"],
		["BAFIN-AM-M-MIGRATION-PLAN", "2029-12-31", "3.4 (Migrationsplanung und Kontinuität), Abs. 2"],
		["BAFIN-AM-M-PRIORITY-MIGRATION", "2030-12-31", "3.4 (Priorisierung), Abs. 2"],
		["BAFIN-AM-M-FULL-MIGRATION", "2035-12-31", "3.4 (Priorisierung), Abs. 2"],
	}
	count(am.milestones) == 8
}

test_milestones_sorted_by_date if {
	dates := [m.date | some m in am.milestones]
	dates == sort(dates)
}

test_milestones_independent_of_input if {
	ms := am.milestones with input as {}
	count(ms) == 8
}

test_validity if {
	am.valid_until == "2028-12-31"
}

test_milestone_governance_end_2027 if {
	some m in am.milestones
	m.id == "BAFIN-AM-M-GOVERNANCE"
	m.date == "2027-12-31"
	m.source.section == "3.1, Abs. 2"
}

# ---------------------------------------------------------------------------
# Priority group: basis and citation
# ---------------------------------------------------------------------------

# The Mosca path also rests on the joint assessment of protection period,
# migration lead time and threat scenarios (Ziff. 3.2 Abs. 2).
test_priority_mosca_source if {
	f := pick(run_ctx(ecdh, ctx("normal", true), default_date), "BAFIN-AM-PRIORITY")
	f.source.section == "3.4 (Priorisierung), Abs. 2; 3.2, Abs. 2"
}

test_priority_criticality_source_without_mosca if {
	f := pick(run_ctx(ecdh, ctx("critical", true), default_date), "BAFIN-AM-PRIORITY")
	f.source.section == "3.4 (Priorisierung), Abs. 2"
}

# The asset's group is a pqtrail mapping, not a statement of the AM.
test_priority_message_names_mapping if {
	f := pick(run_ctx(rsa2048, ctx("high", false), default_date), "BAFIN-AM-PRIORITY")
	contains(f.message, "pqtrail maps")
}

test_none_message_names_mapping if {
	f := pick(run_ctx(rsa2048, ctx("none", false), default_date), "BAFIN-AM-NONE")
	contains(f.message, "AM does not address test code")
}

# ---------------------------------------------------------------------------
# Organisation: sector adds a note and never changes rule, severity or
# deadline (it is free text); protection need has no effect.
# ---------------------------------------------------------------------------

org_ctx(org) := object.union(ctx("critical", false), {"organization": org})

without_message(fs) := {object.remove(f, ["message"]) | some f in fs}

test_sector_finance_no_note if {
	every s in ["finance", " Finance ", ""] {
		run_ctx(rsa2048, org_ctx({"sector": s}), default_date) == run_ctx(rsa2048, ctx("critical", false), default_date)
	}
}

test_sector_other_note_only if {
	fs := run_ctx(rsa2048, org_ctx({"sector": "energy"}), default_date)
	contains(pick(fs, "BAFIN-AM-PRIORITY").message, "Ziff. 1.2")
	contains(pick(fs, "BAFIN-AM-PRIORITY").message, "\"energy\"")
	without_message(fs) == without_message(run_ctx(rsa2048, ctx("critical", false), default_date))
}

test_protection_need_has_no_effect if {
	c := object.union(ctx("normal", false), {"organization": {"sector": "finance", "protectionNeed": "very-high"}})
	run_ctx(rsa2048, c, default_date) == run_ctx(rsa2048, ctx("normal", false), default_date)
}

# ---------------------------------------------------------------------------
# Validity of the AM (Ziff. 1.3 Abs. 1)
# ---------------------------------------------------------------------------

test_validity_note_after_end if {
	fs := am.findings with input as {"bom": {"components": [rsa2048]}, "evaluation_date": "2029-01-01"}
	f := pick(fs, "BAFIN-AM-MIGRATION")
	contains(f.message, "Ziff. 1.3")
	f.severity == "medium"
}

test_validity_no_note_on_last_day if {
	fs := am.findings with input as {"bom": {"components": [rsa2048]}, "evaluation_date": "2028-12-31"}
	not contains(pick(fs, "BAFIN-AM-MIGRATION").message, "Ziff. 1.3")
}

# ---------------------------------------------------------------------------
# Inventory: criticality "none" and unclassified asymmetric schemes
# ---------------------------------------------------------------------------

test_inventory_none_is_info if {
	fs := run_ctx(unresolved, ctx("none", false), "2029-01-01")
	ids(fs) == {"BAFIN-AM-INVENTORY"}
	f := pick(fs, "BAFIN-AM-INVENTORY")
	f.severity == "info"
	f.deadline == "2028-12-31"
}

test_inventory_critical_context if {
	f := pick(run_ctx(unresolved, ctx("critical", false), default_date), "BAFIN-AM-INVENTORY")
	f.severity == "medium"
	f.criticality == "critical"
}

test_inventory_unclassified_asymmetric if {
	every p in ["signature", "key-agree", "pke", "kem"] {
		fs := run(asset("ACME-SCHEME", {"primitive": p}))
		ids(fs) == {"BAFIN-AM-INVENTORY"}
		contains(pick(fs, "BAFIN-AM-INVENTORY").message, "ACME-SCHEME")
	}
}

test_inventory_negative_classified if {
	every a in [ecdh, mlkem, mldsa, hybrid, aes, hmac] {
		not "BAFIN-AM-INVENTORY" in ids(run(a))
	}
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
		am.quantum_vulnerable(a)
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
		am.is_pq(a)
		not am.quantum_vulnerable(a)
	}
}

test_classify_hybrid_with_classical_family if {
	a := asset("X25519MLKEM768", {"primitive": "key-agree", "algorithmFamily": "ECDH"})
	am.is_hybrid(a)
	not am.quantum_vulnerable(a)
}

test_classify_symmetric_not_vulnerable if {
	every a in [asset("GOST-Hash", {"primitive": "hash", "algorithmFamily": "GOST"}), asset("HKDF-SHA-256", {"primitive": "kdf"}), sha256, aes] {
		not am.quantum_vulnerable(a)
	}
}

# Malformed or empty context behaves like no context.
test_context_empty_equals_absent if {
	every c in [{}, {"assets": {}}, {"assets": {"crypto:test": {}}}, null] {
		run_ctx(rsa2048, c, default_date) == run(rsa2048)
	}
}

test_empty_bom if {
	am.findings == set() with input as {"bom": {}, "evaluation_date": default_date}
}
