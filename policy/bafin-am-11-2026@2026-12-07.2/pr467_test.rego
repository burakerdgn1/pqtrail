# Regression tests for the classification items of the review of
# cbomkit/cbomkit#467 (23 December 2026), items 2, 5 and 6, as reproduced in
# docs/upstream/cbomkit-pr467-repro.md. The classification block is the one of
# tr-02102-1@2026-01.2 (TestSharedClassification). Most assets have the
# CycloneDX 1.6 shape that CBOMkit sends: no algorithmFamily, "curve" instead
# of "ellipticCurve". Shares the helpers of rules_test.rego.
package pqtrail.bafin_am_11_2026_test

import data.pqtrail.bafin_am_11_2026 as am

plain(name, primitive) := asset(name, {"primitive": primitive})

fam(name, primitive, family) := asset(name, {"primitive": primitive, "algorithmFamily": family})

with_oid(a, oid) := object.union(a, {"cryptoProperties": {"oid": oid}})

rsa_oid := "1.2.840.113549.1.1.1"

kem_oid(n) := sprintf("2.16.840.1.101.3.4.4.%d", [n])

sig_oid(n) := sprintf("2.16.840.1.101.3.4.3.%d", [n])

# rejected: open for review because name and fields contradict each other,
# never presented as a hybrid.
rejected(a) if {
	fs := run(a)
	f := pick(fs, "BAFIN-AM-INVENTORY")
	contains(f.message, "contradict each other")
	not "BAFIN-AM-HYBRID" in ids(fs)
	not am.is_pq(a)
}

# A contradictory asset with a classical part keeps its classical reading.
classical_conflict(a) if {
	rejected(a)
	ids(run(a)) == {"BAFIN-AM-MIGRATION", "BAFIN-AM-INVENTORY"}
}

kem_names := {
	"ML-KEM-768", "Kyber768", "FrodoKEM-976", "Classic-McEliece-6688128",
	"HQC-256", "sntrup761", "NTRU-HPS-2048-677", "X25519MLKEM768",
}

pq_signature_names := {
	"ML-DSA-65", "SLH-DSA-SHA2-192s", "XMSS", "LMS", "HSS", "Dilithium3",
	"Falcon-512", "FN-DSA-1024", "SPHINCS+-SHA2-192s", "ML-DSA-65-Ed25519",
}

# ---------------------------------------------------------------------------
# Item 2: the primitive and the OID must fit the post-quantum scheme
# ---------------------------------------------------------------------------

test_pr467_2_repro if {
	ids(run(with_oid(plain("ML-KEM-768", "kem"), rsa_oid))) == {"BAFIN-AM-INVENTORY"}
	ids(run(plain("ML-KEM-768", "signature"))) == {"BAFIN-AM-INVENTORY"}
	ids(run(plain("ML-DSA-65", "kem"))) == {"BAFIN-AM-INVENTORY"}
	rejected(with_oid(plain("ML-KEM-768", "kem"), rsa_oid))
	rejected(plain("ML-KEM-768", "signature"))
	rejected(plain("ML-DSA-65", "kem"))
}

test_pr467_2_primitive_of_other_purpose if {
	every n in kem_names {
		rejected(plain(n, "signature"))
		rejected(with_oid(plain(n, "kem"), rsa_oid))
	}
	every n in pq_signature_names {
		every p in ["kem", "key-agree", "pke"] {
			rejected(plain(n, p))
		}
		rejected(with_oid(plain(n, "signature"), rsa_oid))
	}
	rejected(fam("ML-KEM", "signature", "ML-KEM"))
	rejected(plain("ML-KEM-768", "SIGNATURE"))
}

test_pr467_2_other_oids if {
	every o in ["urn:oid:1.2.840.113549.1.1.1", "1.2.840.10045.2.1", "1.3.101.112", "2.16.840.1.101.3.4.1.46", "2.16.840.1.101.3.4.2.1"] {
		rejected(with_oid(plain("ML-KEM-768", "kem"), o))
	}
	rejected(with_oid(plain("ML-KEM-768", "kem"), sig_oid(18)))
	rejected(with_oid(plain("ML-DSA-65", "signature"), kem_oid(2)))
}

# The OID of another parameter set of the same scheme is no contradiction of
# the scheme. This policy does not evaluate parameter sets, so the asset stays
# post-quantum, as before.
test_pr467_2_oid_of_other_parameter_set if {
	run(with_oid(plain("ML-KEM-768", "kem"), kem_oid(1))) == set()
	run(with_oid(plain("ML-DSA-65", "signature"), sig_oid(17))) == set()
}

# Valid assets keep their result: pure post-quantum assets get no finding.
test_pr467_2_valid_unchanged if {
	every p in ["kem", "key-agree", "pke", "", "unknown", "other", "combiner"] {
		run(plain("ML-KEM-768", p)) == set()
	}
	every p in ["signature", "", "unknown", "other", "combiner"] {
		run(plain("ML-DSA-65", p)) == set()
	}
	every n in kem_names - {"X25519MLKEM768"} {
		run(plain(n, "kem")) == set()
	}
	every n in pq_signature_names - {"ML-DSA-65-Ed25519"} {
		run(plain(n, "signature")) == set()
	}
	every o in [kem_oid(2), "urn:oid:2.16.840.1.101.3.4.4.2", "1.3.6.1.4.1.99999.1", "2.16.840.1.101.3.4.4", "", "n/a"] {
		run(with_oid(plain("ML-KEM-768", "kem"), o)) == set()
	}
	run(with_oid(plain("ML-DSA-65", "signature"), sig_oid(18))) == set()
	run(mlkem) == set()
	run(mldsa) == set()
}

# ---------------------------------------------------------------------------
# Item 5: Edwards25519 and Edwards448
# ---------------------------------------------------------------------------

test_pr467_5_edwards_curves if {
	every row in [["Ed25519", "Edwards25519"], ["Ed448", "Edwards448"]] {
		every key in ["curve", "ellipticCurve"] {
			alias := asset(row[0], {"primitive": "signature", key: row[1]})
			run(alias) == run(asset(row[0], {"primitive": "signature", key: row[0]}))
			ids(run(alias)) == {"BAFIN-AM-MIGRATION"}
		}
	}
}

# ---------------------------------------------------------------------------
# Item 6: the parts of a hybrid serve the same purpose
# ---------------------------------------------------------------------------

both_orders(x, y) := {sprintf("%s+%s", [x, y]), sprintf("%s+%s", [y, x]), sprintf("%s-%s", [x, y]), sprintf("%s_%s", [y, x])}

only_signature := {"ECDSA", "ECDSA-P-256", "Ed25519", "Ed448", "RSA-3072-PSS", "RSA-PSS"}

only_key_agreement := {"ECDH", "ECDHE-P-256", "X25519", "X448", "RSA-3072-OAEP", "RSA-OAEP"}

either_use := {"RSA-3072", "RSA", "P-256", "secp384r1", "brainpoolP256r1"}

test_pr467_6_repro if {
	classical_conflict(plain("ECDSA+ML-KEM-768", "kem"))
	classical_conflict(plain("ECDH+ML-DSA-65", "signature"))
}

test_pr467_6_signature_with_kem if {
	every c in only_signature {
		every n in both_orders(c, "ML-KEM-768") {
			classical_conflict(plain(n, "kem"))
			classical_conflict(fam(n, "kem", "ML-KEM"))
		}
	}
}

test_pr467_6_key_agreement_with_signature if {
	every c in only_key_agreement {
		every n in both_orders(c, "ML-DSA-65") {
			classical_conflict(plain(n, "signature"))
			classical_conflict(fam(n, "signature", "ML-DSA"))
		}
	}
}

# Matching hybrids keep BAFIN-AM-HYBRID and nothing else.
test_pr467_6_matching_unchanged if {
	every c in only_key_agreement | either_use {
		every n in both_orders(c, "ML-KEM-768") {
			ids(run(plain(n, "kem"))) == {"BAFIN-AM-HYBRID"}
		}
	}
	every c in only_signature | either_use {
		every n in both_orders(c, "ML-DSA-65") {
			ids(run(plain(n, "signature"))) == {"BAFIN-AM-HYBRID"}
		}
	}
	every n in ["X25519MLKEM768", "SecP256r1MLKEM768", "mlkem768x25519-sha256"] {
		ids(run(plain(n, "kem"))) == {"BAFIN-AM-HYBRID"}
	}
	every n in ["id-MLDSA65-ECDSA-P256-SHA512", "MLDSA65-RSA3072-PSS"] {
		ids(run(plain(n, "signature"))) == {"BAFIN-AM-HYBRID"}
	}
	ids(run(hybrid)) == {"BAFIN-AM-HYBRID"}
	ids(run(hybrid_sig)) == {"BAFIN-AM-HYBRID"}
}
