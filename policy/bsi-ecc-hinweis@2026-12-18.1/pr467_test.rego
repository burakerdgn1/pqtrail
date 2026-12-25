# Regression tests for the classification items of the review of
# cbomkit/cbomkit#467 (23 December 2026), as reproduced in
# docs/upstream/cbomkit-pr467-repro.md. Item 5 is the one that changed the
# findings of this policy; items 2 and 6 decide which assets count as
# post-quantum and are therefore left out. The classification block is the one
# of tr-02102-1@2026-01.2 (TestSharedClassification). Most assets have the
# CycloneDX 1.6 shape that CBOMkit sends: no algorithmFamily, "curve" instead
# of "ellipticCurve". Shares the helpers of rules_test.rego.
package pqtrail.bsi_ecc_hinweis_test

import data.pqtrail.bsi_ecc_hinweis as ecc

plain(name, primitive) := asset(name, {"primitive": primitive})

with_oid(a, oid) := object.union(a, {"cryptoProperties": {"oid": oid}})

# ---------------------------------------------------------------------------
# Item 5: Edwards25519 and Edwards448
# ---------------------------------------------------------------------------

test_pr467_5_edwards_curves if {
	every row in [["Ed25519", "Edwards25519", {"BSI-ECC-CURVE25519"}], ["Ed448", "Edwards448", set()]] {
		every key in ["curve", "ellipticCurve"] {
			every ap in [{"primitive": "signature"}, {"primitive": "signature", "algorithmFamily": "EdDSA"}] {
				alias := asset(row[0], object.union(ap, {key: row[1]}))
				run(alias) == run(asset(row[0], object.union(ap, {key: row[0]})))
				ids(run(alias)) == row[2]
			}
		}
	}
}

# The registry prefix of the CycloneDX enum and the case do not matter.
test_pr467_5_edwards_spellings if {
	every c in ["other/Edwards25519", "edwards25519", "EDWARDS25519"] {
		ids(run(asset("Ed25519", {"primitive": "signature", "curve": c}))) == {"BSI-ECC-CURVE25519"}
	}
	run(asset("Ed448", {"primitive": "signature", "curve": "edwards448"})) == set()
}

# ---------------------------------------------------------------------------
# Items 2 and 6: an asset that is not post-quantum after all
# ---------------------------------------------------------------------------

# Contradictory post-quantum assets without a classical part are no
# elliptic-curve assets, as before.
test_pr467_2_no_ec_asset if {
	run(with_oid(plain("ML-KEM-768", "kem"), "1.2.840.113549.1.1.1")) == set()
	run(plain("ML-KEM-768", "signature")) == set()
	run(plain("ML-DSA-65", "kem")) == set()
	not ecc.is_pq(with_oid(plain("ML-KEM-768", "kem"), "1.2.840.113549.1.1.1"))
	not ecc.is_pq(plain("ML-KEM-768", "signature"))
	not ecc.is_pq(plain("ML-DSA-65", "kem"))
}

# A hybrid whose parts serve different purposes is no hybrid: its classical
# reading is an elliptic-curve asset.
test_pr467_6_classical_reading if {
	ids(run(plain("ECDSA+ML-KEM-768", "kem"))) == {"BSI-ECC-CURVE-UNKNOWN"}
	ids(run(plain("ECDH+ML-DSA-65", "signature"))) == {"BSI-ECC-CURVE-UNKNOWN"}
	ids(run(plain("ECDSA-P-256+ML-KEM-768", "kem"))) == {"BSI-ECC-256"}
	ids(run(plain("Ed25519+ML-KEM-768", "kem"))) == {"BSI-ECC-CURVE25519"}
	ids(run(plain("X25519+ML-DSA-65", "signature"))) == {"BSI-ECC-CURVE25519"}
	not ecc.is_pq(plain("ECDSA+ML-KEM-768", "kem"))
	not ecc.is_pq(plain("ECDH+ML-DSA-65", "signature"))
}

# Valid assets keep their result: post-quantum and hybrid assets are left out.
test_pr467_valid_unchanged if {
	every a in [
		plain("ML-KEM-768", "kem"), plain("ML-DSA-65", "signature"),
		with_oid(plain("ML-KEM-768", "kem"), "2.16.840.1.101.3.4.4.2"),
		plain("X25519+ML-KEM-768", "kem"), plain("X25519MLKEM768", "kem"),
		plain("SecP256r1MLKEM768", "kem"), plain("ECDSA-P-256+ML-DSA-65", "signature"),
		plain("Ed25519+ML-DSA-65", "signature"), plain("ML-DSA-65-Ed25519", "signature"),
		plain("ECDH-P-256+ML-KEM-768", "kem"),
	] {
		run(a) == set()
		ecc.is_pq(a)
	}
	ids(run(ed25519)) == {"BSI-ECC-CURVE25519"}
	ids(run(x25519)) == {"BSI-ECC-CURVE25519"}
	ids(run(ecdsa_p256)) == {"BSI-ECC-256"}
}
