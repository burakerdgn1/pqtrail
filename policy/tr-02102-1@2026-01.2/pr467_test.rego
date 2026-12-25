# Regression tests for the review of cbomkit/cbomkit#467 (23 December 2026).
# Shares the helpers of rules_test.rego, extended_test.rego and
# catalogue_test.rego. Most assets have the CycloneDX 1.6 shape that CBOMkit
# sends: no algorithmFamily, "curve" instead of "ellipticCurve".
package pqtrail.tr02102_1_test

import data.pqtrail.tr02102_1

# with_oid: the asset with cryptoProperties.oid.
with_oid(a, oid) := object.union(a, {"cryptoProperties": {"oid": oid}})

sized_param(name, primitive, p) := asset(name, {"primitive": primitive, "parameterSetIdentifier": p})

# favourable: the findings that call an asset recommended or suitable.
favourable(a) := {f.rule_id | some f in run(a); f.severity == "info"}

# rejected: reported as contradictory and never as recommended.
rejected(a) if {
	has(a, "CONFLICT")
	favourable(a) == set()
}

rsa_oid := "1.2.840.113549.1.1.1"

kem_oid(n) := sprintf("2.16.840.1.101.3.4.4.%d", [n])

sig_oid(n) := sprintf("2.16.840.1.101.3.4.3.%d", [n])

kem_names := {
	"ML-KEM-768", "Kyber768", "FrodoKEM-976", "Classic-McEliece-6688128",
	"HQC-256", "sntrup761", "NTRU-HPS-2048-677", "X25519MLKEM768",
}

pq_signature_names := {
	"ML-DSA-65", "SLH-DSA-SHA2-192s", "XMSS", "LMS", "HSS", "Dilithium3",
	"Falcon-512", "FN-DSA-1024", "SPHINCS+-SHA2-192s", "ML-DSA-65-Ed25519",
}

# ---------------------------------------------------------------------------
# Item 2: the primitive must fit the post-quantum scheme
# ---------------------------------------------------------------------------

test_pr467_2_kem_with_signature_primitive if {
	every n in kem_names {
		rejected(plain(n, "signature"))
		not tr02102_1.is_pq(plain(n, "signature"))
	}
	rejected(plain("ML-KEM-768", "SIGNATURE"))
	rejected(fam("ML-KEM", "signature", "ML-KEM"))
	rejected(asset("module", {"primitive": "signature", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768"}))
}

test_pr467_2_signature_with_key_primitive if {
	every n in pq_signature_names {
		every p in ["kem", "key-agree", "pke"] {
			rejected(plain(n, p))
		}
	}
}

test_pr467_2_compatible_primitives if {
	every p in ["kem", "key-agree", "pke", "", "unknown", "other", "combiner"] {
		ids(plain("ML-KEM-768", p)) == {"TR02102-1-MLKEM"}
		ids(plain("X25519MLKEM768", p)) == {"TR02102-1-MLKEM", "TR02102-1-HYBRID"}
	}
	every p in ["signature", "", "unknown", "other", "combiner"] {
		ids(plain("ML-DSA-65", p)) == {"TR02102-1-MLDSA"}
		ids(plain("LMS", p)) == {"TR02102-1-STATEFUL-HBS"}
	}
	every n in kem_names {
		not has(plain(n, "kem"), "CONFLICT")
	}
	every n in pq_signature_names {
		not has(plain(n, "signature"), "CONFLICT")
	}
}

# ---------------------------------------------------------------------------
# Item 2: a known OID must fit the post-quantum scheme
# ---------------------------------------------------------------------------

test_pr467_2_classical_oid if {
	every o in [
		rsa_oid, "1.2.840.113549.1.1.11", "1.2.840.10045.2.1", "1.2.840.10045.4.3.2",
		"1.2.840.10040.4.1", "1.2.840.113549.1.3.1", "1.3.132.1.12", "1.3.132.0.34",
		"1.3.101.110", "1.3.101.112", "1.3.36.3.3.2.8.1.1.7", "2.16.840.1.101.3.4.1.46",
		"2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.3.2", "2.16.840.1.101.3.4.3.16",
	] {
		rejected(with_oid(plain("ML-KEM-768", "kem"), o))
	}
}

test_pr467_2_classical_oid_for_every_scheme if {
	every n in kem_names {
		rejected(with_oid(plain(n, "kem"), rsa_oid))
	}
	every n in pq_signature_names {
		rejected(with_oid(plain(n, "signature"), rsa_oid))
	}
}

test_pr467_2_oid_spellings if {
	every o in ["urn:oid:1.2.840.113549.1.1.1", " 1.2.840.113549.1.1.1 ", "URN:OID:1.2.840.113549.1.1.1", "oid:1.2.840.113549.1.1.1"] {
		rejected(with_oid(plain("ML-KEM-768", "kem"), o))
	}
	ids(with_oid(plain("ML-KEM-768", "kem"), "urn:oid:2.16.840.1.101.3.4.4.2")) == {"TR02102-1-MLKEM"}
}

test_pr467_2_other_pq_oid if {
	rejected(with_oid(plain("ML-KEM-768", "kem"), sig_oid(18)))
	rejected(with_oid(plain("ML-DSA-65", "signature"), kem_oid(2)))
	rejected(with_oid(plain("SLH-DSA-SHA2-192s", "signature"), sig_oid(18)))
	rejected(with_oid(plain("XMSS", "signature"), "1.2.840.113549.1.9.16.3.17"))
	rejected(with_oid(plain("FrodoKEM-976", "kem"), kem_oid(2)))
}

# The OID states another parameter set: contradictory, and the weaker counts.
test_pr467_2_oid_of_other_parameter_set if {
	ids(with_oid(plain("ML-KEM-768", "kem"), kem_oid(1))) == {"TR02102-1-CONFLICT", "TR02102-1-MLKEM-PARAM"}
	ids(with_oid(plain("ML-KEM-512", "kem"), kem_oid(2))) == {"TR02102-1-CONFLICT", "TR02102-1-MLKEM-PARAM"}
	ids(with_oid(plain("X25519MLKEM768", "kem"), kem_oid(1))) == {"TR02102-1-CONFLICT", "TR02102-1-MLKEM-PARAM"}
	ids(with_oid(plain("ML-DSA-65", "signature"), sig_oid(17))) == {"TR02102-1-CONFLICT", "TR02102-1-MLDSA-PARAM"}
	ids(with_oid(plain("SLH-DSA-SHA2-192s", "signature"), sig_oid(20))) == {"TR02102-1-CONFLICT", "TR02102-1-SLHDSA-PARAM"}
	rejected(with_oid(plain("ML-KEM-768", "kem"), kem_oid(3)))

	# same strength, other variant
	rejected(with_oid(plain("SLH-DSA-SHA2-192s", "signature"), sig_oid(23)))
	rejected(with_oid(plain("SLH-DSA-SHA2-192s", "signature"), sig_oid(28)))
}

test_pr467_2_fitting_or_unknown_oid if {
	ids(with_oid(plain("ML-KEM-768", "kem"), kem_oid(2))) == {"TR02102-1-MLKEM"}
	ids(with_oid(plain("ML-KEM", "kem"), kem_oid(2))) == {"TR02102-1-MLKEM"}
	ids(with_oid(plain("ML-KEM", "kem"), kem_oid(1))) == {"TR02102-1-MLKEM-PARAM"}
	ids(with_oid(plain("X25519MLKEM768", "kem"), kem_oid(2))) == {"TR02102-1-MLKEM", "TR02102-1-HYBRID"}
	ids(with_oid(plain("ML-DSA-65", "signature"), sig_oid(18))) == {"TR02102-1-MLDSA"}
	ids(with_oid(plain("ML-DSA-65", "signature"), sig_oid(33))) == {"TR02102-1-MLDSA", "TR02102-1-PQ-PREHASH"}
	ids(with_oid(plain("SLH-DSA-SHA2-192s", "signature"), sig_oid(22))) == {"TR02102-1-SLHDSA"}
	ids(with_oid(plain("HSS", "signature"), "1.2.840.113549.1.9.16.3.17")) == {"TR02102-1-STATEFUL-HBS"}

	# Unknown OIDs, bare arcs and prefixes that do not end at a component.
	every o in [
		"1.3.6.1.4.1.99999.1", "2.16.840.1.101.3.4.4", "2.16.840.1.101.3.4.4.99", "2.16.840.1.101.3.4.3.99",
		"1.2.840.113549.1.10", "1.2.840.113549.1.11.1", "1.3.101.1100", "", "n/a",
	] {
		ids(with_oid(plain("ML-KEM-768", "kem"), o)) == {"TR02102-1-MLKEM"}
	}
}

# A post-quantum family on an asset whose name states a symmetric scheme.
test_pr467_2_family_against_symmetric_name if {
	every n in ["AES-256", "SHA-256", "HMAC-SHA-256", "ChaCha20-Poly1305"] {
		rejected(asset(n, {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768"}))
	}
	rejected(asset("Ed25519ph+ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ML-KEM"}))
	not has(asset("SHA512withMLDSA65", {"primitive": "signature", "algorithmFamily": "ML-DSA"}), "CONFLICT")
	rejected(asset("XMSS", {"primitive": "signature", "algorithmFamily": "LMS"}))

	# another post-quantum scheme in a name that is not complete
	every n in ["McEliece variant", "ML-KEM-768 and ML-DSA", "my ML-DSA key"] {
		rejected(asset(n, {"algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768"}))
	}
	ids(asset("ML-KEM-768 (Kyber)", {"algorithmFamily": "ML-KEM"})) == {"TR02102-1-MLKEM"}
}

# ---------------------------------------------------------------------------
# Item 3: post-quantum parameters
# ---------------------------------------------------------------------------

test_pr467_3_underscore if {
	want := {"TR02102-1-CONFLICT", "TR02102-1-MLKEM-PARAM"}
	every n in ["ML-KEM-512", "ML_KEM_512", "ML-KEM_512", "ml_kem_512", "MLKEM512", "MLKEM_512"] {
		ids(sized_param(n, "kem", "768")) == want
		ids(sized_param(n, "kem", "ML_KEM_768")) == want
	}
	ids(sized_param("ML_KEM_768", "kem", "ML_KEM_512")) == want
	ids(sized_param("ML_KEM_768", "kem", "ML_KEM_768")) == {"TR02102-1-MLKEM"}
	ids(plain("ML_KEM_512", "kem")) == {"TR02102-1-MLKEM-PARAM"}
	ids(plain("ML_DSA_65", "signature")) == {"TR02102-1-MLDSA"}
	ids(sized_param("ML_DSA_44", "signature", "65")) == {"TR02102-1-CONFLICT", "TR02102-1-MLDSA-PARAM"}
	ids(plain("HQC_128", "kem")) == {"TR02102-1-HQC", "TR02102-1-HQC-PARAM"}
	ids(asset("ML-KEM 512", {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768"})) == want
}

test_pr467_3_complete_numbers if {
	ids(plain("FrodoKEM-1976-AES", "kem")) == {"TR02102-1-PQ-PARAM-UNKNOWN"}
	ids(plain("FrodoKEM-9760", "kem")) == {"TR02102-1-PQ-PARAM-UNKNOWN"}
	rejected(sized_param("FrodoKEM-1976-AES", "kem", "976"))
	rejected(sized_param("FrodoKEM-976-AES", "kem", "1976"))
	ids(sized_param("FrodoKEM", "kem", "1976-AES")) == {"TR02102-1-PQ-PARAM-UNKNOWN"}
	ids(plain("FrodoKEM_976_AES", "kem")) == {"TR02102-1-FRODOKEM"}
	has(plain("Classic-McEliece-16688128", "kem"), "MCELIECE-PARAM")
	has(plain("Classic-McEliece-66881280", "kem"), "MCELIECE-PARAM")
	ids(sized_param("Classic-McEliece-6688128f", "kem", "6688128")) == {"TR02102-1-MCELIECE"}
}

test_pr467_3_slhdsa_without_suffix if {
	want := {"TR02102-1-CONFLICT", "TR02102-1-SLHDSA-PARAM"}
	ids(sized_param("SLH-DSA-SHA2-128", "signature", "192")) == want
	ids(sized_param("SLH_DSA_SHA2_128", "signature", "192")) == want
	ids(sized_param("SLH-DSA-SHAKE-128", "signature", "SHAKE-192s")) == want
	ids(sized_param("SLH-DSA-SHA2-192s", "signature", "128")) == want
	ids(sized_param("SLH-DSA-SHA2-192s", "signature", "128s")) == want
	ids(sized_param("SLH-DSA-SHA2-192s", "signature", "SHA2_128s")) == want
	ids(plain("SLH-DSA-SHA2-128", "signature")) == {"TR02102-1-SLHDSA-PARAM"}
	ids(plain("SLH-DSA-SHA2-192", "signature")) == {"TR02102-1-SLHDSA"}
}

# Same strength but another variant is a contradiction too.
test_pr467_3_slhdsa_variants if {
	rejected(sized_param("SLH-DSA-SHA2-192s", "signature", "SHAKE-192s"))
	rejected(sized_param("SLH-DSA-SHA2-192s", "signature", "192f"))
	every p in ["192", "192s", "SHA2-192s", "SLH-DSA-SHA2-192s", "SLH_DSA_SHA2_192S"] {
		ids(sized_param("SLH-DSA-SHA2-192s", "signature", p)) == {"TR02102-1-SLHDSA"}
	}
}

# Hash lengths in names and parameters are no parameter sets.
test_pr467_3_hash_lengths_are_no_parameters if {
	ids(plain("SLH-DSA-SHA2-128s-with-SHA256", "signature")) == {"TR02102-1-SLHDSA-PARAM", "TR02102-1-PQ-PREHASH"}
	ids(plain("SLH-DSA-SHA2-192s-with-SHA256", "signature")) == {"TR02102-1-SLHDSA", "TR02102-1-PQ-PREHASH"}
	ids(plain("SLH-DSA-SHAKE-192s-with-SHAKE256", "signature")) == {"TR02102-1-SLHDSA", "TR02102-1-PQ-PREHASH"}
	ids(plain("HashML-DSA-65-with-SHA512", "signature")) == {"TR02102-1-MLDSA", "TR02102-1-PQ-PREHASH"}
	ids(sized_param("HashML-DSA-65-with-SHA512", "signature", "ML-DSA-65-with-SHA512")) == {"TR02102-1-MLDSA", "TR02102-1-PQ-PREHASH"}
	ids(asset("HashSLH-DSA-SHA2-192s-SHA-256", {"primitive": "signature", "algorithmFamily": "SLH-DSA", "parameterSetIdentifier": "SHA2-192s"})) == {"TR02102-1-SLHDSA", "TR02102-1-PQ-PREHASH"}
	ids(plain("MLKEM768-X25519-SHA3-256", "kem")) == {"TR02102-1-MLKEM", "TR02102-1-HYBRID"}
	ids(sized_param("FrodoKEM-976-SHAKE", "kem", "976-SHAKE128")) == {"TR02102-1-FRODOKEM"}

	# The hash function SHAKE256 states no strength of SLH-DSA.
	ids(plain("SLH-DSA-SHAKE256", "signature")) == {"TR02102-1-PQ-PARAM-UNKNOWN"}
}

# ---------------------------------------------------------------------------
# Item 4: is_hash_function
# ---------------------------------------------------------------------------

is_hash(a) if tr02102_1.is_hash_function(a)

test_pr467_4_hash_function if {
	every n in ["SHA-256", "SHA256", "SHA_256", "SHA2-256", "SHA-512/256", "SHA3-384", "SHA-224", "SHA-1", "SHA1", "MD5", "MD4", "RIPEMD-160", "BLAKE2b-512", "SM3", "Whirlpool"] {
		is_hash(plain(n, "hash"))
		is_hash(plain(n, "unknown"))
		is_hash(asset(n, {}))
	}
	is_hash(asset("digest", {"algorithmFamily": "SHA-2", "parameterSetIdentifier": "256"}))
	is_hash(asset("digest", {"algorithmFamily": "MD5"}))
}

test_pr467_4_no_hash_function if {
	every n in [
		"HMAC-SHA-256", "HMACSHA256", "HS256", "HKDF-SHA-256", "PBKDF2-HMAC-SHA-256", "KMAC128",
		"SHA256withRSA", "MD4-with-RSA", "RIPEMD160withECDSA", "RSASSA-PKCS1-SHA-256", "ECDSA-SHA-256",
		"AES-256-GCM", "ML-DSA-65", "ConcatenationKDF", "BLAKE2-MAC", "SHA-1024", "UNRESOLVED", "",
	] {
		not is_hash(asset(n, {}))
		not is_hash(plain(n, "unknown"))
	}
	not is_hash(plain("SHA-256", "signature"))
	not is_hash(plain("SHA-256", "mac"))
	every f in ["HMAC", "HKDF"] {
		not is_hash(fam("SHA-256", "unknown", f))
	}
	not is_hash(asset("SHA256withRSA", {"algorithmFamily": "SHA-2", "parameterSetIdentifier": "256"}))
	not is_hash(asset("HS256", {"algorithmFamily": "SHA-2", "parameterSetIdentifier": "256"}))
	not is_hash(object.union(asset("SHA-256", {}), {"cryptoProperties": {"assetType": "certificate"}}))
}

# ---------------------------------------------------------------------------
# Item 5: Edwards25519 and Edwards448
# ---------------------------------------------------------------------------

graded(a) := {[f.rule_id, f.severity, f.deadline, f.source] | some f in run(a)}

test_pr467_5_edwards_curves if {
	every row in [["Ed25519", "Edwards25519"], ["Ed448", "Edwards448"]] {
		every key in ["curve", "ellipticCurve"] {
			alias := asset(row[0], {"primitive": "signature", key: row[1]})
			graded(alias) == graded(asset(row[0], {"primitive": "signature", key: row[0]}))
			ids(alias) == {"TR02102-1-CLASSIC-SIG", "TR02102-1-EC-PARAMS", "TR02102-1-EDDSA-NOT-LISTED"}
		}
	}
	rejected(asset("Ed25519", {"primitive": "signature", "curve": "Edwards448"}))
}

test_pr467_5_edwards_curves_in_names if {
	graded(plain("EdDSA-Edwards25519", "signature")) == graded(plain("EdDSA-Ed25519", "signature"))
	graded(plain("EdDSA-edwards448", "signature")) == graded(plain("EdDSA-Ed448", "signature"))
	rejected(asset("EdDSA-Edwards448", {"primitive": "signature", "curve": "Ed25519"}))
}

# ---------------------------------------------------------------------------
# Item 6: the parts of a hybrid serve the same purpose
# ---------------------------------------------------------------------------

both_orders(x, y) := {sprintf("%s+%s", [x, y]), sprintf("%s+%s", [y, x]), sprintf("%s-%s", [x, y]), sprintf("%s_%s", [y, x])}

only_signature := {"ECDSA", "ECDSA-P-256", "Ed25519", "Ed448", "RSA-3072-PSS", "RSA-PSS"}

only_key_agreement := {"ECDH", "ECDHE-P-256", "X25519", "X448", "RSA-3072-OAEP", "RSA-OAEP"}

either_use := {"RSA-3072", "RSA", "P-256", "secp384r1", "brainpoolP256r1"}

test_pr467_6_signature_with_kem if {
	every c in only_signature {
		every n in both_orders(c, "ML-KEM-768") {
			rejected(plain(n, "kem"))
			rejected(fam(n, "kem", "ML-KEM"))
		}
	}
}

test_pr467_6_key_agreement_with_signature if {
	every c in only_key_agreement {
		every n in both_orders(c, "ML-DSA-65") {
			rejected(plain(n, "signature"))
			rejected(fam(n, "signature", "ML-DSA"))
		}
	}
}

test_pr467_6_without_separator if {
	every n in ["X25519MLDSA65", "MLDSA65X25519", "Ed25519MLKEM768", "MLKEM768Ed25519", "ECDSAMLKEM768"] {
		rejected(plain(n, "other"))
		rejected(fam(n, "other", "ML-KEM"))
		rejected(fam(n, "other", "ML-DSA"))
	}
}

test_pr467_6_other_schemes if {
	every n in ["ECDSA+FrodoKEM-976", "Ed25519-HQC-256", "ECDSA-P256-Kyber768", "ECDH+LMS", "X25519-Falcon512", "ECDH-P-256-SLH-DSA-SHA2-192s"] {
		rejected(plain(n, "other"))
	}
}

test_pr467_6_matching_key_agreement if {
	every c in only_key_agreement | either_use {
		every n in both_orders(c, "ML-KEM-768") {
			{"TR02102-1-HYBRID", "TR02102-1-MLKEM"} - ids(plain(n, "kem")) == set()
			not has(plain(n, "kem"), "CONFLICT")
			rejected(plain(n, "signature"))
		}
	}
}

test_pr467_6_matching_signature if {
	every c in only_signature | either_use {
		every n in both_orders(c, "ML-DSA-65") {
			{"TR02102-1-HYBRID", "TR02102-1-MLDSA"} - ids(plain(n, "signature")) == set()
			not has(plain(n, "signature"), "CONFLICT")
			rejected(plain(n, "kem"))
		}
	}
}

test_pr467_6_registered_hybrids if {
	every n in [
		"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "mlkem768x25519-sha256",
		"mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "id-MLKEM768-ECDH-P256-SHA3-256",
		"id-MLKEM1024-ECDH-brainpoolP384r1-SHA3-256", "id-MLKEM768-RSA3072-SHA3-256",
	] {
		{"TR02102-1-HYBRID", "TR02102-1-MLKEM"} - ids(plain(n, "kem")) == set()
		not has(plain(n, "kem"), "CONFLICT")
	}
	every n in ["sntrup761x25519-sha512@openssh.com", "sntrup761x25519-sha512", "X25519Kyber768Draft00", "x25519_kyber768"] {
		ids(plain(n, "kem")) == {"TR02102-1-HYBRID", "TR02102-1-NOT-COVERED"}
	}
}

test_pr467_6_composite_signatures if {
	every n in ["MLDSA65-RSA3072-PSS", "id-MLDSA65-RSA3072-PSS-SHA512", "id-MLDSA65-ECDSA-P256-SHA512", "MLDSA87-Ed448", "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", "id-MLDSA65-RSA4096-PKCS15-SHA512"] {
		{"TR02102-1-HYBRID", "TR02102-1-MLDSA"} - ids(plain(n, "signature")) == set()
		not has(plain(n, "signature"), "CONFLICT")
	}
	ids(plain("MLDSA44-ECDSA-P256", "signature")) == {"TR02102-1-HYBRID", "TR02102-1-MLDSA-PARAM"}
	ids(plain("MLDSA44-Ed25519-SHA512", "signature")) == {"TR02102-1-HYBRID", "TR02102-1-MLDSA-PARAM", "TR02102-1-EDDSA-NOT-LISTED"}
}

# ---------------------------------------------------------------------------
# Item 7: the RSA size of a hybrid
# ---------------------------------------------------------------------------

test_pr467_7_rsa_size_of_hybrid if {
	want := ids(plain("RSA-3072+ML-KEM-768", "kem"))
	want == {"TR02102-1-HYBRID", "TR02102-1-MLKEM"}
	every n in ["RSA-3072+ML-KEM-1024", "ML-KEM-1024+RSA-3072", "RSA_3072_ML_KEM_1024", "ML_KEM_1024_RSA_3072", "RSA3072MLKEM1024", "MLKEM1024-RSA3072"] {
		ids(plain(n, "kem")) == want
		ids(sized_param(n, "kem", "1024")) == want
		ids(sized(n, {"primitive": "kem"}, 3072)) == want
	}
}

test_pr467_7_short_rsa_part if {
	every n in ["RSA-2048+ML-KEM-1024", "ML-KEM-1024+RSA-2048", "RSA_2048_ML_KEM_1024", "RSA-512+ML-KEM-1024"] {
		ids(plain(n, "kem")) == {"TR02102-1-HYBRID", "TR02102-1-MLKEM", "TR02102-1-RSA-KEYLEN"}
		contains(only(plain(n, "kem"), "TR02102-1-RSA-KEYLEN").message, regex.find_n(`2048|512`, n, 1)[0])
	}
	ids(plain("RSA+ML-KEM-1024", "kem")) == {"TR02102-1-HYBRID", "TR02102-1-MLKEM", "TR02102-1-KEYLEN-UNKNOWN"}
	ids(plain("RSA-3072+Falcon-1024", "signature")) == ids(plain("RSA-3072+Falcon-512", "signature"))
	ids(plain("RSA-3072+FrodoKEM-1344", "kem")) == {"TR02102-1-HYBRID", "TR02102-1-FRODOKEM"}
}

# ---------------------------------------------------------------------------
# Item 8: hash and tag length of an HMAC name
# ---------------------------------------------------------------------------

test_pr467_8_truncated_hmac if {
	every n in ["HMAC-SHA-256-96", "HMAC-SHA2-256-96", "HMAC-SHA-2-256-96", "HMACSHA256-96", "HMAC_SHA2_256_96", "HMAC-SHA3-256-96", "HMAC-SHA-3-256-96", "HMAC-SHA-512/256-96", "HMAC-SHA2-512/256-96", "HMAC-SHA-256/96"] {
		ids(plain(n, "mac")) == {"TR02102-1-MAC-TAGLEN", "TR02102-1-HMAC-TRUNCATION"}
		contains(only(plain(n, "mac"), "TR02102-1-MAC-TAGLEN").message, "96 bits")
	}
	ids(plain("AES-128-CBC-HMAC-SHA2-256-96", "ae")) == {"TR02102-1-AES", "TR02102-1-MAC-TAGLEN", "TR02102-1-HMAC-TRUNCATION"}
}

test_pr467_8_no_tag_length if {
	every n in ["HMAC-SHA2-256", "HMAC-SHA-2-256", "HMAC-SHA2-512/256", "HMAC-SHA-512/256", "HMAC-SHA3-256", "HMAC-SHA-3-256", "HMACSHA3-256", "HMAC-SHA2-256-128", "HMAC-SHA3-512-256"] {
		ids(plain(n, "mac")) == {"TR02102-1-MAC"}
	}
	ids(plain("HMAC-SHA2-512-128", "mac")) == {"TR02102-1-HMAC-TRUNCATION"}
	ids(plain("HMAC-SHA2-224", "mac")) == {"TR02102-1-HMAC-HASH"}
	ids(plain("HMAC-SHA2-224-96", "mac")) == {"TR02102-1-HMAC-HASH", "TR02102-1-MAC-TAGLEN"}
	ids(plain("HMAC-MD5-96", "mac")) == {"TR02102-1-HMAC-MD5", "TR02102-1-MAC-TAGLEN"}
}

# ---------------------------------------------------------------------------
# Item 9: every stated AES key size
# ---------------------------------------------------------------------------

aes_16(name, param, bits) := asset_props(name, {"primitive": "ae", "mode": "gcm", "parameterSetIdentifier": param}, [{"name": "pqtrail:keySize", "value": bits}])

test_pr467_9_contradictory_sizes if {
	rejected(sized_param("AES-64-GCM", "ae", "256"))
	rejected(aes_16("AES-256-GCM", "256", "128"))
	rejected(sized_param("AES-256-GCM", "ae", "128"))
	rejected(sized_param("AES-256-GCM", "ae", "AES-128"))
	rejected(sized_param("AES-256-GCM", "ae", "AES_128_GCM"))
	rejected(sized("AES-256-GCM", {"primitive": "ae"}, 128))
	rejected(sized_param("AES-GCM-256", "ae", "128"))
	rejected(sized_param("AES/GCM/256", "ae", "128"))
	rejected(sized_param("AES-GCM-SIV-256", "ae", "128"))
	rejected(sized_param("AES-CBC-128", "block-cipher", "256"))
	rejected(sized_param("AES-CCM-16-64-256", "ae", "128"))
	rejected(sized_param("AES/GCM/NoPadding/256", "ae", "128"))
	rejected(plain("AES-128-GCM-256", "ae"))
	rejected(with_oid(plain("AES-256-GCM", "ae"), "2.16.840.1.101.3.4.1.6"))
}

test_pr467_9_unsupported_sizes if {
	every n in ["AES-64-GCM", "AES64-GCM", "AES_64_GCM", "AES-512-GCM", "AES-1256-GCM", "AES-CBC-64"] {
		ids(plain(n, "ae")) == {"TR02102-1-CONFLICT"}
	}
	rejected(sized_param("AES-GCM", "ae", "64"))
	rejected(sized("AES-GCM", {"primitive": "ae"}, 160))
	contains(only(plain("AES-64-GCM", "ae"), "TR02102-1-CONFLICT").message, "does not fit the algorithm")
}

test_pr467_9_macs_and_key_wrapping if {
	every n in ["AES-256-CMAC", "AES-256-GMAC", "CMAC-AES-256", "AES-256-KW", "AES-256-KWP", "AES-CMAC-256", "AES-KW-256"] {
		rejected(sized_param(n, "mac", "128"))
		rejected(sized(n, {"primitive": "mac"}, 128))
		not has(sized_param(n, "mac", "256"), "CONFLICT")
	}
	every n in ["AES-256-CMAC", "AES-256-GMAC", "CMAC-AES-256", "AES-CMAC-256"] {
		ids(sized_param(n, "mac", "256")) == {"TR02102-1-MAC"}
	}
	every n in ["AES-256-KW", "AES-256-KWP"] {
		ids(sized_param(n, "key-wrap", "256")) == {"TR02102-1-KEYWRAP"}
	}
	every n in ["AES-64-CMAC", "AES-64-GMAC", "CMAC-AES-64", "AES-64-KW"] {
		rejected(plain(n, "mac"))
	}
}

test_pr467_9_consistent_sizes if {
	every b in ["128", "192", "256"] {
		n := sprintf("AES-%s-GCM", [b])
		ids(aes_16(n, b, b)) == {"TR02102-1-AES"}
		ids(sized_param("AES-GCM", "ae", b)) == {"TR02102-1-AES"}
		ids(sized_param(n, "ae", sprintf("AES-%s", [b]))) == {"TR02102-1-AES"}
	}
	ids(with_oid(plain("AES-256-GCM", "ae"), "2.16.840.1.101.3.4.1.46")) == {"TR02102-1-AES"}
	ids(with_oid(asset("AES128-GCM", {"primitive": "ae", "mode": "gcm", "parameterSetIdentifier": "128"}), "2.16.840.1.101.3.4.1")) == {"TR02102-1-AES"}
}

# Numbers that are no AES key size.
test_pr467_9_other_numbers if {
	every n in ["AES-256-GCM-128", "AES-256-GCM-96", "AES-256-CCM-128", "AES-256-GCM-SHA384", "AES-256-CTR"] {
		ids(sized_param(n, "ae", "256")) == {"TR02102-1-AES"}
	}
	every n in ["AES-256-CFB128", "AES-256-CFB8"] {
		ids(sized_param(n, "block-cipher", "256")) == {"TR02102-1-MODE"}
	}
	ids(plain("AES-256-CMAC-128", "mac")) == {"TR02102-1-MAC"}

	# pqtrail:keySize of a cipher + HMAC composite may mean either key.
	ids(sized("AES-128-CBC-HMAC-SHA256", {"primitive": "ae"}, 256)) == {"TR02102-1-AES", "TR02102-1-MAC"}
}

# XTS takes two keys: AES-256-XTS has 512 bits of key material.
test_pr467_9_double_length_key if {
	ids(sized("AES-256-XTS", {"primitive": "block-cipher"}, 512)) == {"TR02102-1-MODE"}
	ids(sized("AES-256-XTS", {"primitive": "block-cipher"}, 256)) == {"TR02102-1-MODE"}
	ids(sized("AES-128-XTS", {"primitive": "block-cipher"}, 256)) == {"TR02102-1-MODE"}
	ids(sized("AES-XTS", {"primitive": "block-cipher"}, 512)) == {"TR02102-1-MODE"}
	has(sized("AES-256-XTS", {"primitive": "block-cipher"}, 128), "CONFLICT")
	has(sized("AES-128-XTS", {"primitive": "block-cipher"}, 512), "CONFLICT")
	has(sized_param("AES-256-XTS", "block-cipher", "128"), "CONFLICT")
}

# Other fields that contradict a symmetric name.
test_pr467_9_symmetric_name_against_oid_or_primitive if {
	rejected(with_oid(plain("AES-256-GCM", "ae"), rsa_oid))
	rejected(with_oid(plain("AES-256-GCM", "ae"), kem_oid(2)))
	rejected(with_oid(plain("AES-256-GCM", "ae"), "2.16.840.1.101.3.4.1.41"))
	rejected(with_oid(plain("SHA-256", "hash"), rsa_oid))
	rejected(with_oid(plain("HMAC-SHA-256", "mac"), rsa_oid))
	every p in ["signature", "kem", "key-agree", "pke"] {
		rejected(plain("AES-256-GCM", p))
	}
	rejected(plain("KMAC256", "kem"))
	rejected(with_oid(plain("KMAC256", "mac"), rsa_oid))
	ids(plain("HMAC-SHA-256", "signature")) == {"TR02102-1-MAC"}
	ids(with_oid(plain("SHA256", "hash"), "2.16.840.1.101.3.4.2.1")) == {"TR02102-1-HASH"}
	ids(with_oid(plain("HMAC-SHA256", "mac"), "1.2.840.113549.2.9")) == {"TR02102-1-MAC"}
	rejected(with_oid(plain("SHA-256", "hash"), "1.3.14.3.2.26"))
	rejected(with_oid(plain("SHA-512/256", "hash"), "2.16.840.1.101.3.4.2.3"))
	rejected(with_oid(plain("HMAC-SHA2-256-128", "mac"), "1.2.840.113549.2.7"))
}

# ---------------------------------------------------------------------------
# Odd input: no evaluation error and no dropped finding
# ---------------------------------------------------------------------------

test_pr467_numeric_fields if {
	ids(sized_param("ML-KEM-512", "kem", 768)) == {"TR02102-1-CONFLICT", "TR02102-1-MLKEM-PARAM"}
	ids(sized_param("ML-KEM", "kem", 512)) == {"TR02102-1-MLKEM-PARAM"}
	ids(sized_param("ML-KEM-512", "kem", "0768")) == {"TR02102-1-CONFLICT", "TR02102-1-MLKEM-PARAM"}
	rejected(sized_param("SHA-256", "hash", 224))
	rejected(sized_param("AES-256-GCM", "ae", 128))
	rejected(asset_props("AES-256-GCM", {"primitive": "ae"}, [{"name": "pqtrail:keySize", "value": 128}]))
	"TR02102-1-RSA-KEYLEN" in ids(sized_param("RSA", "pke", 2048))
}

# Fields of the wrong type count as absent.
test_pr467_malformed_fields if {
	every v in [null, true, 7, 1.5, [], ["768"], {}, {"a": 1}] {
		ids(with_oid(plain("ML-KEM-768", "kem"), v)) == {"TR02102-1-MLKEM"}
		ids(asset("ML-KEM-512", {"primitive": v})) == {"TR02102-1-MLKEM-PARAM"}
		ids(asset("ML-KEM-512", {"primitive": "kem", "mode": v, "padding": v})) == {"TR02102-1-MLKEM-PARAM"}
		has(asset("AES-128-ECB", {"mode": v, "primitive": v}), "ECB")
		count(run(plain(v, "kem"))) > 0
	}
	every v in [null, [], {}] {
		ids(sized_param("ML-KEM-512", "kem", v)) == {"TR02102-1-MLKEM-PARAM"}
		ids(asset("ML-KEM-512", {"algorithmFamily": v})) == {"TR02102-1-MLKEM-PARAM"}
		ids(asset("Ed25519", {"curve": v})) == ids(asset("Ed25519", {}))
		ids(object.union(plain("MD5", "hash"), {"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": v}})) == {"TR02102-1-MD5"}
		ids(object.union(plain("MD5", "hash"), {"properties": v, "evidence": v})) == {"TR02102-1-MD5"}
	}
}
