# Regression tests for docs/notes/review-F2-B.md (B1-B17, B19).
package pqtrail.tr02102_1_test

import data.pqtrail.tr02102_1

# ---------------------------------------------------------------------------
# B1: post-quantum only by complete names, and never against another field
# ---------------------------------------------------------------------------

ecdh_p192_legacy := asset("ECDH-P-192 (pre-ML-KEM-768 legacy)", {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "nist/P-192"})

test_b1_classical_asset_with_pq_text if {
	ids(ecdh_p192_legacy) == {"TR02102-1-CLASSIC-KA", "TR02102-1-EC-KEYLEN", "TR02102-1-EC-PARAMS", "TR02102-1-CONFLICT"}

	# the same without any structured field
	"TR02102-1-EC-KEYLEN" in ids(asset("ECDH-P-192 (pre-ML-KEM-768 legacy)", {}))
}

test_b1_entrust_is_not_ntru if {
	a := asset("Entrust-RSA-2048", {"primitive": "pke"})
	ids(a) == {"TR02102-1-CLASSIC-KA", "TR02102-1-RSA-KEYLEN"}
}

# Whatever field contradicts a post-quantum name: not PQ, never "recommended".
test_b1_contradicted_pq_name if {
	every a in [
		asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ECDH"}),
		asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "RSAES-OAEP"}),
		asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ML-DSA"}),
		asset("ML-KEM-768", {"primitive": "kem", "ellipticCurve": "nist/P-192"}),
		asset("ML-KEM-768", {"primitive": "kem", "curve": "nist/P-192"}),
		asset("ML-KEM-768", {"primitive": "hash"}),
		asset("ML-DSA-65", {"primitive": "signature", "algorithmFamily": "EdDSA"}),
		asset("X25519MLKEM768", {"primitive": "kem", "algorithmFamily": "RSAES-PKCS1"}),
		asset("X25519MLKEM768", {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "nist/P-192"}),
		asset("ECDH-P-256-ML-KEM-768", {"primitive": "key-agree", "algorithmFamily": "ECDH"}),
		asset("ECDH-P-256", {"primitive": "kem", "algorithmFamily": "ML-KEM"}),
		asset("RSA-2048", {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768"}),
		asset("not ML-KEM-768 yet", {"primitive": "kem"}),
	] {
		not tr02102_1.is_pq(a)
		"TR02102-1-CONFLICT" in ids(a)
		every f in run(a) {
			f.severity != "info"
		}
	}
}

test_b1_contradiction_keeps_classical_findings if {
	"TR02102-1-CLASSIC-KA" in ids(asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ECDH"}))
	"TR02102-1-CLASSIC-SIG" in ids(asset("ML-DSA-65", {"primitive": "signature", "algorithmFamily": "EdDSA"}))
	"TR02102-1-RSA-KEYLEN" in ids(asset("RSA-2048", {"primitive": "kem", "algorithmFamily": "ML-KEM"}))
	"TR02102-1-EC-KEYLEN" in ids(asset("ML-KEM-768", {"primitive": "kem", "ellipticCurve": "nist/P-192"}))
}

test_b1_consistent_hybrids_stay_hybrid if {
	every a in [
		asset("X25519MLKEM768", {"primitive": "key-agree", "algorithmFamily": "ECDH"}),
		asset("X25519MLKEM768", {"primitive": "kem", "algorithmFamily": "ML-KEM", "ellipticCurve": "other/Curve25519"}),
		asset("SecP256r1MLKEM768", {"primitive": "kem", "ellipticCurve": "nist/P-256"}),
		asset("mlkem768x25519-sha256", {"primitive": "kem"}),
		asset("mlkem768nistp256-sha256", {"primitive": "kem"}),
	] {
		ids(a) == {"TR02102-1-HYBRID", "TR02102-1-MLKEM"}
	}
}

# The weaker of two contradicting sizes counts.
test_b1_weaker_parameter_wins if {
	conflict := "TR02102-1-CONFLICT"
	ids(pq("ML-KEM-512", "ML-KEM", "768")) == {conflict, "TR02102-1-MLKEM-PARAM"}
	ids(pq("ML-KEM-768", "ML-KEM", "512")) == {conflict, "TR02102-1-MLKEM-PARAM"}
	ids(pq("ML-DSA-65", "ML-DSA", "44")) == {conflict, "TR02102-1-MLDSA-PARAM"}
	ids(pq("SLH-DSA-SHA2-192s", "SLH-DSA", "SHA2-128s")) == {conflict, "TR02102-1-SLHDSA-PARAM"}
	{conflict, "TR02102-1-RSA-KEYLEN"} - ids(asset("RSA-1024", {"primitive": "pke", "parameterSetIdentifier": "4096"})) == set()
	{conflict, "TR02102-1-RSA-KEYLEN"} - ids(sized("RSA-1024", {"primitive": "pke"}, 4096)) == set()
	{conflict, "TR02102-1-EC-KEYLEN"} - ids(asset("ECDH-P-192", {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "nist/P-256"})) == set()
	{conflict, "TR02102-1-EC-KEYLEN"} - ids(asset("ECDH-P-256", {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "nist/P-192"})) == set()
}

test_b1_contradicting_symmetric_fields if {
	every a in [
		asset("SHA-256", {"primitive": "hash", "algorithmFamily": "MD5"}),
		asset("MD5", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "256"}),
		asset("SHA-256", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "224"}),
		asset("AES-128-GCM", {"primitive": "ae", "algorithmFamily": "AES", "mode": "ecb"}),
		asset("AES-128-ECB", {"primitive": "ae", "algorithmFamily": "AES", "mode": "gcm"}),
		asset("AES-128-CFB", {"primitive": "ae", "algorithmFamily": "AES", "mode": "gcm"}),
		asset("AES-128-GCM", {"primitive": "ae", "algorithmFamily": "AES", "mode": "other"}),
		asset("RC4", {"primitive": "ae", "algorithmFamily": "AES", "mode": "gcm"}),
		asset("RSA-2048", {"primitive": "pke", "algorithmFamily": "AES", "mode": "gcm"}),
	] {
		"TR02102-1-CONFLICT" in ids(a)
		every f in run(a) {
			f.severity != "info"
		}
	}
	"TR02102-1-ECB" in ids(asset("AES-128-ECB", {"primitive": "ae", "algorithmFamily": "AES", "mode": "gcm"}))
	"TR02102-1-MODE" in ids(asset("AES-128-CFB", {"primitive": "ae", "algorithmFamily": "AES", "mode": "gcm"}))
}

test_b1_no_conflict_for_scanner_names if {
	every a in [sha256, x25519, ecdh_p256, ecdsa_p256, ed25519, rsa2048, rsa_pss_2048, rs256, mlkem768, aes_gcm, hmac("HMAC-SHA-256"), asset("SHA-512/256", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "256"}), asset("AES-256-CFB8", {"primitive": "block-cipher", "algorithmFamily": "AES", "parameterSetIdentifier": "256", "mode": "cfb"})] {
		not "TR02102-1-CONFLICT" in ids(a)
	}
}

# ---------------------------------------------------------------------------
# B2: curve from the name, weak binary curves, unknown curves
# ---------------------------------------------------------------------------

scanner_ec(name, primitive, family) := asset(name, {"primitive": primitive, "algorithmFamily": family, "nistQuantumSecurityLevel": 0})

test_b2_short_curve_in_name if {
	every c in ["secp160k1", "secp192k1", "sect163k1", "brainpoolP192r1", "P-224", "P-192", "B-163", "K-233", "c2pnb163v1", "prime239v1"] {
		has(scanner_ec(sprintf("ECDH-%s", [c]), "key-agree", "ECDH"), "EC-KEYLEN")
		has(scanner_ec(sprintf("ECDSA-%s", [c]), "signature", "ECDSA"), "EC-KEYLEN")
	}
}

test_b2_short_curve_in_field if {
	every c in ["secg/sect163k1", "nist/B-163", "nist/K-163", "x962/c2pnb163v1", "x963/ansit193r1", "x962/prime239v3"] {
		has(asset("ECDSA", {"primitive": "signature", "algorithmFamily": "ECDSA", "ellipticCurve": c}), "EC-KEYLEN")
	}
}

test_b2_unknown_curve if {
	every n in ["ECDH", "ECDH-Oakley-EC2N-3", "ECDH-wap-wsg-idm-ecid-wtls4"] {
		a := scanner_ec(n, "key-agree", "ECDH")
		sevs(a, "TR02102-1-EC-CURVE-UNKNOWN") == {"medium"}
	}
	has(asset("ECDSA", {"primitive": "signature", "ellipticCurve": "mnt/mnt4"}), "EC-CURVE-UNKNOWN")
	every a in [ecdh_p256, ecdh_bp, ecdsa_p256, x25519, ed25519, asset("EdDSA", {"primitive": "signature", "algorithmFamily": "EdDSA"}), rsa3072] {
		not has(a, "EC-CURVE-UNKNOWN")
	}
}

# ---------------------------------------------------------------------------
# B3: mode
# ---------------------------------------------------------------------------

test_b3_mode_from_other_name_forms if {
	has(asset("AES/ECB/PKCS5Padding", {"primitive": "block-cipher", "algorithmFamily": "AES"}), "ECB")
	every a in [
		asset("AES-XTS", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "other"}),
		asset("AES-CFB", {"primitive": "block-cipher", "algorithmFamily": "AES"}),
		asset("AES256-CFB", {"primitive": "block-cipher", "algorithmFamily": "AES"}),
		asset("AES-256", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "other"}),
		asset("AES-128-FOO", {"primitive": "block-cipher", "algorithmFamily": "AES"}),
	] {
		ids(a) == {"TR02102-1-MODE"}
	}
	every n in ["AES/CBC/PKCS5Padding", "AES_256_GCM", "AES-GCM", "id-aes128-GCM"] {
		ids(asset(n, {"primitive": "block-cipher"})) == {"TR02102-1-AES"}
	}
}

test_b3_mode_unknown if {
	every a in [plain("AES", "block-cipher"), plain("AES-256", "block-cipher"), asset("AES-256", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "unknown"})] {
		ids(a) == {"TR02102-1-MODE-UNKNOWN"}
	}
}

# ---------------------------------------------------------------------------
# B4: cipher + HMAC composites (OpenSSL / scanner names)
# ---------------------------------------------------------------------------

composite(name) := asset(name, {"primitive": "block-cipher", "algorithmFamily": "AES", "parameterSetIdentifier": "128", "mode": "other"})

test_b4_composites if {
	ids(composite("AES-128-CBC-HMAC-SHA256")) == {"TR02102-1-AES", "TR02102-1-MAC"}
	ids(composite("AES-128-CBC-HMAC-SHA1")) == {"TR02102-1-AES", "TR02102-1-SHA1-HMAC"}
	ids(composite("AES-128-ECB-HMAC-SHA256")) == {"TR02102-1-ECB", "TR02102-1-MAC"}
}

# ---------------------------------------------------------------------------
# B5: block ciphers and hash functions the TR speaks against
# ---------------------------------------------------------------------------

test_b5_block_ciphers if {
	every n in ["bf-cbc", "rc2-cbc", "idea-cbc", "cast5-cbc"] {
		a := plain(n, "unknown")
		ids(a) == {"TR02102-1-BLOCK-CIPHER"}
		sevs(a, "TR02102-1-BLOCK-CIPHER") == {"high"}
	}
	every n in ["camellia-256-cbc", "aria-128-gcm", "seed-cbc", "sm4-cbc"] {
		sevs(plain(n, "unknown"), "TR02102-1-BLOCK-CIPHER") == {"medium"}
	}
}

test_b5_hashes if {
	sevs(fam("MD4", "hash", "MD4"), "TR02102-1-HASH-UNLISTED") == {"critical"}
	ids(fam("RIPEMD-160", "hash", "RIPEMD")) == {"TR02102-1-HASH-LEN"}
	ids(plain("whirlpool", "hash")) == {"TR02102-1-HASH-UNLISTED"}
	ids(fam("BLAKE2b-512", "hash", "BLAKE2")) == {"TR02102-1-HASH-UNLISTED"}
}

test_b5_not_covered_message if {
	not contains(only(plain("ACME-1", "other"), "TR02102-1-NOT-COVERED").message, "only states")
}

# ---------------------------------------------------------------------------
# B6, B9, B13: what the messages must say
# ---------------------------------------------------------------------------

test_b6_dsa_message_names_both_places if {
	m := only(plain("DSA-3072", "signature"), "TR02102-1-DSA").message
	every s in [
		"only recommended until 2029", "Remark 5.5, p. 53", "Table 5.3, p. 51", "Table 1.1, p. 18",
		"discontinuation of DSA recommendation from 2029", "version history 2024-01, p. 2",
		"pqtrail applies the first reading, the end of 2029",
		"BSI TR-02102-2", "Section 3.1.1, p. 6", "document history 2024-01, p. 2",
	] {
		contains(m, s)
	}
}

test_b9_subgroup if {
	contains(only(plain("DH-3072", "key-agree"), "TR02102-1-SUBGROUP-UNKNOWN").message, "2^250")
	contains(only(plain("DSA-3072", "signature"), "TR02102-1-SUBGROUP-UNKNOWN").message, "German edition")
	not has(rsa3072, "SUBGROUP-UNKNOWN")
}

test_b13_rsa_use_unknown if {
	m := only(rsa3072, "TR02102-1-CLASSIC-KA").message
	contains(m, "could not be determined")
	contains(m, "2035")
	count([f | some f in run(rsa3072); f.rule_id == "TR02102-1-CLASSIC-KA"]) == 1

	# known use: the plain message
	every a in [rsa_oaep, x25519, asset("RSA1_5", {"primitive": "pke"}), asset("RSA-2048", {"primitive": "pke", "algorithmFamily": "RSAES-OAEP", "padding": "oaep"})] {
		not contains(only(a, "TR02102-1-CLASSIC-KA").message, "could not be determined")
	}
}

# ---------------------------------------------------------------------------
# B7: CMAC / GMAC cipher
# ---------------------------------------------------------------------------

test_b7_mac_cipher if {
	ids(plain("CMAC-3DES", "mac")) == {"TR02102-1-DES", "TR02102-1-MAC-CIPHER"}
	ids(fam("CMAC-Blowfish", "mac", "CMAC")) == {"TR02102-1-BLOCK-CIPHER", "TR02102-1-MAC-CIPHER"}
	ids(fam("DES-CMAC", "mac", "CMAC")) == {"TR02102-1-DES", "TR02102-1-MAC-CIPHER"}
	ids(fam("CMAC", "mac", "CMAC")) == {"TR02102-1-MAC-CIPHER-UNKNOWN"}
	ids(plain("GMAC", "mac")) == {"TR02102-1-MAC-CIPHER-UNKNOWN"}
	ids(fam("CMAC-AES-128", "mac", "CMAC")) == {"TR02102-1-MAC"}
}

# ---------------------------------------------------------------------------
# B10 / B11: nothing is passed silently, at any depth
# ---------------------------------------------------------------------------

test_b10_unknown_assets_reported if {
	every a in [
		plain("RS256", "other"),
		asset("example.org", {}),
		object.union(plain("AES-128-GCM", "ae"), {"cryptoProperties": {"assetType": "certificate"}}),
		object.union(plain("TLSv1.0", "other"), {"cryptoProperties": {"assetType": "protocol"}}),
	] {
		ids(a) == {"TR02102-1-NOT-COVERED"}
	}
}

ids_of_bom(bom) := {[f.asset_ref, f.rule_id] | some f in fs} if {
	fs := tr02102_1.findings with input as {"bom": bom, "evaluation_date": default_date}
}

test_b11_nested_components if {
	md5 := object.union(plain("MD5", "hash"), {"bom-ref": "deep"})
	want := {["deep", "TR02102-1-MD5"]}
	ids_of_bom({"components": [{"type": "library", "name": "l", "components": [md5]}]}) == want
	ids_of_bom({"components": [{"type": "library", "name": "l", "components": [{"type": "library", "name": "m", "components": [md5]}]}]}) == want
	ids_of_bom({"components": [object.union(plain("DRG.3", "drbg"), {"bom-ref": "outer", "components": [md5]})]}) == want | {["outer", "TR02102-1-RNG"]}
	ids_of_bom({"metadata": {"component": {"type": "application", "name": "app", "components": [md5]}}}) == want

	# a pedigree describes other components
	ids_of_bom({"components": [{"type": "library", "name": "l", "pedigree": {"ancestors": [md5]}}]}) == set()
}

# ---------------------------------------------------------------------------
# B14-B17, B19
# ---------------------------------------------------------------------------

test_b14_wording if {
	not contains(only(plain("RC4", "stream-cipher"), "TR02102-1-RC4").message, "must")
	not contains(only(plain("RSA", "pke"), "TR02102-1-KEYLEN-UNKNOWN").message, "requires")
	not contains(only(plain("MD5", "hash"), "TR02102-1-MD5").message, "required")
}

test_b15_hybrid_message if {
	contains(only(plain("X25519MLKEM768", "kem"), "TR02102-1-HYBRID").message, "as recommended")
	every n in ["X25519MLKEM512", "X25519-HQC-256", "X25519-mceliece348864", "X25519Kyber768Draft00"] {
		not contains(only(plain(n, "kem"), "TR02102-1-HYBRID").message, "as recommended")
	}
	has(plain("X25519Kyber768Draft00", "kem"), "NOT-COVERED")
}

test_b16_name_forms if {
	ids(plain("AES-GCM-256", "ae")) == {"TR02102-1-AES"}
	ids(plain("AES-128-GCM-SHA256", "ae")) == {"TR02102-1-AES"}
	ids(hmac("HS256")) == {"TR02102-1-MAC"}
	ids(plain("HMAC-DRBG-SHA-256", "drbg")) == {"TR02102-1-RNG-UNSPECIFIED"}
	not has(asset("ECDH", {"primitive": "key-agree", "ellipticCurve": "brainpoolP256r1"}), "EC-PARAMS")
	ids(rng("CSPRNG", [{"name": "pqtrail:rngClass", "value": "drg.3"}])) == {"TR02102-1-RNG"}
}

test_b17_hmac_truncation if {
	ids(hmac("HMAC-SHA-512-128")) == {"TR02102-1-HMAC-TRUNCATION"}
	ids(hmac("HMAC-SHA-256-128")) == {"TR02102-1-MAC"}
}

test_b19_ntg1_message if {
	contains(only(plain("NTG.1", "drbg"), "TR02102-1-RNG").message, "expert")
}

# The scanner copies unknown curve names from the scanned source: a
# post-quantum token there is no hybrid (TestMoscaAgrees compares with
# internal/mosca).
test_curve_name_is_no_pq_marker if {
	every row in [["ECDH", "key-agree", "CLASSIC-KA"], ["ECDSA", "signature", "CLASSIC-SIG"]] {
		every curve in ["hqc-ntru", "ML-DSA-65", "mlkem768", "x25519-mlkem768", "falcon512"] {
			a := fam(sprintf("%s-%s", [row[0], curve]), row[1], row[0])
			has(a, row[2])
			not has(a, "HYBRID")
			every f in run(a) {
				f.severity != "info"
			}
		}
	}
}
