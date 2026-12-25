package pqtrail.tr02102_1_test

import data.pqtrail.tr02102_1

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

run_at(a, date) := fs if {
	fs := tr02102_1.findings with input as {"bom": {"components": [a]}, "evaluation_date": date}
}

run(a) := run_at(a, default_date)

ids(a) := {f.rule_id | some f in run(a)}

ids_vh(a) := {f.rule_id | some f in fs} if {
	fs := tr02102_1.findings with input as {
		"bom": {"components": [a]},
		"evaluation_date": default_date,
		"protection_need": "very-high",
	}
}

only(a, rule_id) := [f | some f in run(a); f.rule_id == rule_id][0]

only_at(a, rule_id, date) := [f | some f in run_at(a, date); f.rule_id == rule_id][0]

sha256 := asset("SHA-256", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "256"})

x25519 := asset("X25519", {"primitive": "key-agree", "ellipticCurve": "other/Curve25519", "nistQuantumSecurityLevel": 0})

ecdh_p256 := asset("ECDH-P-256", {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "nist/P-256"})

ecdh_bp := asset("ECDH-brainpoolP256r1", {"primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "brainpool/brainpoolP256r1"})

ecdsa_p256 := asset("ECDSA-P-256", {"primitive": "signature", "algorithmFamily": "ECDSA", "ellipticCurve": "nist/P-256"})

ed25519 := asset("Ed25519", {"primitive": "signature", "algorithmFamily": "EdDSA", "ellipticCurve": "other/Ed25519"})

rsa2048 := asset_props("RSA-2048", {"primitive": "pke", "parameterSetIdentifier": "2048"}, [{"name": "pqtrail:keySize", "value": "2048"}])

rsa3072 := asset_props("RSA-3072", {"primitive": "pke", "parameterSetIdentifier": "3072"}, [{"name": "pqtrail:keySize", "value": "3072"}])

rsa_pss_2048 := asset("RSA-PSS-2048", {"primitive": "signature", "algorithmFamily": "RSASSA-PSS", "parameterSetIdentifier": "2048"})

rsa_pss_4096 := asset("RSA-PSS-4096", {"primitive": "signature", "algorithmFamily": "RSASSA-PSS", "parameterSetIdentifier": "4096"})

rs256 := asset("RSASSA-PKCS1-SHA-256", {"primitive": "signature", "algorithmFamily": "RSASSA-PKCS1"})

mlkem768 := asset("ML-KEM-768", {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "768", "nistQuantumSecurityLevel": 3})

aes_gcm := asset("AES-256-GCM", {"primitive": "ae", "algorithmFamily": "AES", "parameterSetIdentifier": "256", "mode": "gcm"})

# ---------------------------------------------------------------------------
# Output shape and determinism-relevant fields
# ---------------------------------------------------------------------------

test_finding_shape if {
	f := only(sha256, "TR02102-1-HASH")
	f.severity == "info"
	f.deadline == ""
	f.asset_ref == "crypto:test"
	f.source == {"document": "BSI TR-02102-1", "version": "2026-01", "section": "4 (Table 4.1)", "page": "47"}
	f.locations == [{"location": "src/a.ts", "line": 3}]
}

test_non_crypto_components_ignored if {
	fs := tr02102_1.findings with input as {
		"bom": {"components": [{"type": "file", "bom-ref": "file:src/a.ts", "name": "src/a.ts"}]},
		"evaluation_date": default_date,
	}
	count(fs) == 0
}

# ---------------------------------------------------------------------------
# UNRESOLVED / NOT-COVERED
# ---------------------------------------------------------------------------

test_unresolved_positive if {
	a := {
		"type": "cryptographic-asset", "bom-ref": "crypto:u", "name": "UNRESOLVED",
		"cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}},
		"properties": [{"name": "pqtrail:resolution", "value": "unresolved"}, {"name": "pqtrail:api", "value": "node:crypto.createHash"}],
	}
	ids(a) == {"TR02102-1-UNRESOLVED"}
	only(a, "TR02102-1-UNRESOLVED").severity == "medium"
}

test_unresolved_negative if {
	not "TR02102-1-UNRESOLVED" in ids(sha256)
}

test_not_covered_positive if {
	a := asset("SipHash-2-4", {"primitive": "mac", "algorithmFamily": "SipHash"})
	ids(a) == {"TR02102-1-NOT-COVERED"}
}

test_not_covered_negative if {
	not "TR02102-1-NOT-COVERED" in ids(sha256)
	not "TR02102-1-NOT-COVERED" in ids(x25519)
}

# ---------------------------------------------------------------------------
# Classical key agreement (2031 / very-high 2030)
# ---------------------------------------------------------------------------

test_classic_ka_positive if {
	f := only(x25519, "TR02102-1-CLASSIC-KA")
	f.deadline == "2031-12-31"
	f.severity == "medium"
	"TR02102-1-CLASSIC-KA" in ids(ecdh_p256)
	"TR02102-1-CLASSIC-KA" in ids(rsa3072)
	"TR02102-1-CLASSIC-KA" in ids(asset("DH-3072", {"primitive": "key-agree", "algorithmFamily": "FFDH", "parameterSetIdentifier": "3072"}))
	"TR02102-1-CLASSIC-KA" in ids(asset("RSAES-OAEP-SHA-256", {"primitive": "pke", "algorithmFamily": "RSAES-OAEP"}))
}

test_classic_ka_negative if {
	not "TR02102-1-CLASSIC-KA" in ids(mlkem768)
	not "TR02102-1-CLASSIC-KA" in ids(ecdsa_p256)
	not "TR02102-1-CLASSIC-KA" in ids(aes_gcm)

	# hybrid X25519 + ML-KEM-768 is not "sole use" of a classical mechanism
	not "TR02102-1-CLASSIC-KA" in ids(asset("X25519MLKEM768", {"primitive": "kem"}))
}

test_classic_ka_escalates_after_deadline if {
	only_at(x25519, "TR02102-1-CLASSIC-KA", "2031-12-31").severity == "medium"
	f := only_at(x25519, "TR02102-1-CLASSIC-KA", "2032-01-01")
	f.severity == "critical"
	contains(f.message, "has passed")
}

test_classic_ka_very_high_positive if {
	"TR02102-1-CLASSIC-KA-VH" in ids_vh(x25519)
	f := [f | some f in tr02102_1.findings with input as {"bom": {"components": [x25519]}, "evaluation_date": "2031-01-01", "protection_need": "very-high"}; f.rule_id == "TR02102-1-CLASSIC-KA-VH"][0]
	f.deadline == "2030-12-31"
	f.severity == "critical"
}

test_classic_ka_very_high_negative if {
	not "TR02102-1-CLASSIC-KA-VH" in ids(x25519)
	not "TR02102-1-CLASSIC-KA-VH" in ids_vh(mlkem768)
}

# ---------------------------------------------------------------------------
# Classical signatures (2035) and DSA (2029)
# ---------------------------------------------------------------------------

test_classic_sig_positive if {
	f := only(ecdsa_p256, "TR02102-1-CLASSIC-SIG")
	f.deadline == "2035-12-31"
	f.severity == "low"
	"TR02102-1-CLASSIC-SIG" in ids(ed25519)
	"TR02102-1-CLASSIC-SIG" in ids(rsa_pss_4096)
	"TR02102-1-CLASSIC-SIG" in ids(rs256)
}

test_classic_sig_negative if {
	not "TR02102-1-CLASSIC-SIG" in ids(x25519)
	not "TR02102-1-CLASSIC-SIG" in ids(rsa3072)
	not "TR02102-1-CLASSIC-SIG" in ids(asset("ML-DSA-65", {"primitive": "signature", "algorithmFamily": "ML-DSA", "parameterSetIdentifier": "65"}))
}

test_classic_sig_escalates_after_deadline if {
	only_at(ecdsa_p256, "TR02102-1-CLASSIC-SIG", "2036-01-01").severity == "critical"
}

test_dsa_positive if {
	f := only(asset("DSA-3072", {"primitive": "signature", "algorithmFamily": "DSA"}), "TR02102-1-DSA")
	f.deadline == "2029-12-31"
	f.severity == "medium"
}

# Version 2026-01 of this policy was critical throughout 2029.
test_dsa_not_escalated_during_2029 if {
	a := asset("DSA-3072", {"primitive": "signature", "algorithmFamily": "DSA"})
	only_at(a, "TR02102-1-DSA", "2029-01-01").severity == "medium"
	only_at(a, "TR02102-1-DSA", "2029-12-31").severity == "medium"
	only_at(a, "TR02102-1-DSA", "2030-01-01").severity == "critical"
}

test_dsa_negative if {
	not "TR02102-1-DSA" in ids(ecdsa_p256)
}

# ---------------------------------------------------------------------------
# Key lengths
# ---------------------------------------------------------------------------

test_rsa_keylen_positive if {
	f := only(rsa2048, "TR02102-1-RSA-KEYLEN")
	f.severity == "high"
	f.deadline == ""
	f.source.section == "2.3.2"
	only(rsa_pss_2048, "TR02102-1-RSA-KEYLEN").source.section == "5.3.1"
}

test_rsa_keylen_from_name_only if {
	"TR02102-1-RSA-KEYLEN" in ids(asset("RSA-1024", {"primitive": "pke"}))
}

test_rsa_keylen_negative if {
	not "TR02102-1-RSA-KEYLEN" in ids(rsa3072)
	not "TR02102-1-RSA-KEYLEN" in ids(rsa_pss_4096)

	# unknown key size (hash length must not be mistaken for the modulus)
	not "TR02102-1-RSA-KEYLEN" in ids(asset("RSASSA-PKCS1-SHA-256", {"primitive": "signature", "algorithmFamily": "RSASSA-PKCS1", "parameterSetIdentifier": "256"}))
}

test_dh_keylen_positive if {
	"TR02102-1-DH-KEYLEN" in ids(asset("DH-2048", {"primitive": "key-agree", "algorithmFamily": "FFDH", "parameterSetIdentifier": "2048"}))
}

test_dh_keylen_negative if {
	not "TR02102-1-DH-KEYLEN" in ids(asset("DH-4096", {"primitive": "key-agree", "algorithmFamily": "FFDH", "parameterSetIdentifier": "4096"}))
}

test_ec_keylen_positive if {
	"TR02102-1-EC-KEYLEN" in ids(asset("ECDSA-P-224", {"primitive": "signature", "algorithmFamily": "ECDSA", "ellipticCurve": "nist/P-224"}))
}

test_ec_keylen_negative if {
	not "TR02102-1-EC-KEYLEN" in ids(ecdsa_p256)
	not "TR02102-1-EC-KEYLEN" in ids(x25519)
}

test_ec_params_positive if {
	f := only(ecdh_p256, "TR02102-1-EC-PARAMS")
	f.severity == "low"
	"TR02102-1-EC-PARAMS" in ids(x25519)
	"TR02102-1-EC-PARAMS" in ids(asset("ECDSA-P-384", {"primitive": "signature", "algorithmFamily": "ECDSA"}))
}

test_ec_params_negative if {
	not "TR02102-1-EC-PARAMS" in ids(ecdh_bp)
	not "TR02102-1-EC-PARAMS" in ids(rsa3072)
}

test_eddsa_not_listed_positive if {
	"TR02102-1-EDDSA-NOT-LISTED" in ids(ed25519)
}

test_eddsa_not_listed_negative if {
	not "TR02102-1-EDDSA-NOT-LISTED" in ids(ecdsa_p256)
}

test_pkcs1v15_positive if {
	"TR02102-1-RSA-PKCS1V15" in ids(rs256)
	"TR02102-1-RSA-PKCS1V15" in ids(asset("RSA-2048", {"primitive": "pke", "padding": "pkcs1v15"}))
}

test_pkcs1v15_negative if {
	not "TR02102-1-RSA-PKCS1V15" in ids(rsa_pss_4096)
	not "TR02102-1-RSA-PKCS1V15" in ids(rsa3072)
}

# ---------------------------------------------------------------------------
# Hash functions
# ---------------------------------------------------------------------------

test_md5_positive if {
	f := only(asset("MD5", {"primitive": "hash", "algorithmFamily": "MD5"}), "TR02102-1-MD5")
	f.severity == "critical"
	f.deadline == ""
}

test_md5_negative if {
	not "TR02102-1-MD5" in ids(sha256)
}

test_sha1_positive if {
	only(asset("SHA-1", {"primitive": "hash", "algorithmFamily": "SHA-1"}), "TR02102-1-SHA1").severity == "critical"
	"TR02102-1-SHA1" in ids(asset("RSASSA-PKCS1-SHA-1", {"primitive": "signature", "algorithmFamily": "RSASSA-PKCS1"}))
	"TR02102-1-SHA1" in ids(asset("ECDSA-SHA1", {"primitive": "signature", "algorithmFamily": "ECDSA"}))
}

test_sha1_negative if {
	not "TR02102-1-SHA1" in ids(sha256)
	not "TR02102-1-SHA1" in ids(asset("SHA-1024-fake", {"primitive": "hash"}))
	not "TR02102-1-SHA1" in ids(asset("HMAC-SHA-1", {"primitive": "mac", "algorithmFamily": "HMAC"}))
}

test_sha1_hmac_positive if {
	only(asset("HMAC-SHA-1", {"primitive": "mac", "algorithmFamily": "HMAC"}), "TR02102-1-SHA1-HMAC").severity == "medium"
}

test_sha1_hmac_negative if {
	not "TR02102-1-SHA1-HMAC" in ids(asset("HMAC-SHA-256", {"primitive": "mac", "algorithmFamily": "HMAC"}))
}

test_hash_len_positive if {
	"TR02102-1-HASH-LEN" in ids(asset("SHA-224", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "224"}))
}

test_hash_len_negative if {
	not "TR02102-1-HASH-LEN" in ids(sha256)
}

test_hash_ok_positive if {
	"TR02102-1-HASH" in ids(sha256)
	"TR02102-1-HASH" in ids(asset("SHA-384", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "384"}))
	"TR02102-1-HASH" in ids(asset("SHA-512", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "512"}))
	"TR02102-1-HASH" in ids(asset("SHA3-256", {"primitive": "hash", "algorithmFamily": "SHA-3", "parameterSetIdentifier": "256"}))
	"TR02102-1-HASH" in ids(asset("SHA3-512", {"primitive": "hash", "algorithmFamily": "SHA-3", "parameterSetIdentifier": "512"}))
}

test_hash_ok_negative if {
	not "TR02102-1-HASH" in ids(asset("MD5", {"primitive": "hash", "algorithmFamily": "MD5"}))
	not "TR02102-1-HASH" in ids(asset("SHA-224", {"primitive": "hash", "algorithmFamily": "SHA-2", "parameterSetIdentifier": "224"}))
}

test_mac_positive if {
	"TR02102-1-MAC" in ids(asset("HMAC-SHA-256", {"primitive": "mac", "algorithmFamily": "HMAC"}))
}

test_mac_negative if {
	not "TR02102-1-MAC" in ids(asset("HMAC-SHA-1", {"primitive": "mac", "algorithmFamily": "HMAC"}))
	not "TR02102-1-MAC" in ids(asset("HMAC-MD5", {"primitive": "mac", "algorithmFamily": "HMAC"}))
}

# ---------------------------------------------------------------------------
# Symmetric ciphers
# ---------------------------------------------------------------------------

test_des_positive if {
	only(asset("DES-EDE3-CBC", {"primitive": "block-cipher", "algorithmFamily": "3DES", "mode": "cbc"}), "TR02102-1-DES").severity == "high"
}

test_des_negative if {
	not "TR02102-1-DES" in ids(aes_gcm)
}

test_rc4_positive if {
	only(asset("RC4", {"primitive": "stream-cipher", "algorithmFamily": "RC4"}), "TR02102-1-RC4").severity == "critical"
}

test_rc4_negative if {
	not "TR02102-1-RC4" in ids(aes_gcm)
	not "TR02102-1-RC4" in ids(asset("ChaCha20-Poly1305", {"primitive": "ae", "algorithmFamily": "ChaCha20"}))
}

test_stream_positive if {
	"TR02102-1-STREAM" in ids(asset("ChaCha20-Poly1305", {"primitive": "ae", "algorithmFamily": "ChaCha20"}))
}

test_stream_negative if {
	not "TR02102-1-STREAM" in ids(asset("RC4", {"primitive": "stream-cipher", "algorithmFamily": "RC4"}))
}

test_ecb_positive if {
	a := asset("AES-128-ECB", {"primitive": "block-cipher", "algorithmFamily": "AES", "parameterSetIdentifier": "128", "mode": "ecb"})
	only(a, "TR02102-1-ECB").severity == "critical"
	not "TR02102-1-AES" in ids(a)

	# mode only in the name
	"TR02102-1-ECB" in ids(asset("AES-256-ECB", {"primitive": "block-cipher"}))
}

test_ecb_negative if {
	not "TR02102-1-ECB" in ids(aes_gcm)
}

test_mode_positive if {
	"TR02102-1-MODE" in ids(asset("AES-128-CFB", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "cfb"}))
}

test_mode_negative if {
	not "TR02102-1-MODE" in ids(aes_gcm)
	not "TR02102-1-MODE" in ids(asset("AES-128-GCM-SIV", {"primitive": "ae", "algorithmFamily": "AES"}))
}

test_static_iv_positive if {
	a := asset_props("AES-256-CBC", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "cbc"}, [{"name": "pqtrail:staticIV", "value": "true"}])
	only(a, "TR02102-1-STATIC-IV").severity == "critical"
	not "TR02102-1-AES" in ids(a)
}

test_static_iv_negative if {
	not "TR02102-1-STATIC-IV" in ids(aes_gcm)
	a := asset_props("AES-256-CBC", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "cbc"}, [{"name": "pqtrail:staticIV", "value": "false"}])
	not "TR02102-1-STATIC-IV" in ids(a)
}

test_aes_positive if {
	ids(aes_gcm) == {"TR02102-1-AES"}
	"TR02102-1-AES" in ids(asset("AES-128-CBC", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "cbc"}))
	"TR02102-1-AES" in ids(asset("AES-192-CTR", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "ctr"}))
}

test_aes_negative if {
	not "TR02102-1-AES" in ids(asset("DES-EDE3-CBC", {"primitive": "block-cipher", "algorithmFamily": "3DES"}))
	not "TR02102-1-AES" in ids(asset("AES-128-CFB", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "cfb"}))
}

# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

test_hkdf_positive if {
	"TR02102-1-HKDF" in ids(asset("HKDF-SHA-256", {"primitive": "kdf", "algorithmFamily": "HKDF"}))
}

test_hkdf_negative if {
	not "TR02102-1-HKDF" in ids(asset("PBKDF2-HMAC-SHA-512", {"primitive": "kdf", "algorithmFamily": "PBKDF2"}))
}

test_pbkdf_positive if {
	"TR02102-1-PBKDF" in ids(asset("PBKDF2-HMAC-SHA-512", {"primitive": "kdf", "algorithmFamily": "PBKDF2"}))
	"TR02102-1-PBKDF" in ids(asset("scrypt", {"primitive": "kdf"}))
	"TR02102-1-PBKDF" in ids(asset("bcrypt", {"primitive": "kdf", "algorithmFamily": "bcrypt"}))
}

test_pbkdf_negative if {
	not "TR02102-1-PBKDF" in ids(asset("HKDF-SHA-256", {"primitive": "kdf", "algorithmFamily": "HKDF"}))

	# PBKDF2-HMAC-SHA-512 is a KDF, not a recommended MAC
	not "TR02102-1-MAC" in ids(asset("PBKDF2-HMAC-SHA-512", {"primitive": "kdf", "algorithmFamily": "PBKDF2"}))
}

test_argon2id_positive if {
	"TR02102-1-ARGON2ID" in ids(asset("Argon2id", {"primitive": "kdf"}))
}

test_argon2id_negative if {
	not "TR02102-1-ARGON2ID" in ids(asset("scrypt", {"primitive": "kdf"}))
}

# ---------------------------------------------------------------------------
# Quantum-safe mechanisms
# ---------------------------------------------------------------------------

test_mlkem_positive if {
	f := only(mlkem768, "TR02102-1-MLKEM")
	f.severity == "info"
	contains(f.message, "hybrid")
	ids(mlkem768) == {"TR02102-1-MLKEM"}
	"TR02102-1-MLKEM" in ids(asset("X25519MLKEM768", {"primitive": "kem"}))
}

test_mlkem_negative if {
	not "TR02102-1-MLKEM" in ids(x25519)
	not "TR02102-1-MLKEM" in ids(asset("ML-KEM-512", {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "512"}))
}

test_mlkem_param_positive if {
	"TR02102-1-MLKEM-PARAM" in ids(asset("ML-KEM-512", {"primitive": "kem", "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "512"}))
}

test_mlkem_param_negative if {
	not "TR02102-1-MLKEM-PARAM" in ids(mlkem768)
}

test_mldsa_positive if {
	f := only(asset("ML-DSA-65", {"primitive": "signature", "algorithmFamily": "ML-DSA", "parameterSetIdentifier": "65"}), "TR02102-1-MLDSA")
	f.severity == "info"
	contains(f.message, "hybrid")
}

test_mldsa_negative if {
	not "TR02102-1-MLDSA" in ids(ecdsa_p256)
	not "TR02102-1-MLDSA" in ids(asset("ML-DSA-44", {"primitive": "signature", "algorithmFamily": "ML-DSA"}))
}

test_mldsa_param_positive if {
	"TR02102-1-MLDSA-PARAM" in ids(asset("ML-DSA-44", {"primitive": "signature", "algorithmFamily": "ML-DSA"}))
}

test_mldsa_param_negative if {
	not "TR02102-1-MLDSA-PARAM" in ids(asset("ML-DSA-87", {"primitive": "signature", "algorithmFamily": "ML-DSA"}))
}

test_slhdsa_positive if {
	"TR02102-1-SLHDSA" in ids(asset("SLH-DSA-SHA2-192s", {"primitive": "signature", "algorithmFamily": "SLH-DSA"}))
}

test_slhdsa_negative if {
	not "TR02102-1-SLHDSA" in ids(asset("SLH-DSA-SHA2-128s", {"primitive": "signature", "algorithmFamily": "SLH-DSA"}))
}

test_slhdsa_param_positive if {
	"TR02102-1-SLHDSA-PARAM" in ids(asset("SLH-DSA-SHAKE-128f", {"primitive": "signature", "algorithmFamily": "SLH-DSA"}))
}

test_slhdsa_param_negative if {
	not "TR02102-1-SLHDSA-PARAM" in ids(asset("SLH-DSA-SHAKE-256f", {"primitive": "signature", "algorithmFamily": "SLH-DSA"}))
}

test_stateful_hbs_positive if {
	"TR02102-1-STATEFUL-HBS" in ids(asset("XMSS-SHA2_10_256", {"primitive": "signature", "algorithmFamily": "XMSS"}))
}

test_stateful_hbs_negative if {
	not "TR02102-1-STATEFUL-HBS" in ids(ecdsa_p256)
}

test_frodokem_positive if {
	"TR02102-1-FRODOKEM" in ids(asset("FrodoKEM-976-AES", {"primitive": "kem"}))
}

test_frodokem_negative if {
	not "TR02102-1-FRODOKEM" in ids(mlkem768)
}

test_mceliece_positive if {
	f := only(asset("Classic-McEliece-6688128", {"primitive": "kem"}), "TR02102-1-MCELIECE")
	f.severity == "medium"
	f.source == {"document": "BSI Hinweise Classic McEliece", "version": "2026-09-29", "section": "What does this mean for the use of Classic McEliece?", "page": "1"}
}

test_mceliece_negative if {
	not "TR02102-1-MCELIECE" in ids(mlkem768)
}

# ---------------------------------------------------------------------------
# Evaluation date handling
# ---------------------------------------------------------------------------

test_no_escalation_without_deadline if {
	only_at(asset("MD5", {"primitive": "hash", "algorithmFamily": "MD5"}), "TR02102-1-MD5", "2040-01-01").severity == "critical"
	only_at(sha256, "TR02102-1-HASH", "2040-01-01").severity == "info"
}

test_malformed_date_does_not_escalate if {
	only_at(x25519, "TR02102-1-CLASSIC-KA", "not-a-date").severity == "medium"
}

# --- review-F1 O5 / D6 ------------------------------------------------------

test_hmac_md5_positive if {
	a := asset("HMAC-MD5", {"primitive": "mac", "algorithmFamily": "HMAC"})
	"TR02102-1-HMAC-MD5" in ids(a)
	not "TR02102-1-MD5" in ids(a)
}

test_hmac_md5_negative if {
	a := asset("HMAC-SHA-256", {"primitive": "mac", "algorithmFamily": "HMAC"})
	not "TR02102-1-HMAC-MD5" in ids(a)
}

test_plain_md5_still_critical if {
	a := asset("MD5", {"primitive": "hash", "algorithmFamily": "MD5"})
	only(a, "TR02102-1-MD5").severity == "critical"
}

test_keylen_unknown_rsa_positive if {
	a := asset("RSA", {"primitive": "pke"})
	"TR02102-1-KEYLEN-UNKNOWN" in ids(a)
	not "TR02102-1-RSA-KEYLEN" in ids(a)
}

test_keylen_unknown_negative_with_size if {
	a := asset("RSA-4096", {"primitive": "pke", "parameterSetIdentifier": "4096"})
	not "TR02102-1-KEYLEN-UNKNOWN" in ids(a)
}

test_keylen_unknown_dh_positive if {
	a := asset("DH", {"primitive": "key-agree", "algorithmFamily": "FFDH"})
	"TR02102-1-KEYLEN-UNKNOWN" in ids(a)
}

test_dsa_keylen_positive if {
	a := asset("DSA-2048", {"primitive": "signature", "algorithmFamily": "DSA", "parameterSetIdentifier": "2048"})
	"TR02102-1-DSA-KEYLEN" in ids(a)
}

test_dsa_keylen_negative if {
	a := asset("DSA-3072", {"primitive": "signature", "algorithmFamily": "DSA", "parameterSetIdentifier": "3072"})
	not "TR02102-1-DSA-KEYLEN" in ids(a)
	not "TR02102-1-KEYLEN-UNKNOWN" in ids(a)
}
