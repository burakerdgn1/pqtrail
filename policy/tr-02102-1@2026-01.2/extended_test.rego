# Tests for the F2-1 extension (docs/plan/F2.md). Shares the helpers of
# rules_test.rego.
package pqtrail.tr02102_1_test

import data.pqtrail.tr02102_1

# ---------------------------------------------------------------------------
# D7: every document cited by a finding is declared in data.json
# ---------------------------------------------------------------------------

# "opa test <this directory>" mounts data.json at the root.
metadata := data.pqtrail.policy

declared_sources := {[s.document, s.version] | some s in metadata.sources}

test_metadata_declares_sources if {
	metadata.name == "tr-02102-1"
	metadata.version == "2026-01.2"
	declared_sources == {
		["BSI TR-02102-1", "2026-01"],
		["BSI TR-02102-2", "2026-01"],
		["BSI Hinweise Classic McEliece", "2026-09-29"],
		["pqtrail policy tr-02102-1", "2026-01.2"],
	}
}

test_cited_sources_are_declared if {
	samples := [
		sha256,
		asset("Classic-McEliece-6688128", {"primitive": "kem"}),
		asset_props("UNRESOLVED", {"primitive": "hash"}, []),
	]
	cited := {[f.source.document, f.source.version] | some a in samples; some f in run(a)}

	# TR-02102-2 supports the reading of the DSA date and is cited in that
	# message only.
	contains(only(plain("DSA-3072", "signature"), "TR02102-1-DSA").message, "BSI TR-02102-2 (version 2026-01)")
	cited | {["BSI TR-02102-2", "2026-01"]} == declared_sources
}

# ---------------------------------------------------------------------------
# input.context: criticality is copied, nothing else changes
# ---------------------------------------------------------------------------

run_ctx(a, ctx) := fs if {
	fs := tr02102_1.findings with input as {
		"bom": {"components": [a]},
		"evaluation_date": default_date,
		"context": ctx,
	}
}

test_context_criticality_copied if {
	fs := run_ctx(x25519, {"quantumThreatYear": 2030, "assets": {"crypto:test": {"criticality": "critical", "dataShelfLifeYears": 15}}})
	count(fs) > 0
	every f in fs {
		f.criticality == "critical"
	}
	{object.remove(f, ["criticality"]) | some f in fs} == run(x25519)
}

test_context_absent_has_no_criticality if {
	every f in run(x25519) {
		not "criticality" in object.keys(f)
	}
}

test_context_for_other_asset_ignored if {
	run_ctx(x25519, {"assets": {"crypto:other": {"criticality": "high"}}}) == run(x25519)
	run_ctx(x25519, {}) == run(x25519)
}

test_context_unknown_criticality_ignored if {
	run_ctx(x25519, {"assets": {"crypto:test": {"criticality": "urgent"}}}) == run(x25519)
}

# ---------------------------------------------------------------------------
# HMAC / HKDF hash functions (5.2 p. 49-50, B.1.1 p. 73, Table 4.1 p. 47)
# ---------------------------------------------------------------------------

hmac(name) := asset(name, {"primitive": "mac", "algorithmFamily": "HMAC"})

hkdf(name) := asset(name, {"primitive": "kdf", "algorithmFamily": "HKDF"})

sevs(a, rule_id) := {f.severity | some f in run(a); f.rule_id == rule_id}

test_hmac_hash_positive if {
	every n in ["HMAC-SHA-224", "HMAC-SHA-512/224", "HMAC-SHA3-224", "HMAC-RIPEMD-160"] {
		ids(hmac(n)) == {"TR02102-1-HMAC-HASH"}
	}
	only(hmac("HMAC-SHA-224"), "TR02102-1-HMAC-HASH").severity == "medium"
	ids(hkdf("HKDF-SHA-224")) == {"TR02102-1-HMAC-HASH"}
	"TR02102-1-HMAC-HASH" in ids(asset("PBKDF2-HMAC-SHA-224", {"primitive": "kdf", "algorithmFamily": "PBKDF2"}))
}

test_hmac_hash_negative if {
	every n in ["HMAC-SHA-256", "HMAC-SHA256", "HMAC-SHA-384", "HMAC-SHA-512", "HMAC-SHA-512/256", "HMAC-SHA3-256", "HMAC-SHA3-512"] {
		ids(hmac(n)) == {"TR02102-1-MAC"}
	}
	every n in ["HKDF-SHA-256", "HKDF-SHA-512", "HKDF-HMAC-SHA-256"] {
		ids(hkdf(n)) == {"TR02102-1-HKDF"}
	}

	# SHA-1 and MD5 have their own rules
	ids(hmac("HMAC-SHA-1")) == {"TR02102-1-SHA1-HMAC"}
	ids(hmac("HMAC-MD5")) == {"TR02102-1-HMAC-MD5"}
	not "TR02102-1-HMAC-HASH" in ids(sha256)
}

test_hmac_hash_unknown_positive if {
	ids(hmac("HMAC")) == {"TR02102-1-HMAC-HASH-UNKNOWN"}
	ids(hkdf("HKDF")) == {"TR02102-1-HMAC-HASH-UNKNOWN"}
	sevs(hmac("HMAC"), "TR02102-1-HMAC-HASH-UNKNOWN") == {"low"}
}

test_hmac_hash_unknown_negative if {
	not "TR02102-1-HMAC-HASH-UNKNOWN" in ids(hmac("HMAC-SHA-256"))
	not "TR02102-1-HMAC-HASH-UNKNOWN" in ids(hmac("HMAC-SHA-224"))
	not "TR02102-1-HMAC-HASH-UNKNOWN" in ids(sha256)
}

# HKDF uses the hash only inside HMAC, so SHA-1 and MD5 get the HMAC verdict.
test_hkdf_legacy_hash if {
	ids(hkdf("HKDF-SHA-1")) == {"TR02102-1-SHA1-HMAC"}
	ids(hkdf("HKDF-MD5")) == {"TR02102-1-HMAC-MD5"}
}

# ---------------------------------------------------------------------------
# Password-based key derivation (B.1.2 p. 74)
# ---------------------------------------------------------------------------

test_argon2_variant_positive if {
	every n in ["Argon2i", "Argon2d", "Argon2"] {
		ids(asset(n, {"primitive": "kdf"})) == {"TR02102-1-ARGON2-VARIANT"}
	}
	only(asset("Argon2i", {"primitive": "kdf"}), "TR02102-1-ARGON2-VARIANT").source.page == "74"
}

test_argon2_variant_negative if {
	ids(asset("Argon2id", {"primitive": "kdf"})) == {"TR02102-1-ARGON2ID"}
	not "TR02102-1-ARGON2-VARIANT" in ids(asset("scrypt", {"primitive": "kdf"}))
}

# ---------------------------------------------------------------------------
# MAC key and tag lengths (Table 5.2 p. 50)
# ---------------------------------------------------------------------------

mac(name, fam, props) := asset_props(name, {"primitive": "mac", "algorithmFamily": fam}, [{"name": k, "value": v} | some k, v in props])

test_mac_keylen_positive if {
	f := only(mac("HMAC-SHA-256", "HMAC", {"pqtrail:keySize": "120"}), "TR02102-1-MAC-KEYLEN")
	f.severity == "high"
	f.source.page == "50"
	every a in [
		mac("AES-CMAC", "CMAC", {"pqtrail:keySize": "64"}),
		mac("KMAC128", "KMAC", {"pqtrail:keySize": "127"}),
		mac("KMAC256", "KMAC", {"pqtrail:keySize": "255"}),
		mac("AES-GMAC", "AES", {"pqtrail:keySize": "112"}),
	] {
		"TR02102-1-MAC-KEYLEN" in ids(a)
		not "TR02102-1-MAC" in ids(a)
	}
}

test_mac_keylen_negative if {
	every a in [
		mac("HMAC-SHA-256", "HMAC", {"pqtrail:keySize": "128"}),
		mac("KMAC128", "KMAC", {"pqtrail:keySize": "128"}),
		mac("KMAC256", "KMAC", {"pqtrail:keySize": "256"}),
		hmac("HMAC-SHA-256"),
	] {
		ids(a) == {"TR02102-1-MAC"}
	}

	# a block cipher key is not a MAC key
	not "TR02102-1-MAC-KEYLEN" in ids(asset_props("RSA-64", {"primitive": "pke"}, [{"name": "pqtrail:keySize", "value": "64"}]))
}

test_mac_taglen_positive if {
	f := only(mac("HMAC-SHA-256", "HMAC", {"pqtrail:tagLength": "127"}), "TR02102-1-MAC-TAGLEN")
	f.severity == "medium"
	every a in [
		mac("AES-CMAC", "CMAC", {"pqtrail:tagLength": "95"}),
		mac("KMAC128", "KMAC", {"pqtrail:tagLength": "64"}),
		mac("KMAC256", "KMAC", {"pqtrail:tagLength": "64"}),
		mac("AES-GMAC", "AES", {"pqtrail:tagLength": "64"}),
		hmac("HMAC-SHA-256-96"),
	] {
		"TR02102-1-MAC-TAGLEN" in ids(a)
		not "TR02102-1-MAC" in ids(a)
	}
	ids(hmac("HMAC-SHA-1-96")) == {"TR02102-1-SHA1-HMAC", "TR02102-1-MAC-TAGLEN"}
}

test_mac_taglen_negative if {
	every a in [
		mac("HMAC-SHA-256", "HMAC", {"pqtrail:tagLength": "128"}),
		mac("AES-CMAC-96", "CMAC", {}),
		mac("KMAC128", "KMAC", {"pqtrail:tagLength": "96"}),
		hmac("HMAC-SHA-256-128"),
		hmac("HMAC-SHA3-256"),
		hmac("HMAC-SHA-512/256"),
	] {
		not "TR02102-1-MAC-TAGLEN" in ids(a)
		"TR02102-1-MAC" in ids(a)
	}
}

# AES-based MACs are MACs, not an AES encryption mode outside Table 3.2.
test_aes_mac_is_not_a_cipher_mode if {
	ids(asset("AES-128-CMAC", {"primitive": "mac", "algorithmFamily": "CMAC"})) == {"TR02102-1-MAC"}
	ids(asset("AES-256-GMAC", {"primitive": "mac", "algorithmFamily": "AES"})) == {"TR02102-1-MAC"}
}

# ---------------------------------------------------------------------------
# GCM / CCM / GCM-SIV parameters (3.1.2 p. 42-43, GMAC nonce 5.2 p. 50)
# ---------------------------------------------------------------------------

aead(name, mode, props) := asset_props(name, {"primitive": "ae", "algorithmFamily": "AES", "mode": mode}, [{"name": k, "value": v} | some k, v in props])

test_aead_taglen_positive if {
	every a in [
		aead("AES-256-GCM", "gcm", {"pqtrail:tagLength": "64"}),
		aead("AES-256-CCM", "ccm", {"pqtrail:tagLength": "95"}),
		aead("AES-128-CCM-8", "ccm", {}),
		asset("AES-128-CCM8", {"primitive": "ae"}),
	] {
		ids(a) == {"TR02102-1-AEAD-TAGLEN"}
		sevs(a, "TR02102-1-AEAD-TAGLEN") == {"medium"}
	}
}

test_aead_taglen_negative if {
	every a in [
		aead("AES-256-GCM", "gcm", {"pqtrail:tagLength": "96"}),
		aead("AES-256-CCM", "ccm", {"pqtrail:tagLength": "128"}),
		aead("AES-128-CCM-16", "ccm", {}),
		aead("AES-128-CCM-128", "ccm", {}),
		aes_gcm,
	] {
		ids(a) == {"TR02102-1-AES"}
	}
}

test_gcm_ivlen_positive if {
	every a in [
		aead("AES-256-GCM", "gcm", {"pqtrail:ivLength": "128"}),
		aead("AES-256-GCM", "gcm", {"pqtrail:ivLength": "64"}),
		aead("AES-256-GCM-SIV", "other", {"pqtrail:ivLength": "128"}),
	] {
		ids(a) == {"TR02102-1-GCM-IVLEN"}
		sevs(a, "TR02102-1-GCM-IVLEN") == {"medium"}
	}
	"TR02102-1-GCM-IVLEN" in ids(mac("AES-GMAC", "AES", {"pqtrail:ivLength": "128"}))
}

test_gcm_ivlen_negative if {
	ids(aead("AES-256-GCM", "gcm", {"pqtrail:ivLength": "96"})) == {"TR02102-1-AES"}

	# the TR states no nonce length for CCM; CBC IVs are 128 bits
	ids(aead("AES-256-CCM", "ccm", {"pqtrail:ivLength": "104"})) == {"TR02102-1-AES"}
	ids(aead("AES-256-CBC", "cbc", {"pqtrail:ivLength": "128"})) == {"TR02102-1-AES"}
}

test_gcm_siv_keylen_positive if {
	ids(asset("AES-192-GCM-SIV", {"primitive": "ae", "algorithmFamily": "AES"})) == {"TR02102-1-GCM-SIV-KEYLEN"}
}

test_gcm_siv_keylen_negative if {
	ids(asset("AES-128-GCM-SIV", {"primitive": "ae", "algorithmFamily": "AES"})) == {"TR02102-1-AES"}
	ids(aead("AES-192-GCM", "gcm", {})) == {"TR02102-1-AES"}
}

# ---------------------------------------------------------------------------
# Key wrapping (3.3 p. 45)
# ---------------------------------------------------------------------------

test_keywrap_positive if {
	every n in ["AES-256-KW", "AES-KW", "AES-128-WRAP", "AES-256-WRAP-PAD", "AES-256-KWP"] {
		ids(asset(n, {"primitive": "key-wrap", "algorithmFamily": "AES", "mode": "other"})) == {"TR02102-1-KEYWRAP"}
	}
}

test_keywrap_negative if {
	not "TR02102-1-KEYWRAP" in ids(aes_gcm)
	ids(asset("AES-256-XTS", {"primitive": "block-cipher", "algorithmFamily": "AES", "mode": "other"})) == {"TR02102-1-MODE"}
}

# ---------------------------------------------------------------------------
# RSA padding (Table 2.4 p. 33, Table 5.4 p. 52), ECIES (2.3.4 p. 35)
# ---------------------------------------------------------------------------

rsa_oaep := asset("RSA-OAEP", {"primitive": "pke", "algorithmFamily": "RSAES-OAEP", "padding": "oaep"})

test_rsa_oaep_positive if {
	f := only(rsa_oaep, "TR02102-1-RSA-OAEP")
	f.severity == "info"
	f.source.page == "33"
	not "TR02102-1-RSA-PKCS1V15" in ids(rsa_oaep)

	# suitable padding does not hide the migration deadline
	"TR02102-1-CLASSIC-KA" in ids(rsa_oaep)
}

test_rsa_oaep_negative if {
	not "TR02102-1-RSA-OAEP" in ids(rsa3072)
	not "TR02102-1-RSA-OAEP" in ids(rs256)
}

test_rsa_pkcs1_encryption_names if {
	every n in ["RSA1_5", "RSAES-PKCS1-v1_5", "RSA-PKCS1"] {
		"TR02102-1-RSA-PKCS1V15" in ids(asset(n, {"primitive": "pke"}))
	}
	not "TR02102-1-RSA-PKCS1V15" in ids(rsa_oaep)
}

test_rsa_pss_positive if {
	f := only(rsa_pss_4096, "TR02102-1-RSA-PSS")
	f.severity == "info"
	f.source.page == "52"
}

test_rsa_pss_negative if {
	not "TR02102-1-RSA-PSS" in ids(rs256)
	not "TR02102-1-RSA-PSS" in ids(rsa_oaep)
}

test_rsa_raw_padding_positive if {
	enc := asset("RSA-4096", {"primitive": "pke", "padding": "raw"})
	only(enc, "TR02102-1-RSA-PADDING").severity == "high"
	only(enc, "TR02102-1-RSA-PADDING").source.page == "33"
	sig := asset("RSA-4096", {"primitive": "signature", "padding": "raw"})
	only(sig, "TR02102-1-RSA-PADDING").source.page == "52"
}

test_rsa_raw_padding_negative if {
	every a in [rsa3072, rsa_oaep, rs256, rsa_pss_4096] {
		not "TR02102-1-RSA-PADDING" in ids(a)
	}
}

test_rsa_sig_padding_unknown_positive if {
	a := asset("RSA-4096", {"primitive": "signature"})
	sevs(a, "TR02102-1-RSA-SIG-PADDING-UNKNOWN") == {"low"}
}

test_rsa_sig_padding_unknown_negative if {
	every a in [rs256, rsa_pss_4096, rsa3072, rsa_oaep, asset("RSA-4096", {"primitive": "signature", "padding": "raw"})] {
		not "TR02102-1-RSA-SIG-PADDING-UNKNOWN" in ids(a)
	}
}

test_sig_hash_positive if {
	sevs(asset("RSASSA-PKCS1-SHA-224", {"primitive": "signature", "algorithmFamily": "RSASSA-PKCS1"}), "TR02102-1-SIG-HASH") == {"medium"}
	"TR02102-1-SIG-HASH" in ids(asset("ECDSA-SHA224", {"primitive": "signature", "algorithmFamily": "ECDSA"}))
	"TR02102-1-SIG-HASH" in ids(asset("RSA-PSS-SHA-512/224", {"primitive": "signature", "algorithmFamily": "RSASSA-PSS"}))
}

test_sig_hash_negative if {
	every a in [rs256, ecdsa_p256, ed25519, asset("SHA-224", {"primitive": "hash"}), hmac("HMAC-SHA-224")] {
		not "TR02102-1-SIG-HASH" in ids(a)
	}
}

test_ecies_positive if {
	a := asset("ECIES", {"primitive": "pke", "algorithmFamily": "ECIES", "ellipticCurve": "brainpool/brainpoolP256r1"})
	ids(a) == {"TR02102-1-ECIES", "TR02102-1-CLASSIC-KA"}
	only(a, "TR02102-1-ECIES").source.page == "35"
	"TR02102-1-EC-KEYLEN" in ids(asset("ECIES", {"primitive": "pke", "algorithmFamily": "ECIES", "ellipticCurve": "nist/P-224"}))
}

test_ecies_negative if {
	not "TR02102-1-ECIES" in ids(ecdh_bp)
	not "TR02102-1-ECIES" in ids(rsa_oaep)
}

# ---------------------------------------------------------------------------
# Hybrid detection by name (2.1, 2.2 p. 28-29; 5.3.4 p. 54)
# ---------------------------------------------------------------------------

test_hybrid_positive if {
	every n in ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ECDH-P-256-ML-KEM-768", "X448-FrodoKEM-976"] {
		a := asset(n, {"primitive": "kem"})
		only(a, "TR02102-1-HYBRID").source.page == "28, 29"
		not "TR02102-1-CLASSIC-KA" in ids(a)
	}
	sig := asset("ML-DSA-65-ECDSA-P-256", {"primitive": "signature"})
	only(sig, "TR02102-1-HYBRID").source.page == "54"
	not "TR02102-1-CLASSIC-SIG" in ids(sig)
}

test_hybrid_negative if {
	every a in [mlkem768, x25519, ecdsa_p256, asset("SLH-DSA-SHA2-256s", {"primitive": "signature"}), asset("ML-DSA-65", {"primitive": "signature"})] {
		not "TR02102-1-HYBRID" in ids(a)
	}
}

# A hybrid does not excuse a parameter set outside the recommendation.
test_hybrid_keeps_parameter_finding if {
	"TR02102-1-MLKEM-PARAM" in ids(asset("X25519MLKEM512", {"primitive": "kem"}))
}

# ---------------------------------------------------------------------------
# PQ parameter sets (Tables 2.5-2.7 p. 38, 5.6-5.7 p. 55)
# ---------------------------------------------------------------------------

pq(name, fam, param) := asset(name, {"primitive": "other", "algorithmFamily": fam, "parameterSetIdentifier": param})

test_pq_param_unknown_positive if {
	every a in [
		asset("ML-KEM", {"primitive": "kem", "algorithmFamily": "ML-KEM"}),
		asset("ML-KEM-999", {"primitive": "kem"}),
		asset("ML-DSA", {"primitive": "signature", "algorithmFamily": "ML-DSA"}),
		asset("SLH-DSA", {"primitive": "signature", "algorithmFamily": "SLH-DSA"}),
		asset("FrodoKEM", {"primitive": "kem"}),
	] {
		ids(a) == {"TR02102-1-PQ-PARAM-UNKNOWN"}
		sevs(a, "TR02102-1-PQ-PARAM-UNKNOWN") == {"medium"}
	}
}

test_pq_param_unknown_negative if {
	every a in [mlkem768, pq("ML-DSA", "ML-DSA", "65"), pq("SLH-DSA", "SLH-DSA", "SHA2-192s"), asset("FrodoKEM-640", {"primitive": "kem"}), asset("XMSS", {"primitive": "signature"}), x25519] {
		not "TR02102-1-PQ-PARAM-UNKNOWN" in ids(a)
	}
}

test_pq_param_from_identifier if {
	ids(pq("ML-KEM", "ML-KEM", "1024")) == {"TR02102-1-MLKEM"}
	ids(pq("ML-KEM", "ML-KEM", "ML-KEM-512")) == {"TR02102-1-MLKEM-PARAM"}
	ids(pq("ML-DSA", "ML-DSA", "44")) == {"TR02102-1-MLDSA-PARAM"}
	ids(pq("SLH-DSA", "SLH-DSA", "SHA2-128s")) == {"TR02102-1-SLHDSA-PARAM"}
	ids(pq("SLH-DSA", "SLH-DSA", "SHAKE-256f")) == {"TR02102-1-SLHDSA"}
}

test_all_recommended_slhdsa_sets if {
	every n in ["SHA2-192s", "SHAKE-192s", "SHA2-192f", "SHAKE-192f", "SHA2-256s", "SHAKE-256s", "SHA2-256f", "SHAKE-256f"] {
		ids(asset(sprintf("SLH-DSA-%s", [n]), {"primitive": "signature"})) == {"TR02102-1-SLHDSA"}
	}
}

test_frodokem_param_positive if {
	ids(asset("FrodoKEM-640-SHAKE", {"primitive": "kem"})) == {"TR02102-1-FRODOKEM-PARAM"}
}

test_frodokem_param_negative if {
	ids(asset("FrodoKEM-976-AES", {"primitive": "kem"})) == {"TR02102-1-FRODOKEM"}
	ids(asset("FrodoKEM-1344-SHAKE", {"primitive": "kem"})) == {"TR02102-1-FRODOKEM"}
}

test_mceliece_param_positive if {
	every n in ["Classic-McEliece-348864", "mceliece6960119f"] {
		ids(asset(n, {"primitive": "kem"})) == {"TR02102-1-MCELIECE", "TR02102-1-MCELIECE-PARAM"}
	}
}

test_mceliece_param_negative if {
	every n in ["mceliece460896", "mceliece6688128f", "Classic-McEliece-8192128", "Classic-McEliece"] {
		ids(asset(n, {"primitive": "kem"})) == {"TR02102-1-MCELIECE"}
	}
}

test_hqc_positive if {
	every n in ["HQC-192", "HQC-256", "HQC"] {
		a := asset(n, {"primitive": "kem"})
		ids(a) == {"TR02102-1-HQC"}
		sevs(a, "TR02102-1-HQC") == {"low"}
	}
	ids(asset("HQC-128", {"primitive": "kem"})) == {"TR02102-1-HQC", "TR02102-1-HQC-PARAM"}
	ids(asset("HQC-1", {"primitive": "kem"})) == {"TR02102-1-HQC", "TR02102-1-HQC-PARAM"}
}

test_hqc_negative if {
	not "TR02102-1-HQC" in ids(mlkem768)
	not "TR02102-1-HQC-PARAM" in ids(asset("HQC-3", {"primitive": "kem"}))
}

test_pq_prehash_positive if {
	every n in ["HashML-DSA-65", "ML-DSA-65-with-SHA512", "HashSLH-DSA-SHA2-192s"] {
		sevs(asset(n, {"primitive": "signature"}), "TR02102-1-PQ-PREHASH") == {"info"}
	}
}

test_pq_prehash_negative if {
	every n in ["ML-DSA-65", "SLH-DSA-SHA2-192s"] {
		not "TR02102-1-PQ-PREHASH" in ids(asset(n, {"primitive": "signature"}))
	}
}

# ---------------------------------------------------------------------------
# Random number generators (chapter 8 p. 63-68)
# ---------------------------------------------------------------------------

rng(name, props) := asset_props(name, {"primitive": "drbg"}, props)

csprng := rng("CSPRNG", [])

test_rng_unspecified_positive if {
	ids(csprng) == {"TR02102-1-RNG-UNSPECIFIED"}
	sevs(csprng, "TR02102-1-RNG-UNSPECIFIED") == {"low"}
	ids(rng("CTR_DRBG", [])) == {"TR02102-1-RNG-UNSPECIFIED"}
}

test_rng_unspecified_negative if {
	not "TR02102-1-RNG-UNSPECIFIED" in ids(rng("DRG.4", []))
	not "TR02102-1-RNG-UNSPECIFIED" in ids(sha256)
}

test_rng_class_recommended_positive if {
	every c in ["PTG.3", "DRG.3", "DRG.4", "DRT.1", "NTG.1"] {
		ids(rng(c, [])) == {"TR02102-1-RNG"}
		ids(rng("CSPRNG", [{"name": "pqtrail:rngClass", "value": c}])) == {"TR02102-1-RNG"}
	}
}

test_rng_class_recommended_negative if {
	not "TR02102-1-RNG" in ids(csprng)
	not "TR02102-1-RNG" in ids(rng("PTG.2", []))
}

test_rng_class_other_positive if {
	every c in ["PTG.1", "PTG.2", "DRG.1", "DRG.2"] {
		a := rng("CSPRNG", [{"name": "pqtrail:rngClass", "value": c}])
		ids(a) == {"TR02102-1-RNG-CLASS"}
		sevs(a, "TR02102-1-RNG-CLASS") == {"medium"}
	}
}

test_rng_class_other_negative if {
	not "TR02102-1-RNG-CLASS" in ids(csprng)
	not "TR02102-1-RNG-CLASS" in ids(rng("DRG.3", []))
}
