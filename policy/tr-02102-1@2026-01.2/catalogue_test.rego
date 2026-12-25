# Every rule of the catalogue with its severity, deadline, section and page,
# written from the source text (docs/sources/BSI-TR-02102-1-en.txt, German
# edition where marked) and not from the rule code. The severities are
# pqtrail's. TestCatalogue in internal/export/cbomkit checks that every
# finding() call in rules.rego and every row of README.md appears here.
package pqtrail.tr02102_1_test

import data.pqtrail.tr02102_1

tr_src(section, page) := {"document": "BSI TR-02102-1", "version": "2026-01", "section": section, "page": page}

own_src(section) := {"document": "pqtrail policy tr-02102-1", "version": "2026-01.2", "section": section, "page": ""}

plain(name, primitive) := asset(name, {"primitive": primitive})

fam(name, primitive, family) := asset(name, {"primitive": primitive, "algorithmFamily": family})

with_prop(a, k, v) := object.union(a, {"properties": [{"name": k, "value": v}]})

# catalogue rows: [rule, severity, deadline, source, asset that triggers it]
catalogue := [
	# Measurement limits: pqtrail statements, except that 1.1 (p. 18) says
	# "mechanisms not specified in this Technical Guideline can nevertheless
	# achieve the required level of security".
	["UNRESOLVED", "medium", "", own_src("unresolved assets (S1)"), plain("UNRESOLVED", "hash")],
	["CONFLICT", "medium", "", own_src("conflicting asset data (S1)"), fam("AES-128-GCM", "ae", "SHA-2")],
	["NOT-COVERED", "low", "", tr_src("1.1", "18"), plain("ACME-1", "other")],
	# 2.1 p. 28 "until the end of 2031", "by the end of 2030", "until the end
	# of 2035"; Table 2.2 p. 30; 5.3.1 p. 52 "only applies to key exchange".
	["CLASSIC-KA", "medium", "2031-12-31", tr_src("2.1, 2.3 (Table 2.2)", "28, 30"), x25519],
	["CLASSIC-KA", "medium", "2031-12-31", tr_src("2.1, 2.3 (Table 2.2), 5.3.1", "28, 30, 52"), rsa3072],
	["CLASSIC-KA-VH", "high", "2030-12-31", tr_src("2.1", "28"), x25519],
	["CLASSIC-SIG", "low", "2035-12-31", tr_src("2.1, 5.3", "28, 52"), ecdsa_p256],
	# p. 53, 51, 18 "only recommended until 2029"; p. 2 "discontinuation of DSA
	# recommendation from 2029". TR-02102-2, 3.1.1 p. 6 "until the end of the
	# year stated", p. 2 "from the end of 2029": the end of 2029.
	["DSA", "medium", "2029-12-31", tr_src("5.3.2 (Remark 5.5), Table 5.3, Table 1.1, version history (2024-01)", "53, 51, 18, 2"), plain("DSA-3072", "signature")],
	# p. 52, 33, 36, 53 "at least 3000 bits".
	["RSA-KEYLEN", "high", "", tr_src("5.3.1", "52"), rsa_pss_2048],
	["RSA-KEYLEN", "high", "", tr_src("2.3.2", "33"), rsa2048],
	["DH-KEYLEN", "high", "", tr_src("2.3.5", "36"), plain("DH-2048", "key-agree")],
	["DSA-KEYLEN", "high", "", tr_src("5.3.2", "53"), plain("DSA-2048", "signature")],
	["KEYLEN-UNKNOWN", "medium", "", tr_src("2.3.2, 2.3.5, 5.3.1, 5.3.2", "33, 36, 52, 53"), plain("RSA", "pke")],
	# p. 36 "q := ord(g) >= 2^250"; German edition p. 58.
	["SUBGROUP-UNKNOWN", "low", "", tr_src("2.3.5", "36"), plain("DH-3072", "key-agree")],
	["SUBGROUP-UNKNOWN", "low", "", tr_src("5.3.2 (German edition)", "58"), plain("DSA-3072", "signature")],
	# p. 37 "q should be at least 250 bits", p. 54 "q >= 2^250", p. 75.
	["EC-KEYLEN", "high", "", tr_src("2.3.6, 5.3.3", "37, 54"), plain("ECDH-P-192", "key-agree")],
	["EC-CURVE-UNKNOWN", "medium", "", tr_src("2.3.6, 5.3.3", "37, 54"), plain("ECDH", "key-agree")],
	["EC-PARAMS", "low", "", tr_src("B.3 (Table B.3)", "75"), ecdh_p256],
	["EDDSA-NOT-LISTED", "low", "", tr_src("5.3 (Table 5.3)", "51"), ed25519],
	# p. 22 "RSA with PKCS1v1.5 padding", p. 33, p. 52.
	["RSA-PKCS1V15", "medium", "", tr_src("1.5, 2.3.2 (Table 2.4), 5.3.1 (Table 5.4)", "22, 33, 52"), rs256],
	["RSA-PADDING", "high", "", tr_src("2.3.2 (Table 2.4)", "33"), asset("RSA-4096", {"primitive": "pke", "padding": "raw"})],
	["RSA-PADDING", "high", "", tr_src("5.3.1 (Table 5.4)", "52"), asset("RSA-4096", {"primitive": "signature", "padding": "raw"})],
	["RSA-SIG-PADDING-UNKNOWN", "low", "", tr_src("5.3.1 (Table 5.4)", "52"), plain("RSA-4096", "signature")],
	["RSA-OAEP", "info", "", tr_src("2.3.2 (Table 2.4)", "33"), rsa_oaep],
	["RSA-PSS", "info", "", tr_src("5.3.1 (Table 5.4)", "52"), rsa_pss_4096],
	["SIG-HASH", "medium", "", tr_src("5.3, 4 (Table 4.1)", "51, 47"), plain("ECDSA-SHA224", "signature")],
	["ECIES", "info", "", tr_src("2.3.4", "35"), plain("ECIES", "pke")],
	# p. 19 "at least 240 bits"; Table 4.1 and Remark 4.2 p. 47.
	["MD5", "critical", "", tr_src("1.1, 4 (Table 4.1)", "19, 47"), plain("MD5", "hash")],
	["SHA1", "critical", "", tr_src("4 (Remark 4.2)", "47"), plain("SHA-1", "hash")],
	["HASH-LEN", "medium", "", tr_src("1.1, 4 (Table 4.1)", "19, 47"), plain("SHA-224", "hash")],
	["HASH-UNLISTED", "critical", "", tr_src("1.1, 4 (Table 4.1)", "19, 47"), fam("MD4", "hash", "MD4")],
	["HASH-UNLISTED", "medium", "", tr_src("4 (Table 4.1)", "47"), plain("whirlpool", "hash")],
	["HASH", "info", "", tr_src("4 (Table 4.1)", "47"), sha256],
	# 5.2 p. 49 (condition), Tables 5.1 and 5.2 p. 50.
	["MAC", "info", "", tr_src("5.2 (Tables 5.1, 5.2)", "50"), hmac("HMAC-SHA-256")],
	["MAC-KEYLEN", "high", "", tr_src("5.2 (Table 5.2)", "50"), with_prop(hmac("HMAC-SHA-256"), "pqtrail:keySize", "64")],
	["MAC-TAGLEN", "medium", "", tr_src("5.2 (Table 5.2)", "50"), with_prop(hmac("HMAC-SHA-256"), "pqtrail:tagLength", "64")],
	["MAC-CIPHER", "medium", "", tr_src("5.2 (Table 5.1), 3.1 (Table 3.1)", "49, 50, 40"), plain("CMAC-Blowfish", "mac")],
	["MAC-CIPHER-UNKNOWN", "low", "", tr_src("5.2 (Table 5.1), 3.1 (Table 3.1)", "49, 50, 40"), fam("CMAC", "mac", "CMAC")],
	["HMAC-TRUNCATION", "low", "", tr_src("5.2", "50"), hmac("HMAC-SHA-512-128")],
	["SHA1-HMAC", "medium", "", tr_src("4 (Remark 4.2)", "47"), hmac("HMAC-SHA-1")],
	["HMAC-MD5", "high", "", tr_src("5.2 (Table 5.1), 4 (Table 4.1)", "50, 47"), hmac("HMAC-MD5")],
	["HMAC-HASH", "medium", "", tr_src("5.2 (Table 5.1), 4 (Table 4.1)", "49, 50, 47"), hmac("HMAC-SHA-224")],
	["HMAC-HASH-UNKNOWN", "low", "", tr_src("5.2 (Table 5.1), 4 (Table 4.1)", "49, 50, 47"), hmac("HMAC")],
	# Table 3.1 p. 40, "does not recommend any other block ciphers besides
	# AES" p. 41, "less than 128 bits" p. 19, Table 3.2 p. 42, 3.2 p. 44.
	["AES", "info", "", tr_src("3, 3.1 (Table 3.1)", "40"), aes_gcm],
	["ECB", "critical", "", tr_src("3.1.1 (Table 3.2)", "41, 42"), plain("AES-128-ECB", "block-cipher")],
	["MODE", "medium", "", tr_src("3.1.1 (Table 3.2)", "42"), plain("AES-128-XTS", "block-cipher")],
	["MODE-UNKNOWN", "medium", "", tr_src("3.1.1 (Table 3.2)", "41, 42"), plain("AES-256", "block-cipher")],
	["DES", "high", "", tr_src("3.1 (Table 3.1)", "40, 41"), plain("DES-EDE3-CBC", "block-cipher")],
	["BLOCK-CIPHER", "high", "", tr_src("1.1, 3.1 (Table 3.1)", "19, 40, 41"), fam("Blowfish-CBC", "block-cipher", "Blowfish")],
	["BLOCK-CIPHER", "medium", "", tr_src("3.1 (Table 3.1)", "40, 41"), plain("camellia-256-cbc", "unknown")],
	["RC4", "critical", "", tr_src("3.2", "44"), plain("RC4", "stream-cipher")],
	["STREAM", "low", "", tr_src("3.2", "44"), plain("ChaCha20-Poly1305", "ae")],
	["STATIC-IV", "critical", "", tr_src("3.1.2, B.2", "43, 74"), with_prop(aes_gcm, "pqtrail:staticIV", "true")],
	# 3.1.2 p. 42-43, 5.2 p. 50, 3.3 p. 45.
	["AEAD-TAGLEN", "medium", "", tr_src("3.1.2", "42, 43"), with_prop(aes_gcm, "pqtrail:tagLength", "64")],
	["GCM-IVLEN", "medium", "", tr_src("3.1.2, 5.2", "42, 43, 50"), with_prop(aes_gcm, "pqtrail:ivLength", "64")],
	["GCM-SIV-KEYLEN", "medium", "", tr_src("3.1.2", "43"), plain("AES-192-GCM-SIV", "ae")],
	["KEYWRAP", "info", "", tr_src("3.3", "45"), plain("AES-256-KW", "key-wrap")],
	# B.1.1 p. 73, B.1.2 p. 74.
	["HKDF", "info", "", tr_src("B.1.1 (Table B.1)", "73"), hkdf("HKDF-SHA-256")],
	["ARGON2ID", "info", "", tr_src("B.1.2", "74"), plain("Argon2id", "kdf")],
	["ARGON2-VARIANT", "low", "", tr_src("B.1.2", "74"), plain("Argon2i", "kdf")],
	["PBKDF", "low", "", tr_src("B.1.2", "74"), plain("scrypt", "kdf")],
	# 2.1 p. 28, Table 2.1 p. 29, 2.4 p. 37, Tables 2.5-2.7 p. 38, 2.4.4
	# p. 38-39, 5.3.4 p. 54, Tables 5.6-5.7 p. 55, Table 5.8 p. 55-56.
	["HYBRID", "info", "", tr_src("2.1, 2.2 (Table 2.1)", "28, 29"), plain("X25519MLKEM768", "kem")],
	["HYBRID", "info", "", tr_src("5.3.4", "54"), plain("ML-DSA-65-Ed25519", "signature")],
	["MLKEM", "info", "", tr_src("2.1, 2.4, 2.4.3 (Table 2.7)", "28, 37, 38"), mlkem768],
	["MLKEM-PARAM", "medium", "", tr_src("2.4.3 (Table 2.7)", "38"), plain("ML-KEM-512", "kem")],
	["FRODOKEM", "info", "", tr_src("2.4.1 (Table 2.5)", "37, 38"), plain("FrodoKEM-976", "kem")],
	["FRODOKEM-PARAM", "medium", "", tr_src("2.4.1 (Table 2.5)", "38"), plain("FrodoKEM-640", "kem")],
	["MCELIECE", "medium", "", {"document": "BSI Hinweise Classic McEliece", "version": "2026-09-29", "section": "What does this mean for the use of Classic McEliece?", "page": "1"}, plain("mceliece460896", "kem")],
	["MCELIECE-PARAM", "medium", "", tr_src("2.4.2 (Table 2.6)", "38"), plain("mceliece348864", "kem")],
	["HQC", "low", "", tr_src("2.4.4", "38, 39"), plain("HQC-192", "kem")],
	["HQC-PARAM", "medium", "", tr_src("2.4.4", "39"), plain("HQC-128", "kem")],
	["MLDSA", "info", "", tr_src("5.3.4, 5.3.4.2 (Table 5.7)", "54, 55"), plain("ML-DSA-65", "signature")],
	["MLDSA-PARAM", "medium", "", tr_src("5.3.4.2 (Table 5.7)", "55"), plain("ML-DSA-44", "signature")],
	["SLHDSA", "info", "", tr_src("5.3.4, 5.3.4.1 (Table 5.6)", "54, 55"), plain("SLH-DSA-SHA2-192s", "signature")],
	["SLHDSA-PARAM", "medium", "", tr_src("5.3.4.1 (Table 5.6)", "55"), plain("SLH-DSA-SHA2-128s", "signature")],
	["PQ-PREHASH", "info", "", tr_src("5.3.4.1 (Remark 5.9), 5.3.4.2 (Remark 5.10)", "55"), plain("HashML-DSA-65", "signature")],
	["STATEFUL-HBS", "info", "", tr_src("5.3.4.3 (Table 5.8)", "55, 56"), plain("XMSS", "signature")],
	["PQ-PARAM-UNKNOWN", "medium", "", tr_src("2.4.1, 2.4.3, 5.3.4.1, 5.3.4.2 (Tables 2.5, 2.7, 5.6, 5.7)", "38, 55"), plain("ML-KEM", "kem")],
	# Chapter 8 p. 63-64, 8.2 p. 66, 8.3 and 8.5 p. 67-68.
	["RNG", "info", "", tr_src("8, 8.2, 8.5", "63, 64, 66, 67"), plain("DRG.3", "drbg")],
	["RNG", "info", "", tr_src("8.3, 8.5", "67, 68"), plain("NTG.1", "drbg")],
	["RNG-CLASS", "medium", "", tr_src("8", "63, 64"), plain("PTG.2", "drbg")],
	["RNG-UNSPECIFIED", "low", "", tr_src("8, 8.2, 8.5.1 (Remark 8.1)", "63, 64, 66, 68"), plain("CSPRNG", "drbg")],
	# Introduction (p. 18): TLS recommendations are in TR-02102-2; p. 32: store
	# the RSA private key on a protected medium and/or encrypted.
	["TLS-SCOPE", "info", "", tr_src("1", "18"), {"type": "cryptographic-asset", "bom-ref": "x", "name": "TLS 1.0", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.0"}}}],
	["PRIVATE-KEY-STORAGE", "low", "", tr_src("2.3.2", "32"), {"type": "cryptographic-asset", "bom-ref": "x", "name": "private-key RSA-4096", "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key"}}, "properties": [{"name": "pqtrail:source", "value": "keyfile"}]}],
]

run_vh(a) := fs if {
	fs := tr02102_1.findings with input as {"bom": {"components": [a]}, "evaluation_date": "2026-12-15", "protection_need": "very-high"}
}

# The table is checked in 8 parts: OPA stops a single test after 5 seconds,
# which the whole table reaches on a busy machine.
parts := 8

catalogue_mismatch(part) := {row[0] |
	some i, row in catalogue
	i % parts == part
	want := [concat("", ["TR02102-1-", row[0]]), row[1], row[2], row[3]]
	not want in {[f.rule_id, f.severity, f.deadline, f.source] | some f in run_vh(row[4])}
}

# What is reported for the assets of one part but is no catalogue entry.
uncatalogued(part) := got - known if {
	known := {[concat("", ["TR02102-1-", row[0]]), row[1], row[2], row[3]] | some row in catalogue}
	got := {[f.rule_id, f.severity, f.deadline, f.source] |
		some i, row in catalogue
		i % parts == part
		some f in run_vh(row[4])
	}
}

test_catalogue_0 if catalogue_mismatch(0) == set()

test_catalogue_1 if catalogue_mismatch(1) == set()

test_catalogue_2 if catalogue_mismatch(2) == set()

test_catalogue_3 if catalogue_mismatch(3) == set()

test_catalogue_4 if catalogue_mismatch(4) == set()

test_catalogue_5 if catalogue_mismatch(5) == set()

test_catalogue_6 if catalogue_mismatch(6) == set()

test_catalogue_7 if catalogue_mismatch(7) == set()

# Nothing but catalogue entries is ever reported for the catalogue's assets.
test_catalogue_complete_0 if uncatalogued(0) == set()

test_catalogue_complete_1 if uncatalogued(1) == set()

test_catalogue_complete_2 if uncatalogued(2) == set()

test_catalogue_complete_3 if uncatalogued(3) == set()

test_catalogue_complete_4 if uncatalogued(4) == set()

test_catalogue_complete_5 if uncatalogued(5) == set()

test_catalogue_complete_6 if uncatalogued(6) == set()

test_catalogue_complete_7 if uncatalogued(7) == set()

# ---------------------------------------------------------------------------
# Thresholds just below, at and just above the boundary
# ---------------------------------------------------------------------------

sized(name, ap, bits) := asset_props(name, ap, [{"name": "pqtrail:keySize", "value": sprintf("%d", [bits])}])

has(a, id) := concat("", ["TR02102-1-", id]) in ids(a)

test_boundary_3000_bits if {
	every row in [
		["RSA", {"primitive": "pke"}, "RSA-KEYLEN"],
		["RSA-PSS", {"primitive": "signature", "algorithmFamily": "RSASSA-PSS"}, "RSA-KEYLEN"],
		["DH", {"primitive": "key-agree", "algorithmFamily": "FFDH"}, "DH-KEYLEN"],
		["DSA", {"primitive": "signature", "algorithmFamily": "DSA"}, "DSA-KEYLEN"],
	] {
		has(sized(row[0], row[1], 2999), row[2])
		not has(sized(row[0], row[1], 3000), row[2])
		not has(sized(row[0], row[1], 3001), row[2])

		# the same bound read from the name
		has(asset(sprintf("%s-2999", [row[0]]), row[1]), row[2])
		not has(asset(sprintf("%s-3000", [row[0]]), row[1]), row[2])
	}
}

# Synthetic curve names: no standard curve lies at the bound.
test_boundary_250_bits if {
	every scheme in ["ECDH", "ECDSA", "ECIES"] {
		has(plain(sprintf("%s-secp249r1", [scheme]), "other"), "EC-KEYLEN")
		not has(plain(sprintf("%s-secp250r1", [scheme]), "other"), "EC-KEYLEN")
		not has(plain(sprintf("%s-secp251r1", [scheme]), "other"), "EC-KEYLEN")
	}
}

mac_len(row, k, n) := mac(row[0], row[1], {k: sprintf("%d", [n])})

test_boundary_mac_lengths if {
	every row in [
		["HMAC-SHA-256", "HMAC", 128, 128],
		["AES-CMAC", "CMAC", 128, 96],
		["KMAC128", "KMAC", 128, 96],
		["KMAC256", "KMAC", 256, 96],
		["AES-GMAC", "AES", 128, 96],
	] {
		has(mac_len(row, "pqtrail:keySize", row[2] - 1), "MAC-KEYLEN")
		not has(mac_len(row, "pqtrail:keySize", row[2]), "MAC-KEYLEN")
		not has(mac_len(row, "pqtrail:keySize", row[2] + 1), "MAC-KEYLEN")
		has(mac_len(row, "pqtrail:tagLength", row[3] - 1), "MAC-TAGLEN")
		not has(mac_len(row, "pqtrail:tagLength", row[3]), "MAC-TAGLEN")
		not has(mac_len(row, "pqtrail:tagLength", row[3] + 1), "MAC-TAGLEN")
	}
}

test_boundary_aead if {
	every mode in ["gcm", "ccm"] {
		a := sprintf("AES-256-%s", [upper(mode)])
		has(aead(a, mode, {"pqtrail:tagLength": "95"}), "AEAD-TAGLEN")
		not has(aead(a, mode, {"pqtrail:tagLength": "96"}), "AEAD-TAGLEN")
		not has(aead(a, mode, {"pqtrail:tagLength": "97"}), "AEAD-TAGLEN")
	}
	every iv in ["95", "97"] {
		has(aead("AES-256-GCM", "gcm", {"pqtrail:ivLength": iv}), "GCM-IVLEN")
	}
	not has(aead("AES-256-GCM", "gcm", {"pqtrail:ivLength": "96"}), "GCM-IVLEN")
}

test_boundary_hash_length if {
	has(plain("SHA-224", "hash"), "HASH-LEN")
	has(plain("BLAKE2b-239", "hash"), "HASH-LEN")
	not has(plain("BLAKE2b-240", "hash"), "HASH-LEN")
	not has(plain("SHA-256", "hash"), "HASH-LEN")
}

test_boundary_hmac_truncation if {
	has(hmac("HMAC-SHA-512-255"), "HMAC-TRUNCATION")
	not has(hmac("HMAC-SHA-512-256"), "HMAC-TRUNCATION")
	not has(hmac("HMAC-SHA-512-257"), "HMAC-TRUNCATION")
}

# The last day of a deadline is not late, the next one is.
test_boundary_deadlines if {
	every row in [
		[x25519, "CLASSIC-KA", "medium", "2031-12-31", "2032-01-01"],
		[rsa3072, "CLASSIC-KA", "medium", "2031-12-31", "2032-01-01"],
		[ecdsa_p256, "CLASSIC-SIG", "low", "2035-12-31", "2036-01-01"],
		[plain("DSA-3072", "signature"), "DSA", "medium", "2029-12-31", "2030-01-01"],
	] {
		id := concat("", ["TR02102-1-", row[1]])
		only_at(row[0], id, row[3]).severity == row[2]
		only_at(row[0], id, row[4]).severity == "critical"
	}
}
