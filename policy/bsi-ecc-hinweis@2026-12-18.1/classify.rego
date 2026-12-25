# Asset classification and context helpers for the policy on the BSI note on
# elliptic curves.
#
# Predicates work on a single CycloneDX 1.7 component of type
# "cryptographic-asset" as emitted by the pqtrail scanner (contract S1 in
# docs/plan/F1.md). Bundles are loaded independently, so the shared helpers
# are duplicated rather than imported. The second shared block is not used by
# the rules here; `pqtrail export cbomkit` needs its predicates.
package pqtrail.bsi_ecc_hinweis

# BEGIN shared classification
#
# From "Rules of this block" on, this block is the one of tr-02102-1@2026-01.2
# (checked by TestSharedClassification in internal/export/cbomkit). Since this
# policy version it checks the primitive, the OID and the two parts of a hybrid
# as well (review of CBOMkit PR 467); the earlier versions of this policy carry
# the older block.
#
# Rules of this block:
#   - Names are matched as a whole or at token boundaries, never as a
#     substring: "Entrust" does not name NTRU.
#   - An asset is post-quantum only if its name or its algorithmFamily says so
#     and no other field disagrees. If they disagree, the asset is conflicting,
#     is not post-quantum and is classified by its classical reading.

# ---------------------------------------------------------------------------
# Generic accessors
# ---------------------------------------------------------------------------

# crypto_assets: all cryptographic assets below bom.components and
# bom.metadata.component, at any depth of components[].components[]. Other
# component lists (pedigree, tools, formulation) do not describe the product.
crypto_assets contains a if {
	some root in [
		object.get(input, ["bom", "components"], []),
		{"components": [object.get(input, ["bom", "metadata", "component"], {})]},
	]
	walk(root, [path, a])
	a.type == "cryptographic-asset"
	every step in path {
		component_step(step)
	}
}

component_step(step) if is_number(step)

component_step("components")

# text: a field as a string. Numbers are accepted because some tools write
# "parameterSetIdentifier": 768; any other type counts as absent.
text(v) := v if {
	is_string(v)
} else := sprintf("%v", [v]) if {
	is_scalar(v)
} else := ""

is_scalar(v) if is_number(v)

is_scalar(v) if is_boolean(v)

alg(a) := p if {
	p := object.get(a, ["cryptoProperties", "algorithmProperties"], {})
	is_object(p)
} else := {}

alg_text(a, k) := text(object.get(alg(a), k, ""))

asset_ref(a) := object.get(a, "bom-ref", "")

# uname: upper-case name. pname: the same with "_" read as "-".
uname(a) := upper(trim_space(text(object.get(a, "name", ""))))

pname(a) := replace(uname(a), "_", "-")

# family: algorithmFamily in the spelling of the CycloneDX 1.7 enum.
family(a) := object.get(family_spelling, upper(raw), raw) if {
	raw := alg_text(a, "algorithmFamily")
}

family_spelling := {upper(f): f | some f in cyclonedx_families}

cyclonedx_families := {
	"3DES", "3GPP-XOR", "A5/1", "A5/2", "AES", "ARIA", "Ascon", "BLAKE2",
	"BLAKE3", "BLS", "Blowfish", "CAMELLIA", "CAST5", "CAST6", "CMAC", "CMEA",
	"ChaCha", "ChaCha20", "DES", "DSA", "ECDH", "ECDSA", "ECIES", "EdDSA",
	"ElGamal", "FFDH", "Fortuna", "GOST", "HC", "HKDF", "HMAC", "IDEA",
	"IKE-PRF", "KMAC", "LMS", "MD2", "MD4", "MD5", "MILENAGE", "ML-DSA",
	"ML-KEM", "MQV", "PBES1", "PBES2", "PBKDF1", "PBKDF2", "PBMAC1",
	"Poly1305", "RABBIT", "RC2", "RC4", "RC5", "RC6", "RIPEMD", "RSAES-OAEP",
	"RSAES-PKCS1", "RSASSA-PKCS1", "RSASSA-PSS", "SEED", "SHA-1", "SHA-2",
	"SHA-3", "SLH-DSA", "SNOW3G", "SP800-108", "Salsa20", "Serpent", "SipHash",
	"Skipjack", "TUAK", "Twofish", "Whirlpool", "X3DH", "XMSS", "Yarrow",
	"ZUC", "bcrypt",
}

primitive(a) := lower(alg_text(a, "primitive"))

# CycloneDX primitives that are never asymmetric.
symmetric_primitives := {
	"ae", "block-cipher", "drbg", "hash", "kdf",
	"key-wrap", "mac", "stream-cipher", "xof",
}

# CycloneDX primitives of signature schemes and of key establishment. "other",
# "unknown", "combiner" and a missing primitive state neither.
primitive_role := {
	"signature": "signature",
	"kem": "key establishment", "key-agree": "key establishment", "pke": "key establishment",
}

asset_type(a) := object.get(a, ["cryptoProperties", "assetType"], "algorithm")

# Certificates, protocols and key material carry free-text names, so nothing
# favourable is derived from them.
is_algorithm(a) if asset_type(a) == "algorithm"

# props: all values of the named property (a name may occur more than once).
props(a, k) := {text(p.value) | some p in object.get(a, "properties", []); p.name == k}

# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------

unresolved(a) if uname(a) == "UNRESOLVED"

unresolved(a) if "unresolved" in props(a, "pqtrail:resolution")

resolved(a) if not unresolved(a)

# ---------------------------------------------------------------------------
# Elliptic curve identifiers
# ---------------------------------------------------------------------------

# curve_fields: ellipticCurve and its deprecated predecessor curve.
curve_fields(a) := {c |
	some k in ["ellipticCurve", "curve"]
	c := alg_text(a, k)
	c != ""
}

# canon_curve: one spelling per curve ("nist/P-256", "secp256r1" and
# "prime256v1" -> "P256").
canon_curve(id) := object.get(curve_aliases, s, s) if {
	parts := split(upper(id), "/")
	s := regex.replace(parts[count(parts) - 1], `[-_ ]|^NIST|TLS13$`, "")
}

curve_aliases := {
	"PRIME192V1": "P192", "SECP192R1": "P192",
	"SECP224R1": "P224", "ANSIP224R1": "P224",
	"PRIME256V1": "P256", "SECP256R1": "P256",
	"SECP384R1": "P384", "ANSIP384R1": "P384",
	"SECP521R1": "P521", "ANSIP521R1": "P521",
	"SECT163K1": "K163", "SECT163R2": "B163",
	"SECT233K1": "K233", "SECT233R1": "B233",
	"SECT283K1": "K283", "SECT283R1": "B283",
	"SECT409K1": "K409", "SECT409R1": "B409",
	"SECT571K1": "K571", "SECT571R1": "B571",
	"X25519": "CURVE25519", "ED25519": "CURVE25519",
	"X448": "CURVE448", "ED448": "CURVE448", "ED448GOLDILOCKS": "CURVE448",
	"EDWARDS25519": "CURVE25519", "EDWARDS448": "CURVE448",
}

# ---------------------------------------------------------------------------
# Object identifiers
# ---------------------------------------------------------------------------

# oid: cryptoProperties.oid in dotted form, also written as "urn:oid:...".
oid(a) := regex.replace(lower(trim_space(text(object.get(a, ["cryptoProperties", "oid"], "")))), `^(?:urn:)?(?:oid:)?`, "")

# oid_below: the OID is one of the arcs or lies below one of them.
oid_below(a, arcs) if {
	some arc in arcs
	startswith(sprintf("%s.", [oid(a)]), sprintf("%s.", [arc]))
}

# Post-quantum OIDs: the NIST CSOR arcs sigAlgs (ML-DSA, SLH-DSA and their
# pre-hash variants) and kems (ML-KEM), and id-alg-hss-lms-hashsig of RFC 8708,
# which does not state a parameter set. OIDs of other post-quantum schemes and
# of composite (hybrid) algorithms are not listed and therefore not compared.
pq_oids := {
	"2.16.840.1.101.3.4.4.1": {"scheme": "ML-KEM", "param": "512"},
	"2.16.840.1.101.3.4.4.2": {"scheme": "ML-KEM", "param": "768"},
	"2.16.840.1.101.3.4.4.3": {"scheme": "ML-KEM", "param": "1024"},
	"2.16.840.1.101.3.4.3.17": {"scheme": "ML-DSA", "param": "44"},
	"2.16.840.1.101.3.4.3.18": {"scheme": "ML-DSA", "param": "65"},
	"2.16.840.1.101.3.4.3.19": {"scheme": "ML-DSA", "param": "87"},
	"2.16.840.1.101.3.4.3.20": {"scheme": "SLH-DSA", "param": "SHA2-128s"},
	"2.16.840.1.101.3.4.3.21": {"scheme": "SLH-DSA", "param": "SHA2-128f"},
	"2.16.840.1.101.3.4.3.22": {"scheme": "SLH-DSA", "param": "SHA2-192s"},
	"2.16.840.1.101.3.4.3.23": {"scheme": "SLH-DSA", "param": "SHA2-192f"},
	"2.16.840.1.101.3.4.3.24": {"scheme": "SLH-DSA", "param": "SHA2-256s"},
	"2.16.840.1.101.3.4.3.25": {"scheme": "SLH-DSA", "param": "SHA2-256f"},
	"2.16.840.1.101.3.4.3.26": {"scheme": "SLH-DSA", "param": "SHAKE-128s"},
	"2.16.840.1.101.3.4.3.27": {"scheme": "SLH-DSA", "param": "SHAKE-128f"},
	"2.16.840.1.101.3.4.3.28": {"scheme": "SLH-DSA", "param": "SHAKE-192s"},
	"2.16.840.1.101.3.4.3.29": {"scheme": "SLH-DSA", "param": "SHAKE-192f"},
	"2.16.840.1.101.3.4.3.30": {"scheme": "SLH-DSA", "param": "SHAKE-256s"},
	"2.16.840.1.101.3.4.3.31": {"scheme": "SLH-DSA", "param": "SHAKE-256f"},
	"2.16.840.1.101.3.4.3.32": {"scheme": "ML-DSA", "param": "44", "prehash": true},
	"2.16.840.1.101.3.4.3.33": {"scheme": "ML-DSA", "param": "65", "prehash": true},
	"2.16.840.1.101.3.4.3.34": {"scheme": "ML-DSA", "param": "87", "prehash": true},
	"2.16.840.1.101.3.4.3.35": {"scheme": "SLH-DSA", "param": "SHA2-128s", "prehash": true},
	"2.16.840.1.101.3.4.3.36": {"scheme": "SLH-DSA", "param": "SHA2-128f", "prehash": true},
	"2.16.840.1.101.3.4.3.37": {"scheme": "SLH-DSA", "param": "SHA2-192s", "prehash": true},
	"2.16.840.1.101.3.4.3.38": {"scheme": "SLH-DSA", "param": "SHA2-192f", "prehash": true},
	"2.16.840.1.101.3.4.3.39": {"scheme": "SLH-DSA", "param": "SHA2-256s", "prehash": true},
	"2.16.840.1.101.3.4.3.40": {"scheme": "SLH-DSA", "param": "SHA2-256f", "prehash": true},
	"2.16.840.1.101.3.4.3.41": {"scheme": "SLH-DSA", "param": "SHAKE-128s", "prehash": true},
	"2.16.840.1.101.3.4.3.42": {"scheme": "SLH-DSA", "param": "SHAKE-128f", "prehash": true},
	"2.16.840.1.101.3.4.3.43": {"scheme": "SLH-DSA", "param": "SHAKE-192s", "prehash": true},
	"2.16.840.1.101.3.4.3.44": {"scheme": "SLH-DSA", "param": "SHAKE-192f", "prehash": true},
	"2.16.840.1.101.3.4.3.45": {"scheme": "SLH-DSA", "param": "SHAKE-256s", "prehash": true},
	"2.16.840.1.101.3.4.3.46": {"scheme": "SLH-DSA", "param": "SHAKE-256f", "prehash": true},
	"1.2.840.113549.1.9.16.3.17": {"scheme": "LMS", "param": ""},
}

# Classical asymmetric OIDs. An arc is listed only if everything below it is
# classical. The NIST arc sigAlgs is not: 1 to 16 are DSA, ECDSA and RSA, the
# numbers from 17 on are post-quantum.
classical_asymmetric_arcs := {
	"1.2.840.113549.1.1", # PKCS #1 (RSA)
	"1.2.840.113549.1.3", # PKCS #3 (DH)
	"1.2.840.10040", # X9.57 (DSA)
	"1.2.840.10045", # X9.62 (EC, ECDSA, curves)
	"1.2.840.10046", # X9.42 (DH)
	"1.3.132.0", "1.3.132.1", # SEC (curves, ECDH)
	"1.3.36.3.3.2.8", # Brainpool curves
	"1.3.14.3.2.29", # SHA-1 with RSA
	"1.3.101.110", "1.3.101.111", "1.3.101.112", "1.3.101.113", # X25519 to Ed448
	"1.2.156.10197.1.301", # SM2
} | {sprintf("2.16.840.1.101.3.4.3.%d", [n]) | some n in numbers.range(1, 16)}

symmetric_arcs := {
	"2.16.840.1.101.3.4.1", # AES
	"2.16.840.1.101.3.4.2", # hash functions, HMAC, KMAC
	"1.2.840.113549.1.5", # PKCS #5
	"1.2.840.113549.1.12.1", # PKCS #12 password-based encryption
	"1.2.840.113549.2", # digests and HMAC
	"1.2.840.113549.3", # RC2, RC4, 3DES
	"1.3.14.3.2.7", "1.3.14.3.2.26", # DES-CBC, SHA-1
	"1.3.6.1.4.1.11591.4.11", # scrypt
	"1.2.392.200011.61.1.1.1", # Camellia
	"1.2.410.200046.1.1", # ARIA
	"1.2.410.200004.1.4", # SEED-CBC
}

# ---------------------------------------------------------------------------
# Post-quantum and hybrid schemes
# ---------------------------------------------------------------------------

pq_family_scheme := {
	"ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA", "SLH-DSA": "SLH-DSA",
	"LMS": "LMS", "XMSS": "XMSS",
}

# pq_role: what a scheme is for, in the words of primitive_role.
pq_role := {
	"ML-KEM": "key establishment", "FRODOKEM": "key establishment", "MCELIECE": "key establishment",
	"HQC": "key establishment", "KYBER": "key establishment", "NTRU": "key establishment",
	"ML-DSA": "signature", "SLH-DSA": "signature", "LMS": "signature", "XMSS": "signature",
	"DILITHIUM": "signature", "SPHINCS+": "signature", "FN-DSA": "signature",
}

hbs_suffix_re := `(?:[-/](?:SHA2|SHA-?256|SHAKE(?:128|256)?|[MNHWL]?[0-9]+))*`

prehash_re := `(?:-WITH-(?:SHA-?(?:224|256|384|512)(?:/(?:224|256))?|SHA-?3-(?:224|256|384|512)|SHAKE-?(?:128|256)))?`

# pq_names: complete names of post-quantum schemes (pname spelling).
pq_names := {
	"ML-KEM": `ML-?KEM(?:-?[0-9]+)?`,
	"ML-DSA": concat("", [`(?:HASH-?)?ML-?DSA(?:-?[0-9]+)?`, prehash_re]),
	"SLH-DSA": concat("", [`(?:HASH-?)?SLH-?DSA(?:-(?:SHA2|SHAKE))?(?:-?(?:128|192|256)-?[SF]?)?`, prehash_re]),
	"LMS": concat("", [`(?:LMS|HSS)(?:[-/](?:LMS|HSS))*`, hbs_suffix_re]),
	"XMSS": concat("", [`XMSS(?:\^?-?MT)?(?:[-/]XMSS\^?-?MT)*`, hbs_suffix_re]),
	"FRODOKEM": `E?FRODOKEM(?:-?[0-9]+)?(?:-(?:AES|SHAKE))?`,
	"MCELIECE": `(?:CLASSIC-?)?MCELIECE(?:-?[0-9]+)?F?`,
	"HQC": `HQC(?:-?[0-9]+)?`,
	"KYBER": `(?:CRYSTALS-)?KYBER(?:-?[0-9]+)?(?:-?(?:90S|R3|DRAFT[0-9]+))?`,
	"DILITHIUM": `(?:CRYSTALS-)?DILITHIUM(?:-?[0-9])?(?:-?(?:AES|R3))?`,
	"SPHINCS+": `SPHINCS\+?(?:-(?:SHA2|SHA-?256|SHAKE|SHAKE-?256|HARAKA))?(?:-?(?:128|192|256)[SF]?)?(?:-(?:SIMPLE|ROBUST))?`,
	"FN-DSA": `(?:FN-?DSA|FALCON)(?:-?[0-9]+)?(?:-PADDED)?`,
	"NTRU": `S?NTRU(?:P|LPR|-?PRIME|-?HPS|-?HRSS)?(?:-?[0-9]+)*`,
}

# Classical part of a hybrid name; curves below 250 bits are not accepted.
# hybrid_classical_re matches every classical part, hybrid_part_re only those
# that can serve the purpose of the post-quantum part. Bare RSA, RSA with
# PKCS #1 v1.5 padding and the bare NIST, SEC and Brainpool curves serve both.
hybrid_curve_re := `X25519|X448|ED25519|ED448|CURVE25519|CURVE448|(?:NIST-?)?P-?(?:256|384|521)|SECP(?:256|384|521)R1|SECP256K1|PRIME256V1|BRAINPOOLP(?:256|320|384|512)R1`

hybrid_classical_re := sprintf(`(?:%s|(?:ECDHE?|ECDSA)(?:-(?:%s))?|RSA(?:-?[0-9]+)?(?:-(?:PSS|PKCS1|PKCS15|OAEP))?)`, [hybrid_curve_re, hybrid_curve_re])

weierstrass_re := `(?:NIST-?)?P-?(?:256|384|521)|SECP(?:256|384|521)R1|SECP256K1|PRIME256V1|BRAINPOOLP(?:256|320|384|512)R1`

montgomery_re := `X25519|X448|CURVE25519|CURVE448`

hybrid_part_re := {
	"signature": sprintf(`(?:ED25519|ED448|%s|ECDSA(?:-(?:%s))?|RSA(?:-?[0-9]+)?(?:-(?:PSS|PKCS1|PKCS15))?)`, [weierstrass_re, weierstrass_re]),
	"key establishment": sprintf(`(?:%s|%s|ECDHE?(?:-(?:%s|%s))?|RSA(?:-?[0-9]+)?(?:-(?:OAEP|PKCS1|PKCS15))?)`, [montgomery_re, weierstrass_re, montgomery_re, weierstrass_re]),
}

hybrid_suffix_re := `(?:-SHA-?(?:3-)?(?:256|384|512)|-?DRAFT[0-9]+)?(?:@OPENSSH\.COM)?`

pure_res := {s: sprintf(`^(?:ID-)?%s$`, [re]) | some s, re in pq_names}

hybrid_re(classical, pq) := sprintf(`^(?:ID-)?(?:%s[-+/]?%s|%s[-+/]?%s)%s$`, [classical, pq, pq, classical, hybrid_suffix_re])

hybrid_res := {s: hybrid_re(hybrid_part_re[pq_role[s]], re) | some s, re in pq_names}

any_pair_res := {s: hybrid_re(hybrid_classical_re, re) | some s, re in pq_names}

# Hybrid key agreements of TLS and SSH. Only for these is the family of the
# classical part (ECDH) consistent with a post-quantum name.
registered_hybrids := {
	"X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024",
	"X25519KYBER768DRAFT00", "SECP256R1KYBER768DRAFT00",
	"MLKEM768X25519-SHA256", "MLKEM768NISTP256-SHA256", "MLKEM1024NISTP384-SHA384",
	"SNTRUP761X25519-SHA512", "SNTRUP761X25519-SHA512@OPENSSH.COM",
}

# scheme_token: the letters of a scheme name, found anywhere in the name.
scheme_token := {
	"ML-KEM": `ML-?KEM`, "ML-DSA": `ML-?DSA`, "SLH-DSA": `SLH-?DSA`, "FN-DSA": `FN-?DSA|FALCON`,
	"LMS": `LMS|HSS`, "XMSS": `XMSS`, "FRODOKEM": `FRODOKEM`, "MCELIECE": `MCELIECE`, "HQC": `HQC`,
	"KYBER": `KYBER`, "DILITHIUM": `DILITHIUM`, "SPHINCS+": `SPHINCS`, "NTRU": `NTRU`,
}

pq_token_re := concat("|", [re | some re in scheme_token])

# pq_token: the name contains the letters of a post-quantum scheme. Every
# complete name does; checking this first saves the patterns below for all other
# assets.
pq_token(a) if regex.match(pq_token_re, pname(a))

hybrid_name(a) if {
	pq_token(a)
	some re in hybrid_res
	regex.match(re, pname(a))
}

# mismatched_pair: a post-quantum and a classical scheme of different purpose
# (ECDSA+ML-KEM-768). Such a name is no hybrid.
mismatched_pair(a) if {
	pq_token(a)
	not hybrid_name(a)
	some re in any_pair_res
	regex.match(re, pname(a))
}

name_schemes(a) := {s |
	pq_token(a)
	some res in [pure_res, hybrid_res]
	some s, re in res
	regex.match(re, pname(a))
}

family_schemes(a) := {s | s := pq_family_scheme[family(a)]}

pq_schemes(a) := name_schemes(a) | family_schemes(a)

pq_claimed(a) if count(pq_schemes(a)) > 0

# The name contains a post-quantum scheme as a token but is not one of the
# complete names above ("ECDH-P-192 (pre-ML-KEM-768 legacy)").
pq_mentioned(a) if {
	pq_token(a)
	regex.match(`(?:^|[^A-Z0-9])(?:ML-?KEM|ML-?DSA|SLH-?DSA|FN-?DSA|XMSS|FRODOKEM|(?:CLASSIC-?)?MCELIECE|KYBER|DILITHIUM|SPHINCS|FALCON|HQC|S?NTRU(?:P|LPR|-?PRIME)?)(?:[^A-Z]|$)`, pname(a))
}

# pq_conflict: something about the asset says post-quantum and something else
# contradicts it.
pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	family(a) != ""
	not family_fits_name(a)
}

pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	some c in curve_fields(a)
	not canon_curve(c) in hybrid_curves(a)
}

pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	primitive(a) in symmetric_primitives
}

# A signature scheme is no key establishment and the other way round.
pq_conflict(a) if {
	is_algorithm(a)
	some s in pq_schemes(a)
	primitive_role[primitive(a)] != pq_role[s]
}

# The OID of a classical or symmetric algorithm, or of another post-quantum
# scheme. Another parameter set of the same scheme is handled by pq_params.
pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	oid_below(a, classical_asymmetric_arcs | symmetric_arcs)
}

pq_conflict(a) if {
	is_algorithm(a)
	pq_claimed(a)
	not pq_oids[oid(a)].scheme in pq_schemes(a)
	pq_oids[oid(a)]
}

pq_conflict(a) if {
	is_algorithm(a)
	mismatched_pair(a)
}

pq_conflict(a) if {
	is_algorithm(a)
	not pq_claimed(a)
	pq_mentioned(a)
}

family_fits_name(a) if {
	some s in family_schemes(a)
	s in name_schemes(a)
}

# A name that is no known scheme name does not contradict the family, unless
# it names a classical or a symmetric scheme, or a post-quantum one that is not
# that of the family or serves another purpose.
family_fits_name(a) if {
	count(family_schemes(a)) > 0
	count(name_schemes(a)) == 0
	not names_classical(a)
	not names_symmetric(a)
	not names_other_pq(a)
}

names_other_pq(a) if {
	pq_token(a)
	every s in family_schemes(a) {
		not regex.match(scheme_token[s], pname(a))
	}
}

names_other_pq(a) if {
	pq_token(a)
	some s in family_schemes(a)
	some other, re in scheme_token
	pq_role[other] != pq_role[s]
	regex.match(re, pname(a))
}

family_fits_name(a) if {
	family(a) == "ECDH"
	pname(a) in registered_hybrids
}

hybrid_curves(a) := {canon_curve(c) |
	hybrid_name(a)
	some c in regex.find_n(hybrid_curve_re, pname(a), -1)
}

is_pq(a) if {
	is_algorithm(a)
	pq_claimed(a)
	not pq_conflict(a)
}

# Hybrid: a complete name with one post-quantum and one classical part. This
# shows the combination only, not how keys or signatures are combined.
is_hybrid(a) if {
	is_pq(a)
	hybrid_name(a)
}

# ---------------------------------------------------------------------------
# Names of classical asymmetric schemes
# ---------------------------------------------------------------------------

# names_token: the name contains one of the alternatives as a token (also
# after "with", as in SHA256withRSA). ML-DSA, SLH-DSA and FN-DSA do not count
# as DSA.
names_token(a, alternatives) if {
	n := regex.replace(pname(a), `(?:ML|SLH|FN)-?DSA`, "")
	regex.match(sprintf(`(?:^|[^A-Z0-9]|WITH)(?:%s)(?:[^A-Z]|$)`, [alternatives]), n)
}

names_classical(a) if names_token(a, `RSA(?:SSA|ES)?|ECDHE?|ECDSA|ECIES|ECMQV|EDDSA|ED25519(?:PH|CTX)?|ED448(?:PH)?|EDWARDS(?:25519|448)|X25519|X448|ELGAMAL|FFDHE?|DHE?|DIFFIE-?HELLMAN|DSA`)

# names_symmetric: the name starts with a symmetric scheme and does not mention
# a post-quantum one ("SHA512withMLDSA65" does).
names_symmetric(a) if {
	regex.match(`^(?:ID-)?(?:AES|3?DES|TDEA|TRIPLE-?DES|RC[2456]|ARCFOUR|X?CHACHA|X?SALSA|CAMELLIA|ARIA|SHA|SHAKE|MD|RIPEMD|BLAKE|HMAC|KMAC|CMAC|GMAC|HKDF|PBKDF|SCRYPT|BCRYPT|ARGON)(?:[^A-Z]|$|SHA|CMAC|GMAC|GCM|CCM|CBC|CTR)`, pname(a))
	not pq_token(a)
}

# END shared classification

# BEGIN shared quantum vulnerability (identical in bafin-am-11-2026 and
# nis-cg-roadmap; checked by TestSharedClassification).

# ---------------------------------------------------------------------------
# Classical asymmetric (quantum-vulnerable) schemes
# ---------------------------------------------------------------------------

classical_families := {
	"RSASSA-PKCS1", "RSASSA-PSS", "RSAES-OAEP", "RSAES-PKCS1",
	"ECDSA", "ECDH", "EdDSA", "FFDH", "DSA", "ECIES",
	"ElGamal", "MQV", "X3DH", "BLS",
}

classical_any(a) if family(a) in classical_families

classical_any(a) if regex.match(`^(RSA|ECDSA|ECDH|ECIES|ECMQV|ELGAMAL|DSA($|-)|DH($|-)|FFDH|DHE($|-))`, pname(a))

classical_any(a) if uname(a) in {"X25519", "X448", "ED25519", "ED448", "EDDSA"}

# A classical scheme named elsewhere in the name ("Entrust-RSA-2048",
# "SHA256withRSA"), unless the primitive rules it out.
classical_any(a) if {
	not primitive(a) in symmetric_primitives
	names_classical(a)
}

# Any scheme on an elliptic curve that is not symmetric (SM2, GOST
# signatures, ...).
classical_any(a) if {
	not primitive(a) in symmetric_primitives
	count(curve_fields(a)) > 0
}

# Quantum-vulnerable: classical asymmetric and not (part of) a PQ/hybrid
# scheme. Symmetric ciphers, hashes, MACs and KDFs never match.
quantum_vulnerable(a) if {
	resolved(a)
	not is_pq(a)
	classical_any(a)
}

# ---------------------------------------------------------------------------
# Assets whose quantum vulnerability cannot be assessed
# ---------------------------------------------------------------------------

asymmetric_primitives := {"signature", "key-agree", "pke", "kem"}

# conflicting: name and structured fields contradict each other about being
# post-quantum (also exported to CBOMkit).
conflicting(a) if pq_conflict(a)

symmetric_families := {
	"3DES", "3GPP-XOR", "A5/1", "A5/2", "AES", "ARIA", "Ascon", "BLAKE2",
	"BLAKE3", "Blowfish", "CAMELLIA", "CAST5", "CAST6", "CMAC", "CMEA",
	"ChaCha", "ChaCha20", "DES", "Fortuna", "HC", "HKDF", "HMAC", "IDEA",
	"IKE-PRF", "KMAC", "MD2", "MD4", "MD5", "MILENAGE", "PBES1", "PBES2",
	"PBKDF1", "PBKDF2", "PBMAC1", "Poly1305", "RABBIT", "RC2", "RC4", "RC5",
	"RC6", "RIPEMD", "SEED", "SHA-1", "SHA-2", "SHA-3", "SNOW3G", "SP800-108",
	"Salsa20", "Serpent", "SipHash", "Skipjack", "TUAK", "Twofish",
	"Whirlpool", "Yarrow", "ZUC", "bcrypt",
}

known_symmetric(a) if primitive(a) in symmetric_primitives

known_symmetric(a) if {
	not primitive(a) in asymmetric_primitives
	family(a) in symmetric_families
}

# Canonical names of contract S1 without a usable primitive or family.
known_symmetric(a) if {
	primitive(a) in {"", "unknown", "other"}
	family(a) == ""
	regex.match(`^(?:AES-[0-9]{3}(?:-[A-Z]+)?|SHA-?(?:1|224|256|384|512)|SHA3-(?:224|256|384|512)|MD5|HMAC(?:-SHA-?(?:1|256|384|512))?|CHACHA20-POLY1305|RC4|DES-EDE3-[A-Z]+|PBKDF2(?:-HMAC-SHA-?[0-9]+)?|HKDF(?:-SHA-?[0-9]+)?|SCRYPT|BCRYPT|ARGON2(?:ID|I|D)?|CSPRNG)$`, pname(a))
}

# not_assessed_reason: why the quantum vulnerability of an asset is open;
# undefined for assets that are fully classified.
not_assessed_reason(a) := "the algorithm could not be determined statically" if {
	unresolved(a)
} else := sprintf("the name and the structured fields of %s contradict each other, so it is not treated as post-quantum", [object.get(a, "name", "")]) if {
	conflicting(a)
} else := sprintf("%s is a %s, whose algorithms were not evaluated", [object.get(a, "name", ""), asset_type(a)]) if {
	not is_algorithm(a)
	not classical_any(a)
} else := sprintf("%s is asymmetric but not known as classical or post-quantum, so its quantum vulnerability is open", [object.get(a, "name", "")]) if {
	primitive(a) in asymmetric_primitives
	not is_pq(a)
	not classical_any(a)
} else := sprintf("%s is not a known algorithm, so its quantum vulnerability is open", [object.get(a, "name", "")]) if {
	not is_pq(a)
	not classical_any(a)
	not known_symmetric(a)
}

# END shared quantum vulnerability

# ---------------------------------------------------------------------------
# Elliptic-curve assets
# ---------------------------------------------------------------------------

# ec_asset: a resolved asset of a classical scheme on an elliptic curve.
# Post-quantum and hybrid algorithms are excluded; an asset whose fields
# contradict each other keeps its classical reading (shared block).
ec_asset(a) if {
	resolved(a)
	not is_pq(a)
	not primitive(a) in symmetric_primitives
	shows_ec(a)
}

ec_families := {"ECDSA", "ECDH", "EdDSA", "ECIES", "X3DH", "BLS"}

shows_ec(a) if family(a) in ec_families

shows_ec(a) if count(curve_fields(a)) > 0

shows_ec(a) if names_token(a, `EC|ECDHE?|ECDSA|ECIES|ECMQV|ECGDSA|ECKC?DSA|EDDSA|ED25519|ED448|X25519|X448|X3DH|SM2`)

# "ecdsaWithSHA256": no token boundary after the scheme.
shows_ec(a) if regex.match(`^(?:ECDSA|ECDH|ECIES|ECMQV)`, pname(a))

# A curve name alone, as for the TLS group "secp256r1". The short K- and
# B-names of NIST are too ambiguous for that.
shows_ec(a) if {
	some c in name_curves(a)
	not regex.match(`^[BK][0-9]`, canon_curve(c))
}

# name_curves: the curves named in the asset name, at token boundaries. A hash
# ("ECDSA-SHA-256") or a bare number ("ECDSA-256") is no curve.
name_curves(a) := {m[1] |
	some m in regex.find_all_string_submatch_n(`(?:^|[^A-Z0-9])(X25519|X448|ED25519|ED448|CURVE25519|CURVE448|(?:NIST-?)?[PBK]-?[0-9]{3}|SEC[PT][0-9]{3}[RK][0-9]|PRIME[0-9]{3}V[0-9]|ANSI[PT][0-9]{3}[RK][0-9]|BRAINPOOLP[0-9]{3}[RT]1|FRP256V1|SM2)([A-Z0-9]*)`, pname(a), -1)
	m[2] in {"", "TLS13", "PH", "CTX"}
}

curves(a) := curve_fields(a) | name_curves(a)

# curve_id: the identifier without the registry of the CycloneDX enum
# ("x962/prime256v1").
curve_id(c) := regex.replace(c, `^[^/]*/`, "")

# The name of the curve states 256 bits: the number 256 stands alone in it
# (P-256, secp256r1, prime256v1, secp256k1, brainpoolP256r1).
is_256(c) if regex.match(`(?:^|[^0-9])256(?:[^0-9]|$)`, curve_id(c))

is_curve25519(c) if canon_curve(c) == "CURVE25519"

# The name states some size. In names of pairing-friendly curves (BLS, BN) the
# number is the size of the field, not of the key.
states_size(c) if {
	regex.match(`(?:^|[^0-9])[1-6][0-9]{2}(?:[^0-9]|$)`, curve_id(c))
	not regex.match(`(?i)^(?:BLS|BN|FP[0-9])`, curve_id(c))
}

curves_256(a) := sort({canon_curve(c) | some c in curves(a); is_256(c)})

curves_25519(a) := {c | some c in curves(a); is_curve25519(c)}

curves_without_size(a) := sort({canon_curve(c) |
	some c in curves(a)
	not is_256(c)
	not is_curve25519(c)
	not states_size(c)
})

# undetermined: what is not known about the curve; undefined if all is known.
undetermined(a) := "curve not determined" if {
	count(curves(a)) == 0
} else := sprintf("size of its curve not determined (%s)", [concat(", ", curves_without_size(a))]) if {
	count(curves_without_size(a)) > 0
}

locations(a) := [{"location": object.get(o, "location", ""), "line": object.get(o, "line", 0)} |
	some o in object.get(a, ["evidence", "occurrences"], [])
]

# ---------------------------------------------------------------------------
# Context (docs/plan/F2.md, "Politika girdisi")
# ---------------------------------------------------------------------------

asset_context(a) := object.get(input, ["context", "assets", asset_ref(a)], {})

valid_criticalities := {"none", "normal", "high", "critical"}

# criticality: the asset's context criticality; "normal" without context,
# without an entry for the asset or with an unknown value.
criticality(a) := c if {
	c := object.get(asset_context(a), "criticality", "normal")
	c in valid_criticalities
} else := "normal"
