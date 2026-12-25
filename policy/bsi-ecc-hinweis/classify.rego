# Asset classification and context helpers for the policy on the BSI note on
# elliptic curves.
#
# Predicates work on a single CycloneDX 1.7 component of type
# "cryptographic-asset" as emitted by the pqtrail scanner (contract S1 in
# docs/plan/F1.md). Bundles are loaded independently, so the shared helpers
# are duplicated rather than imported. The second shared block is not used by
# the rules here; `pqtrail export cbomkit` needs its predicates.
package pqtrail.bsi_ecc_hinweis

# BEGIN shared classification (identical in all three policy bundles; checked
# by TestSharedClassification in internal/export/cbomkit).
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

alg(a) := object.get(a, ["cryptoProperties", "algorithmProperties"], {})

asset_ref(a) := object.get(a, "bom-ref", "")

# uname: upper-case name. pname: the same with "_" read as "-".
uname(a) := upper(trim_space(object.get(a, "name", "")))

pname(a) := replace(uname(a), "_", "-")

# family: algorithmFamily in the spelling of the CycloneDX 1.7 enum.
family(a) := object.get(family_spelling, upper(raw), raw) if {
	raw := object.get(alg(a), "algorithmFamily", "")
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

primitive(a) := lower(object.get(alg(a), "primitive", ""))

# CycloneDX primitives that are never asymmetric.
symmetric_primitives := {
	"ae", "block-cipher", "drbg", "hash", "kdf",
	"key-wrap", "mac", "stream-cipher", "xof",
}

asset_type(a) := object.get(a, ["cryptoProperties", "assetType"], "algorithm")

# Certificates, protocols and key material carry free-text names, so nothing
# favourable is derived from them.
is_algorithm(a) if asset_type(a) == "algorithm"

# props: all values of the named property (a name may occur more than once).
props(a, k) := {p.value | some p in object.get(a, "properties", []); p.name == k}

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
	c := object.get(alg(a), k, "")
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
}

# ---------------------------------------------------------------------------
# Post-quantum and hybrid schemes
# ---------------------------------------------------------------------------

pq_family_scheme := {
	"ML-KEM": "ML-KEM", "ML-DSA": "ML-DSA", "SLH-DSA": "SLH-DSA",
	"LMS": "HBS", "XMSS": "HBS",
}

prehash_re := `(?:-WITH-(?:SHA-?(?:224|256|384|512)(?:/(?:224|256))?|SHA-?3-(?:224|256|384|512)|SHAKE-?(?:128|256)))?`

# pq_names: complete names of post-quantum schemes (pname spelling).
pq_names := {
	"ML-KEM": `ML-?KEM(?:-?[0-9]+)?`,
	"ML-DSA": concat("", [`(?:HASH-?)?ML-?DSA(?:-?[0-9]+)?`, prehash_re]),
	"SLH-DSA": concat("", [`(?:HASH-?)?SLH-?DSA(?:-(?:SHA2|SHAKE))?(?:-?(?:128|192|256)-?[SF]?)?`, prehash_re]),
	"HBS": `(?:LMS|HSS|XMSS(?:\^?-?MT)?)(?:[-/](?:LMS|HSS|XMSS\^?MT|SHA2|SHA-?256|SHAKE(?:128|256)?|[MNHWL]?[0-9]+))*`,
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
hybrid_curve_re := `X25519|X448|ED25519|ED448|CURVE25519|CURVE448|(?:NIST-?)?P-?(?:256|384|521)|SECP(?:256|384|521)R1|SECP256K1|PRIME256V1|BRAINPOOLP(?:256|320|384|512)R1`

hybrid_classical_re := sprintf(`(?:%s|(?:ECDHE?|ECDSA)(?:-(?:%s))?|RSA(?:-?[0-9]+)?(?:-(?:PSS|PKCS1|PKCS15|OAEP))?)`, [hybrid_curve_re, hybrid_curve_re])

hybrid_suffix_re := `(?:-SHA-?(?:3-)?(?:256|384|512)|-?DRAFT[0-9]+)?(?:@OPENSSH\.COM)?`

pure_res := {s: sprintf(`^(?:ID-)?%s$`, [re]) | some s, re in pq_names}

hybrid_res := {s: sprintf(`^(?:ID-)?(?:%s[-+/]?%s|%s[-+/]?%s)%s$`, [hybrid_classical_re, re, re, hybrid_classical_re, hybrid_suffix_re]) |
	some s, re in pq_names
}

# Hybrid key agreements of TLS and SSH. Only for these is the family of the
# classical part (ECDH) consistent with a post-quantum name.
registered_hybrids := {
	"X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024",
	"X25519KYBER768DRAFT00", "SECP256R1KYBER768DRAFT00",
	"MLKEM768X25519-SHA256", "MLKEM768NISTP256-SHA256", "MLKEM1024NISTP384-SHA384",
	"SNTRUP761X25519-SHA512", "SNTRUP761X25519-SHA512@OPENSSH.COM",
}

hybrid_name(a) if {
	some re in hybrid_res
	regex.match(re, pname(a))
}

name_schemes(a) := {s | some s, re in pure_res; regex.match(re, pname(a))} | {s |
	some s, re in hybrid_res
	regex.match(re, pname(a))
}

family_schemes(a) := {s | s := pq_family_scheme[family(a)]}

pq_schemes(a) := name_schemes(a) | family_schemes(a)

pq_claimed(a) if count(pq_schemes(a)) > 0

# The name contains a post-quantum scheme as a token but is not one of the
# complete names above ("ECDH-P-192 (pre-ML-KEM-768 legacy)").
pq_mentioned(a) if regex.match(`(?:^|[^A-Z0-9])(?:ML-?KEM|ML-?DSA|SLH-?DSA|FN-?DSA|XMSS|FRODOKEM|(?:CLASSIC-?)?MCELIECE|KYBER|DILITHIUM|SPHINCS|FALCON|HQC|S?NTRU(?:P|LPR|-?PRIME)?)(?:[^A-Z]|$)`, pname(a))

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
# it names a classical scheme.
family_fits_name(a) if {
	count(family_schemes(a)) > 0
	count(name_schemes(a)) == 0
	not names_classical(a)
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

names_classical(a) if names_token(a, `RSA(?:SSA|ES)?|ECDHE?|ECDSA|ECIES|ECMQV|EDDSA|ED25519|ED448|X25519|X448|ELGAMAL|FFDHE?|DHE?|DIFFIE-?HELLMAN|DSA`)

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
