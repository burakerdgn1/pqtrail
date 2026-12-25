"""Name normalisation: what is the same, what stays different."""
import hashlib
import itertools
import json
import unittest

from support import REPO

from names import MAPPING, UNRESOLVED, Mapping

M = Mapping()


def alg(name, oid=None, **props):
    return M.algorithm(name, props, oid)


def param(name, size=None, **props):
    if size:
        props["parameterSetIdentifier"] = size
    return alg(name, **props)


# canonical name: other ways to write it
SAME = {
    "MD5": ["md5", "MD-5", alg("1.2.840.113549.2.5"), alg("x", oid="1.2.840.113549.2.5")],
    "SHA-1": ["sha1", "SHA1", "SHA_1", alg("?", oid="1.3.14.3.2.26")],
    "SHA-256": ["sha256", "SHA256", "SHA2-256", "id-sha256", "SHA-256 ", param("SHA-2", "256"),
                param("sha2", "256"), alg("2.16.840.1.101.3.4.2.1"),
                alg("urn:oid:2.16.840.1.101.3.4.2.1"), alg("OID.2.16.840.1.101.3.4.2.1")],
    "SHA-512-256": ["SHA-512/256", "sha512-256"],
    "SHA3-256": ["sha3-256", "SHA-3-256", param("SHA-3", "256")],
    "HMAC-SHA-256": ["HmacSHA256", "hmac-sha256", "HMAC_SHA256", "hmacWithSHA256", "HS256",
                     "HMAC(SHA-256)", param("HMAC-SHA256", "256"), alg("x", "1.2.840.113549.2.9")],
    "AES-128-GCM": ["aes-128-gcm", "AES128-GCM", "AES_128_GCM", "id-aes128-GCM", "AES-GCM-128",
                    "A128GCM", param("AES", "128", mode="gcm"), param("AES-128", mode="gcm"),
                    param("AES-GCM", "128 bits"), alg("2.16.840.1.101.3.4.1.6"),
                    alg("AES", "2.16.840.1.101.3.4.1.6")],
    "AES-256-CBC": ["aes-256-cbc", "AES256/CBC/PKCS5Padding", "AES-256-CBC-PKCS7",
                    param("AES/CBC/PKCS7Padding", "256"),
                    param("aes", "256", mode="CBC", padding="pkcs7")],
    "AES-GCM": ["AES/GCM/NoPadding", param("AES", mode="gcm"), param("AES-GCM", mode="other")],
    "AES-256-KW": ["A256KW", "aes256-wrap", "id-aes256-wrap"],
    "DES-EDE3-CBC": ["des-ede3-cbc", "3DES-CBC", "TripleDES-CBC", param("3DES", mode="cbc"),
                     param("3DES", "168", mode="cbc")],
    "RC4": ["rc4", "ARC4", "ARCFOUR"],
    "ChaCha20-Poly1305": ["chacha20-poly1305", "CHACHA20_POLY1305", "ChaCha20Poly1305"],
    "RSA-2048": ["RSA2048", "rsa-2048", param("rsaEncryption", "2048"), param("RSA", "2048"),
                 param("RSA", "2048", padding="oaep", algorithmFamily="RSAES-OAEP"),
                 alg("rsaEncryption", "1.2.840.113549.1.1.1", parameterSetIdentifier="2048")],
    "RSA-OAEP": ["RSAES-OAEP", "rsa_oaep", param("RSA", padding="oaep"),
                 param("RSA", algorithmFamily="RSAES-OAEP"), alg("RSA", "1.2.840.113549.1.1.7")],
    "RSAES-PKCS1": ["RSAES-PKCS1-v1_5", "RSA1_5",
                    param("RSA", padding="pkcs1v15", primitive="pke")],
    "RSASSA-PKCS1-SHA-256": ["RSA-SHA256", "sha256WithRSAEncryption", "SHA256withRSA", "RS256",
                             "RSASSA-PKCS1-v1_5-SHA-256", "RSA+SHA256", "rsa_pkcs1_sha256",
                             alg("RSA", "1.2.840.113549.1.1.11")],
    "RSASSA-PKCS1": ["RSASSA-PKCS1-v1_5", param("RSA", padding="pkcs1v15", primitive="signature")],
    "RSA-PSS-SHA-256": ["RSASSA-PSS-SHA256", "PS256", "rsa_pss_rsae_sha256", "RSA-PSS+SHA256",
                        "SHA256withRSAandMGF1"],
    "RSA-PSS": ["RSASSA-PSS", "id-RSASSA-PSS", param("RSA", algorithmFamily="RSASSA-PSS")],
    "ECDSA-P-256": ["ECDSA-P256", "ECDSA-secp256r1", "ECDSA_prime256v1", "ES256",
                    "ecdsa_secp256r1_sha256", "ECDSA-P-256-SHA-256", "EC-P256",
                    param("ECDSA", ellipticCurve="nist/P-256"),
                    param("ECDSA", ellipticCurve="secg/secp256r1"),
                    param("ECDSA", curve="prime256v1"), param("ecdsa", curve="1.2.840.10045.3.1.7"),
                    alg("ECDSA", "1.2.840.10045.3.1.7"),
                    alg("id-ecPublicKey", "1.2.840.10045.2.1", curve="x962/prime256v1")],
    "ECDSA-secp256k1": ["ES256K", param("ECDSA", curve="secp256k1")],
    "ECDSA-SHA-256": ["SHA256withECDSA", "ecdsa-with-SHA256", alg("?", "1.2.840.10045.4.3.2")],
    "ECDH-P-384": ["ECDH-secp384r1", "ecdh_p384", param("ECDH", ellipticCurve="nist/P-384")],
    "ECDH": ["ECDH-ES", "ECDH-ES+A128KW"],
    "X25519": ["x25519", "Curve25519", param("ECDH", ellipticCurve="other/Curve25519"),
               param("X25519", curve="x25519"), alg("1.3.101.110")],
    "Ed25519": ["ed25519", "EdDSA/Ed25519", param("EdDSA", ellipticCurve="other/Ed25519"),
                param("Ed25519", "255"), alg("1.3.101.112")],
    "DH-2048": ["DiffieHellman-2048", param("DH", "2048"), param("FFDH", "2048")],
    "PBKDF2-HMAC-SHA-256": ["PBKDF2-SHA256", "PBKDF2WithHmacSHA256", "pbkdf2_hmac_sha256",
                            "PBES2-HS256+A128KW"],
    "HKDF-SHA-256": ["hkdf-sha256", "HKDF-HMAC-SHA256"],
    "ML-KEM-768": ["mlkem768", param("ML-KEM", "768")],
    "ML-DSA-65": ["ML-DSA-65", param("mldsa", "65")],
    "P-256": ["secp256r1", "prime256v1", "p-256", "nistP256"],
    "TLS 1.2": ["TLSv1.2", "TLS1.2", "tls_1_2", "TLSv1_2"],
    "TLS 1.0": ["TLSv1", "TLSv1.0"],
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": [
        "ECDHE-RSA-AES128-GCM-SHA256", "tls_ecdhe_rsa_with_aes_128_gcm_sha256",
        "TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256"],
}

# pairs that must never become the same name
DIFFERENT = [
    ("SHA-256", "SHA-512"), ("SHA-256", "SHA-512-256"), ("SHA-256", "SHA3-256"),
    ("SHA-256", "SHA-2"), ("SHA-1", "SHA-256"),
    ("SHA3-256", "Keccak-256"), ("SHA-256", "HMAC-SHA-256"), ("HMAC-SHA-256", "HMAC-SHA-512"),
    ("HMAC-SHA-256", "HMAC"), ("BLAKE2b-256", "BLAKE2b-512"), ("BLAKE2b-256", "BLAKE2s-256"),
    ("AES-128-GCM", "AES-256-GCM"), ("AES-128-GCM", "AES-128-CBC"), ("AES-128-GCM", "AES-GCM"),
    ("AES-128-GCM", "AES-128"), ("AES-GCM", "AES-GCM-SIV"), ("AES-128-CFB", "AES-128-CFB8"),
    (param("AES", "128", mode="gcm"), param("AES", "256", mode="gcm")),
    (param("AES", "128", mode="gcm"), param("AES", "128", mode="cbc")),
    ("DES-EDE3-CBC", "DES-CBC"), ("DES-EDE3-CBC", "des-ede-cbc"),
    ("DES-EDE3-CBC", param("3DES-CBC", "112")), ("DES-EDE3-CBC", "DESede/CBC"),
    ("ChaCha20-Poly1305", "XChaCha20-Poly1305"), ("ChaCha20-Poly1305", "ChaCha20"),
    ("RSA-2048", "RSA-1024"), ("RSA-2048", "RSA"), ("RSA-2048", "RSA-OAEP"),
    ("RSA-OAEP", "RSAES-PKCS1"), ("RSA-OAEP-SHA-1", "RSA-OAEP-SHA-256"),
    ("RSA-SHA256", "RSA-PSS-SHA256"), ("RSA-SHA256", "RSA-SHA512"), ("RSA-SHA256", "RSA"),
    ("RSA", param("RSA", padding="pkcs1v15", primitive="signature")),
    ("ECDSA-P-256", "ECDSA-P-384"), ("ECDSA-P-256", "ECDSA-secp256k1"), ("ECDSA-P-256", "ECDSA"),
    ("ECDSA-P-256", "ECDH-P-256"), ("ECDSA-P-256-SHA-384", "ECDSA-P-256"),
    (param("ECDSA", curve="P-256"), param("ECDSA", curve="secp256k1")),
    ("ECDSA-brainpoolP256r1", "ECDSA-P-256"), ("ECDH", "ECDHE"), ("ECDH-P-256", "X25519"),
    ("Ed25519", "Ed448"), ("Ed25519", "EdDSA"), ("Ed25519", "X25519"),
    ("DH-2048", "DH-4096"), ("DH-2048", "DSA-2048"),
    ("PBKDF2-SHA256", "PBKDF2-SHA512"), ("PBKDF2-SHA256", "PBKDF2"), ("HKDF-SHA-256", "HKDF"),
    ("Argon2id", "Argon2i"), ("ML-KEM-768", "ML-KEM-1024"), ("ML-KEM-768", "Kyber-768"),
    ("ML-DSA-65", "Dilithium3"), ("A128GCM", "A256GCM"), ("A128CBC-HS256", "AES-128-CBC"),
    ("TLS 1.2", "TLS 1.3"), ("TLS 1.2", "TLS"), ("TLS 1.2", "DTLS 1.2"), ("TLS 1.0", "SSL 3.0"),
    ("ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256"),
    ("ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA256"),
    ("AES128-SHA", "AES256-SHA"), ("P-256", "P-384"), ("FooCipher-128", "FooCipher-256"),
    (alg("1.23.4.5"), alg("12.3.4.5")),
]

NO_API = "node:crypto.createCipheriv"


def named(value):
    return alg(value) if isinstance(value, str) else value


class Names(unittest.TestCase):
    def test_same(self):
        for canonical, others in SAME.items():
            for other in [canonical] + others:
                got = named(other)
                self.assertEqual(got.canonical, canonical, (got.raw, got.details))
                self.assertIn(M.relation(named(canonical), got, NO_API),
                              ("identical", "normalised"))

    def test_different(self):
        for a, b in DIFFERENT:
            a, b = named(a), named(b)
            self.assertNotEqual(a.canonical, b.canonical, (a.raw, b.raw))
            for x, y in ((a, b), (b, a)):
                self.assertNotIn(M.relation(x, y, NO_API), ("identical", "normalised"),
                                 (x.raw, y.raw))

    def test_canonical_names_differ_from_each_other(self):
        for a, b in itertools.combinations(SAME, 2):
            self.assertIsNone(M.relation(named(a), named(b), NO_API), (a, b))

    def test_idempotent(self):
        def again(name):
            if name.algorithm == "cipher-suite":
                return M.suite(name.canonical, True)
            return (M.protocol if name.category == "tls" else M.algorithm)(name.canonical)

        names = [named(x) for k, v in SAME.items() for x in [k] + v]
        names += [named(x) for pair in DIFFERENT for x in pair]
        names += [M.algorithm(x) for x in ("Foo Bar-12", "id-id-x", "", "TLS_FOO", "?", "Kyber")]
        names += [M.protocol("x", "tls", v) for v in ("1.2", "TLSv1.3", "1.2, 1.3", "9")]
        names += [M.protocol("x", "ipsec"), M.protocol("SSLv3", "tls", "3.0")]
        names += [M.suite("ADH-AES128-SHA", True), M.suite("made-up suite", True)]
        for name in names:
            self.assertEqual(again(name).canonical, name.canonical, name.raw)

    def test_corpus_names_are_canonical_already(self):
        """The label vocabulary of corpus/jsts is the target spelling."""
        for path in sorted((REPO / "corpus" / "jsts").glob("*/expected.cbom.json")):
            for comp in json.loads(path.read_text())["components"]:
                crypto = comp.get("cryptoProperties", {})
                if crypto.get("assetType") == "algorithm" and comp["name"] != UNRESOLVED:
                    got = M.algorithm(comp["name"], crypto["algorithmProperties"])
                    self.assertEqual((got.canonical, got.notes), (comp["name"], []), path)
                    self.assertNotEqual(got.category, "other")

    def test_every_rule_and_alias_is_reachable_and_unambiguous(self):
        for kind, table in M.data["tokens"].items():
            aliases = [a for names in table.values() for a in names]
            self.assertEqual(len(aliases), len(set(aliases)), kind)
        for oid, name in M.data["oids"].items():
            self.assertEqual(alg(oid).canonical, name)
        for rule in M.data["rules"]:
            self.assertIn(rule["algorithm"], M.algorithms)

    def test_name_wins_over_contradicting_properties(self):
        name = param("AES-128-GCM", "256")
        self.assertEqual(name.canonical, "AES-128-GCM")
        self.assertEqual(len(name.notes), 1)
        self.assertEqual(len(alg("MD5", "1.3.14.3.2.26").notes), 1)

    def test_details_without_a_place_are_kept_and_compared(self):
        a, b = param("RSASSA-PKCS1-SHA-256", "2048"), param("RSASSA-PKCS1-SHA-256", "4096")
        self.assertEqual(a.extra, {"size": "2048"})
        self.assertIsNone(M.relation(a, b, NO_API))
        self.assertEqual(M.relation(a, alg("RSASSA-PKCS1-SHA-256"), NO_API), "identical")
        self.assertIsNone(M.relation(param("Foo", "1"), param("Foo", "2"), NO_API))

    def test_unresolved(self):
        for name in ("UNRESOLVED", "unknown", "Undetermined"):
            self.assertEqual(alg(name).canonical, UNRESOLVED)
        self.assertEqual(alg("unknown", "1.2.840.113549.2.5").canonical, "MD5")
        self.assertEqual(M.relation(alg("UNRESOLVED"), alg("unknown"), ""), "identical")
        for name in ("SHA-256", "", "TLS", "foo"):
            self.assertIsNone(M.relation(alg("UNRESOLVED"), alg(name), "webcrypto.subtle.sign"))

    def test_hostile_names(self):
        for text in ("A" * 100000, "1." * 50000 + "1", "aes" * 50000, " " * 100000 + "x",
                     "\ud800", "\x00\x1b[31m", "TLS_" + "A_" * 50000 + "WITH_"):
            alg(text), M.protocol(text, text, text), M.suite(text, True)
            alg("AES", text, parameterSetIdentifier=text, mode=text, curve=text)


class Protocols(unittest.TestCase):
    def test_versions(self):
        for args in (("TLS 1.2", "tls", "1.2"), ("TLSv1.2", "tls"), ("TLS", "tls", "TLSv1.2"),
                     ("x", "tls", "1.2"), ("TLS", None, "1.2"), ("TLSv1.2",),
                     ("TLS", "tls", "TLS 1.2"), ("TLSv1.2", "other")):
            self.assertEqual(M.protocol(*args).canonical, "TLS 1.2", args)
        self.assertEqual(M.protocol("server settings", "tls").canonical, "TLS")
        self.assertEqual(M.protocol("SSLv3", "tls", "3.0").canonical, "SSL 3.0")
        self.assertNotEqual(M.protocol("x", "tls", "1.2").canonical,
                            M.protocol("x", "dtls", "1.2").canonical)

    def test_property_wins_over_name(self):
        name = M.protocol("TLSv1.3", "tls", "1.2")
        self.assertEqual((name.canonical, len(name.notes)), ("TLS 1.2", 1))

    def test_suites(self):
        for openssl, iana in {
                "AES128-SHA": "TLS_RSA_WITH_AES_128_CBC_SHA",
                "DES-CBC3-SHA": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                "EDH-RSA-DES-CBC3-SHA": "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
                "ADH-AES128-SHA": "TLS_DH_anon_WITH_AES_128_CBC_SHA",
                "ECDHE-RSA-CHACHA20-POLY1305": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305":
                    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
                "SSL_RSA_WITH_RC4_128_SHA": "TLS_RSA_WITH_RC4_128_SHA",
                "tls_aes_256_gcm_sha384": "TLS_AES_256_GCM_SHA384",
                "MADE-UP": "MADE_UP"}.items():
            self.assertEqual(M.suite(openssl, in_suite_list=True).canonical, iana)
        self.assertIsNone(M.suite("MADE-UP"))

    def test_suite_table_is_the_scanner_table(self):
        """Same OpenSSL names as scanners/jsts/src/tls-suites.ts, which writes the labels' form."""
        source = (REPO / "scanners" / "jsts" / "src" / "tls-suites.ts").read_text()
        for openssl, iana in M.data["cipherSuites"]["bulk"].items():
            self.assertIn("'%s': '%s'," % (openssl, iana), source)
        for openssl, iana in M.data["cipherSuites"]["exchange"].items():
            self.assertIn("['%s', '%s']," % (openssl, iana), source)


class FamilyLevel(unittest.TestCase):
    CASES = [
        ("webcrypto.subtle.encrypt", "AES-256-GCM", "AES-GCM"),
        ("webcrypto.subtle.importKey", "AES-128-KW", "AES-KW"),
        ("webcrypto.subtle.sign", "HMAC-SHA-256", "HMAC"),
        ("webcrypto.subtle.verify", "ECDSA-P-256", "ECDSA"),
        ("webcrypto.subtle.sign", "RSA-PSS-SHA-256", "RSA-PSS"),
        ("webcrypto.subtle.sign", "RSASSA-PKCS1-SHA-256", "RSASSA-PKCS1"),
        ("crypto-js.AES.encrypt", "AES-256-CBC", "AES-CBC"),
        ("node-forge.cipher.createCipher", "AES-256-CBC", "AES-CBC"),
        ("@noble/hashes/blake2.blake2b", "BLAKE2b-256", "BLAKE2b"),
        ("webcrypto.subtle.deriveBits", "ECDH-P-256", "ECDH"),
    ]

    def test_only_where_v1_allowed_it(self):
        for api, long, short in self.CASES:
            for a, b in ((long, short), (short, long)):
                self.assertEqual(M.relation(alg(a), alg(b), api), "family-level", (api, a, b))
                for other in ("node:crypto.createCipheriv", "webcrypto.subtle.generateKey", "",
                              "node:crypto.createHmac", "jose.SignJWT.setProtectedHeader"):
                    self.assertIsNone(M.relation(alg(a), alg(b), other), (other, a, b))

    def test_never_across_different_details(self):
        for api, a, b in (
                ("webcrypto.subtle.encrypt", "AES-128-GCM", "AES-256-GCM"),
                ("webcrypto.subtle.encrypt", "AES-GCM", "AES-128-CBC"),
                ("webcrypto.subtle.encrypt", "AES-128-GCM", "AES"),
                ("webcrypto.subtle.encrypt", "AES-128-GCM", "AES-128"),
                ("webcrypto.subtle.sign", "HMAC-SHA-256", "HMAC-SHA-512"),
                ("webcrypto.subtle.sign", "PBKDF2-SHA256", "PBKDF2"),
                ("webcrypto.subtle.sign", "ECDSA-P-256", "ECDH"),
                # v1 accepted two different curves at derive calls; v2 does not
                ("webcrypto.subtle.deriveBits", "ECDH-P-256", "ECDH-P-384"),
                ("webcrypto.subtle.deriveBits", "AES-128-GCM", "AES-GCM")):
            self.assertIsNone(M.relation(alg(a), alg(b), api), (a, b))
            self.assertIsNone(M.relation(alg(b), alg(a), api), (a, b))

    def test_same_api_and_family_lists_as_v1(self):
        import compat_v1
        self.assertEqual(M.family_apis.pattern, compat_v1.PARAMETER_NOT_IN_CALL.pattern)
        self.assertEqual([(p.pattern, f) for p, f in M.families], compat_v1.FAMILY)

    def test_hash_that_conventions_names_do_not_carry(self):
        for with_hash, without in (("RSA-OAEP-256", "RSA-OAEP"), ("SHA384withECDSA", "ECDSA"),
                                   ("ECDSA-P-256-SHA-384", "ECDSA-P-256")):
            for a, b in ((with_hash, without), (without, with_hash)):
                self.assertEqual(M.relation(alg(a), alg(b), ""), "hash-not-in-conventions")
        for a, b in (("RSA-OAEP-256", "RSA-OAEP-512"), ("SHA384withECDSA", "SHA256withECDSA"),
                     ("RSA-PSS-SHA-256", "RSA-PSS"), ("SHA384withECDSA", "ECDSA-P-384")):
            self.assertIsNone(M.relation(alg(a), alg(b), ""), (a, b))


class MappingFile(unittest.TestCase):
    def test_version_and_hash(self):
        self.assertEqual((M.version, M.date), ("2", "2026-12-24"))
        self.assertEqual(M.sha256, hashlib.sha256(MAPPING.read_bytes()).hexdigest())
        self.assertEqual(MAPPING.name, "mapping-v2.json")
        self.assertEqual(set(M.data["assetTypes"]), {
            "algorithm", "protocol", "related-crypto-material", "certificate"})


if __name__ == "__main__":
    unittest.main()
