#!/usr/bin/env python3
"""Convert the external corpus labels.json files into pqtrail's measurement format.

usage: convert.py CORPUS_ROOT OUT_DIR

Writes, per sample, OUT_DIR/<sample>/expected.cbom.json (same shape as
corpus/jsts/*/expected.cbom.json, without columns) and OUT_DIR/<sample>/meta.json
(what reporting needs). The corpus is only read. See README.md for the mapping.
"""
import json
import re
import sys
from pathlib import Path

HALVES = ("codex", "gemini")
UNRESOLVED = "UNRESOLVED"

JWS = {
    "HS256": "HMAC-SHA-256", "HS384": "HMAC-SHA-384", "HS512": "HMAC-SHA-512",
    "RS256": "RSASSA-PKCS1-SHA-256", "RS384": "RSASSA-PKCS1-SHA-384",
    "RS512": "RSASSA-PKCS1-SHA-512",
    "PS256": "RSA-PSS-SHA-256", "PS384": "RSA-PSS-SHA-384", "PS512": "RSA-PSS-SHA-512",
    "ES256": "ECDSA-P-256", "ES384": "ECDSA-P-384", "ES512": "ECDSA-P-521",
    "ES256K": "ECDSA-secp256k1", "EdDSA": "Ed25519",
}

# (pattern on the labelled algorithm, replacement); first full match wins.
NAME_RULES = [
    (r"EdDSA/Ed25519", "Ed25519"),
    (r"(ECDH|ECDSA)/(P-\d+|secp256k1)", r"\1-\2"),
    (r"ECDSA/SHA-?\d+", "ECDSA"),  # the call names no curve: family-level name
    (r"HMAC-SHA-?512-256", "HMAC-SHA-512-256"),
    (r"HMAC-SHA-?(1|256|384|512)", r"HMAC-SHA-\1"),
    (r"PBKDF2-SHA-?(1|256|384|512)", r"PBKDF2-HMAC-SHA-\1"),
    (r"HKDF-SHA-?(1|256|384|512)", r"HKDF-SHA-\1"),
    (r"argon2(id|i|d)", r"Argon2\1"),
    (r"RSA-OAEP(-SHA-?\d+)?", "RSA-OAEP"),  # CONVENTIONS has no hash-suffixed OAEP name
    (r"RSA-PSS-SHA-?(\d+)", r"RSA-PSS-SHA-\1"),
    (r"UUIDv4(/CSPRNG)?", "CSPRNG"),
]


def library(api):
    if re.match(r"(globalThis\.)?crypto\.(subtle\.|getRandomValues|randomUUID)", api):
        if api.startswith("globalThis.") or ".subtle." in api or api.endswith("getRandomValues"):
            return "webcrypto"
        return "node:crypto"
    head = api.split(".")[0]
    if head == "crypto":
        return "node:crypto"
    if api.startswith("@noble/"):
        return "/".join(api.split(".")[0].split("/")[:2])
    if head.startswith("crypto-js"):
        return "crypto-js"
    if head in ("libsodium", "libsodium-wrappers"):
        return "libsodium-wrappers"
    if head in ("tls", "https"):
        return "node:" + head
    return head


def canonical_names(u):
    """pqtrail name(s) of one label. More than one for composite constructs."""
    alg, api = u["algorithm"], u["api"]
    if not u["resolved"] or alg is None:
        return [UNRESOLVED]
    if re.match(r"tweetnacl\.box(\.open)?$", api) and "XSalsa20" in alg:
        return ["X25519", "XSalsa20-Poly1305"]  # CONVENTIONS 10.3: box gives both
    if alg in JWS:
        return [JWS[alg]]
    if re.fullmatch(r"RSA-SHA-?\d+", alg):
        return ["RSASSA-PKCS1-SHA-" + alg.split("SHA")[1].lstrip("-")]
    if alg == "RSA" and u.get("keySizeBits"):
        return ["RSA-%d" % u["keySizeBits"]]
    for pattern, repl in NAME_RULES:
        m = re.fullmatch(pattern, alg)
        if m:
            return [m.expand(repl)]
    return [alg]


# pqtrail name -> primitive, from the tables of CONVENTIONS sections 4 and 10.2.
PRIMITIVES = [
    (r"MD5|SHA-\d+|SHA3-\d+|BLAKE2[bs](-\d+)?|BLAKE3", "hash"),
    (r"HMAC.*", "mac"),
    (r"AES(-\d+)?-(GCM|CCM)|.*Poly1305", "ae"),
    (r"AES(-\d+)?-KW", "key-wrap"),
    (r"AES(-\d+)?-(CBC|CTR|ECB)|DES.*", "block-cipher"),
    (r"RSA(-\d+)?|RSA-OAEP", "pke"),
    (r"RSASSA-PKCS1.*|RSA-PSS.*|ECDSA.*|Ed25519", "signature"),
    (r"ECDH.*|X25519|DH-\d+", "key-agree"),
    (r"PBKDF2.*|HKDF.*|scrypt|bcrypt|Argon2.*|BLAKE2b-KDF", "kdf"),
    (r"CSPRNG", "drbg"),
]


def primitive(name, u):
    if name != UNRESOLVED:
        for pattern, prim in PRIMITIVES:
            if re.fullmatch(pattern, name):
                return prim
    # CONVENTIONS section 5, column "primitive if UNRESOLVED": the API does not fix it.
    if name == UNRESOLVED and re.search(
            r"createCipheriv$|createDecipheriv$|^jsonwebtoken\.|^jose\.", u["api"]):
        return "unknown"
    return u["primitive"]  # other UNRESOLVED, and names CONVENTIONS does not list


def properties_of(name, prim):
    """cryptoProperties.algorithmProperties; informative, not part of the match key."""
    p = {"primitive": prim}
    for pattern, family in [
        (r"SHA-(256|384|512)", "SHA-2"), (r"HMAC.*", "HMAC"), (r"AES.*", "AES"),
        (r"ECDSA.*", "ECDSA"), (r"ECDH.*|X25519", "ECDH"), (r"Ed25519", "EdDSA"),
        (r"RSASSA-PKCS1.*", "RSASSA-PKCS1"), (r"RSA-PSS.*", "RSASSA-PSS"),
        (r"RSA-OAEP", "RSAES-OAEP"), (r"PBKDF2.*", "PBKDF2"), (r"HKDF.*", "HKDF"),
        (r"MD5|SHA-1|bcrypt|BLAKE3", None),
    ]:
        if re.fullmatch(pattern, name):
            p["algorithmFamily"] = family or name
            break
    size = re.fullmatch(r"(?:SHA-|AES-|RSA-)(\d{3,})(?:-\w+)?", name)
    if size:
        p["parameterSetIdentifier"] = size.group(1)
    mode = re.fullmatch(r"AES(?:-\d+)?-(GCM|CBC|CTR|ECB)", name)
    if mode:
        p["mode"] = mode.group(1).lower()
    curve = re.search(r"(P-\d+|secp256k1)$", name)
    if curve:
        c = curve.group(1)
        p["ellipticCurve"] = ("nist/" if c.startswith("P-") else "secg/") + c
    elif name in ("Ed25519", "X25519"):
        p["ellipticCurve"] = "other/" + ("Ed25519" if name == "Ed25519" else "Curve25519")
    return p


def api_id(api):
    api = re.sub(r"^(globalThis\.)?crypto\.(subtle\.|getRandomValues)", r"webcrypto.\2", api)
    return re.sub(r"^crypto\.", "node:crypto.", api)


def convention_alternative(u, name):
    """Where CONVENTIONS.md would label this usage differently in substance.

    Never changes the label; match.py reports these apart from the headline.
    """
    api = u["api"]
    if api.endswith("randomUUID"):
        return "not-counted"
    if api.endswith("subtle.importKey") and u["algorithm"] in ("PBKDF2", "HKDF"):
        return "not-counted"
    if api in ("crypto.createSign", "crypto.createVerify") and re.fullmatch(r"SHA-\d+", name):
        return UNRESOLVED
    if api.endswith("subtle.generateKey") and name.startswith("RSA-") and u.get("keySizeBits"):
        return "RSA-%d" % u["keySizeBits"]
    if api == "argon2.verify" and not u["resolved"]:
        return "Argon2"
    return None


def convert_sample(half, sample_dir, out_dir):
    doc = json.loads((sample_dir / "labels.json").read_text())
    sample = doc["sample"]
    if sample != sample_dir.name:
        sys.exit("sample id %r does not match folder %s" % (sample, sample_dir))
    labels = []
    for index, u in enumerate(doc["usages"]):
        names = canonical_names(u)
        for name in names:
            labels.append({
                "file": u["file"], "line": u["line"], "name": name,
                "primitive": primitive(name, u), "resolved": name != UNRESOLVED,
                "api": u["api"], "library": library(u["api"]),
                "isTestCode": u["isTestCode"],
                "origAlgorithm": u["algorithm"], "origPrimitive": u["primitive"],
                "origResolved": u["resolved"], "origIndex": index,
                "split": len(names) > 1,
                "outsideConventions": u["api"].split(".")[0] in ("tls", "https"),
                "conventionAlternative": convention_alternative(u, name),
            })

    components = {}
    for lab in sorted(labels, key=lambda x: (x["file"], x["line"], x["name"])):
        resolution = "resolved" if lab["resolved"] else "unresolved"
        key = (lab["name"], lab["primitive"], resolution)
        comp = components.get(key)
        if comp is None:
            ref = "crypto:%s-%s" % (lab["name"].lower(), lab["primitive"])
            comp = components[key] = {
                "type": "cryptographic-asset", "bom-ref": ref, "name": lab["name"],
                "cryptoProperties": {
                    "assetType": "protocol" if lab["primitive"] == "protocol" else "algorithm",
                    "algorithmProperties": properties_of(lab["name"], lab["primitive"]),
                },
                "evidence": {"occurrences": []},
                "properties": [{"name": "pqtrail:resolution", "value": resolution}],
            }
        context = api_id(lab["api"]) + (" pqtrail:context=test" if lab["isTestCode"] else "")
        comp["evidence"]["occurrences"].append(
            {"location": lab["file"], "line": lab["line"], "additionalContext": context})
        prop = {"name": "pqtrail:api", "value": api_id(lab["api"])}
        if prop not in comp["properties"]:
            comp["properties"].append(prop)

    cbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": "app:root", "name": sample}},
        "components": [{"type": "file", "bom-ref": "file:" + f, "name": f}
                       for f in sorted({lab["file"] for lab in labels})]
        + list(components.values()),
    }
    meta = {
        "sample": sample, "half": half, "sourceRoot": str(sample_dir.resolve()),
        "labels": labels, "traps": doc["traps"],
    }
    target = out_dir / sample
    target.mkdir(parents=True, exist_ok=True)
    (target / "expected.cbom.json").write_text(json.dumps(cbom, indent=2) + "\n")
    (target / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    return len(labels), len(doc["traps"])


def main(argv):
    if len(argv) != 3:
        sys.exit(__doc__)
    root, out = Path(argv[1]).resolve(), Path(argv[2]).resolve()
    if out == root or root in out.parents:
        sys.exit("refusing to write inside the corpus")
    seen, labels, traps = set(), 0, 0
    for half in HALVES:
        for path in sorted((root / half / "samples").glob("*/labels.json")):
            if path.parent.name in seen:
                sys.exit("duplicate sample id " + path.parent.name)
            seen.add(path.parent.name)
            n, t = convert_sample(half, path.parent, out)
            labels, traps = labels + n, traps + t
    if not seen:
        sys.exit("no samples under " + str(root))
    print("%d samples, %d labels, %d traps -> %s" % (len(seen), labels, traps, out))


if __name__ == "__main__":
    main(sys.argv)
