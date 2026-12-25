"""Name rules and input reading of tools/extcorpus/match.py, for --compat v1.

Copied on purpose, quirks included; tests/test_golden_v1.py compares every figure with the
real script. Do not improve anything here.
"""
import re

from names import UNRESOLVED, Name
from reader import api_of, library_of, member, occurrences, property_values

# Explicit aliases, on top of ignoring case, "-", "_" and "/".
ALIASES = [
    (r"eddsaed25519|ed25519", "ed25519"),
    (r"pbkdf2(?:hmac)?(sha\d+)", r"pbkdf2\1"),
    (r"(?:rsasha|rsassapkcs1(?:v15)?sha)(\d+)", r"rsassapkcs1sha\1"),
]
FAMILY = [
    (r"AES-\d+-(GCM|CBC|CTR|KW)", r"AES-\1"),
    (r"HMAC-SHA-\d+", "HMAC"),
    (r"(ECDSA|ECDH)-(P-\d+|secp256k1)", r"\1"),
    (r"(RSA-PSS|RSASSA-PKCS1)-SHA-\d+", r"\1"),
    (r"BLAKE2b-\d+", "BLAKE2b"),
]
PARAMETER_NOT_IN_CALL = re.compile(
    r"subtle\.(encrypt|decrypt|sign|verify|importKey|wrapKey|unwrapKey)$"
    r"|^crypto-js\.AES\.|^node-forge\.cipher\.|^@noble/hashes[\w/]*\.blake2b$")


def spelling(name):
    s = re.sub(r"[-_/]", "", name.lower())
    for pattern, repl in ALIASES:
        m = re.fullmatch(pattern, s)
        if m:
            return m.expand(repl)
    return s


def family_of(name):
    for pattern, repl in FAMILY:
        m = re.fullmatch(pattern, name)
        if m:
            return m.expand(repl)
    return None


def relation(label, finding, api):
    """"identical" (tier 1), "naming" (tier 2) or None."""
    a, b = label.raw, finding.raw
    if a == b:
        return "identical"
    if UNRESOLVED in (a, b):
        return None
    if spelling(a) == spelling(b):
        return "naming"
    if re.search(r"subtle\.derive(Key|Bits)$", api) \
            and {family_of(a) or a, family_of(b) or b} == {"ECDH"}:
        return "naming"
    if PARAMETER_NOT_IN_CALL.search(api):
        for long, short in ((a, b), (b, a)):
            fam = family_of(long)
            if fam and spelling(fam) == spelling(short):
                return "naming"
    return None


def name_v1(text, resolved=True):
    """In v1 the name is compared as it is written; an unresolved one has no other name."""
    return Name(text, text) if resolved else Name(UNRESOLVED, UNRESOLVED)


def read_items(bom, clean):
    """(items, assets without an occurrence). v1 dropped the latter silently.

    clean: applied to the location before v1's own "./" rule (--strip-prefix).
    """
    items, unlocated = [], []
    for name, asset_type, crypto, comp, where in bom.crypto_assets(nested=False):
        if asset_type not in ("algorithm", "protocol"):
            continue
        apis = property_values(comp, "pqtrail:api", where)
        resolution = property_values(comp, "pqtrail:resolution", where)
        resolved = name != UNRESOLVED and resolution[:1] != ["unresolved"]
        algorithm = member(crypto, "algorithmProperties", dict, where) or {}
        primitive = member(algorithm, "primitive", str, where) \
            or ("protocol" if asset_type == "protocol" else None)
        places = occurrences(comp, where)
        if not places:
            unlocated.append({"algorithm": name, "canonical": name, "reason": "no occurrence",
                              "location": None, "line": None})
        for place in places:
            api = api_of(place["context"], apis)
            items.append({
                "file": re.sub(r"^\./", "", clean(place["location"])), "line": place["line"] or 0,
                "name": name_v1(name, resolved), "primitive": primitive, "api": api,
                "library": library_of(api), "context": place["context"]})
    return items, unlocated
