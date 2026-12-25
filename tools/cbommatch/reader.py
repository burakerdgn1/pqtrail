"""Read a CycloneDX 1.6/1.7 CBOM into located, named items.

Labels and findings go through the same function; nothing here asks which tool wrote the
file. Whatever is not scored is returned in a list with the reason, never dropped.
"""
import posixpath
import re

from names import UNRESOLVED
from strictjson import InputError, load, member, objects, required, shown, strings

SPEC_VERSIONS = ("1.6", "1.7")
MAX_LINE = 10_000_000
# "a.js:12", "a.js:12:5", "a.js#12", "a.js#L12"
LINE_SUFFIX = re.compile(r"(.+?)(?::|#L?)(\d{1,9})(?::(\d{1,9}))?")


class Unusable(Exception):
    """A location that cannot be compared; the text is the reason."""


def clean_file(text, prefixes=(), sample=""):
    """The path relative to the sample, "/"-separated."""
    def tidy(path):
        return posixpath.normpath(re.sub(r"/+", "/", path.replace("\\", "/")))

    if not text.strip():
        raise Unusable("no location")
    path = tidy(text)
    wanted = [tidy(p.replace("{sample}", sample)).rstrip("/") for p in prefixes]
    for prefix in sorted(wanted, key=len, reverse=True):
        if path == prefix or path.startswith(prefix + "/"):
            path = path[len(prefix):].lstrip("/") or "."
            break
    if path.startswith("/") or re.match(r"[A-Za-z]:/", path):
        raise Unusable("absolute path that no --strip-prefix removes")
    if path == ".":
        raise Unusable("location names no file")
    if path == ".." or path.startswith("../"):
        raise Unusable("path outside the sample")
    return path


def clean_location(text, line, prefixes=(), sample=""):
    """(file, line) of an occurrence. Raises Unusable."""
    m = LINE_SUFFIX.fullmatch(text)
    if m:
        text = m[1]
        if line is not None and line != int(m[2]):
            raise Unusable("the location says line %s, the line field %d" % (m[2], line))
        line = int(m[2])
    file = clean_file(text, prefixes, sample)
    if not line:
        raise Unusable("no line")
    return file, line


def library_of(api):
    """Library of a pqtrail API id, as in tools/extcorpus/match.py."""
    if not api:
        return None
    for prefix, lib in (
            ("node:crypto", "node:crypto"), ("webcrypto", "webcrypto"),
            ("node:tls", "node:tls"), ("tls.", "node:tls"),
            ("node:https", "node:https"), ("https.", "node:https"),
            ("crypto-js", "crypto-js"), ("libsodium", "libsodium-wrappers")):
        if api.startswith(prefix):
            return lib
    if api.startswith("@noble/"):
        return "/".join(api.split(".")[0].split("/")[:2])
    return api.split(".")[0]


# --- the document -------------------------------------------------------------------


class Bom:
    """A checked CBOM file: its document, SHA-256 and the tools it says it was made by."""

    def __init__(self, path):
        self.path = str(path)
        self.doc, self.sha256 = load(path)
        if self.doc.get("bomFormat") != "CycloneDX":
            raise InputError("%s: not a CycloneDX document (bomFormat)" % path)
        self.spec_version = required(self.doc, "specVersion", str, self.path)
        if self.spec_version not in SPEC_VERSIONS:
            raise InputError("%s: CycloneDX %s; only %s are supported"
                             % (path, shown(self.spec_version), " and ".join(SPEC_VERSIONS)))
        self.tools = self._tools()

    def _tools(self):
        """[{name, version}] of metadata.tools, in the old list form and in the object form."""
        at = self.path + ": metadata"
        metadata = member(self.doc, "metadata", dict, self.path) or {}
        tools = metadata.get("tools")
        if tools is None:
            return []
        if isinstance(tools, list):
            entries = list(objects(metadata, "tools", at))
        elif isinstance(tools, dict):
            entries = list(objects(tools, "components", at + ".tools")) \
                + list(objects(tools, "services", at + ".tools"))
        else:
            raise InputError("%s.tools: expected a list or an object" % at)
        return [{"name": member(t, "name", str, where), "version": member(t, "version", str, where)}
                for t, where in entries]

    def components(self, nested=True):
        """Every component with its position, in document order."""
        stack = list(objects(self.doc, "components", self.path + ": bom"))[::-1]
        while stack:
            comp, where = stack.pop()
            yield comp, where
            if nested:
                stack.extend(list(objects(comp, "components", where))[::-1])

    def crypto_assets(self, nested=True):
        """(name, assetType, cryptoProperties, component, position) of each crypto asset."""
        for comp, where in self.components(nested):
            if member(comp, "type", str, where) != "cryptographic-asset":
                continue
            crypto = member(comp, "cryptoProperties", dict, where) or {}
            asset_type = member(crypto, "assetType", str, where + ".cryptoProperties")
            yield required(comp, "name", str, where), asset_type, crypto, comp, where


def property_values(comp, name, where):
    return [member(p, "value", str, at) for p, at in objects(comp, "properties", where)
            if member(p, "name", str, at) == name]


def occurrences(comp, where):
    """[{location, line, column, context}] of a component; line and column may be None."""
    evidence = member(comp, "evidence", dict, where) or {}
    out = []
    for occ, at in objects(evidence, "occurrences", where + ".evidence"):
        line = member(occ, "line", int, at)
        if line is not None and not 0 <= line <= MAX_LINE:
            raise InputError("%s.line: %d is not a line number" % (at, line))
        location, column = member(occ, "location", str, at) or "", member(occ, "offset", int, at)
        suffix = LINE_SUFFIX.fullmatch(location)
        if column is None and suffix and suffix[3]:
            column = int(suffix[3])
        out.append({"location": location, "line": line, "column": column,
                    "context": member(occ, "additionalContext", str, at) or ""})
    return out


def api_of(context, apis):
    """v1's API hint: first word of additionalContext, else the only pqtrail:api property."""
    words = context.split()
    if words and not words[0].startswith("pqtrail:"):
        return words[0]
    return apis[0] if len(apis) == 1 else None


# --- items (version 2 rules) ----------------------------------------------------------


def text_members(obj, where):
    """The string members of algorithmProperties that names.py reads, type-checked."""
    return {k: member(obj, k, str, where) for k in (
        "primitive", "algorithmFamily", "parameterSetIdentifier", "curve", "ellipticCurve",
        "mode", "padding")}


def names_of(mapping, name, asset_type, crypto, resolution, where):
    """([(Name, primitive)], bare Name or None) of one asset, without its places.

    A protocol asset is its version and every cipher suite. With suites and no version it is
    only its suites; the bare protocol name is then returned apart, to be listed.
    """
    where += ".cryptoProperties"
    unresolved = resolution[:1] == ["unresolved"] or name == UNRESOLVED
    if asset_type == "algorithm":
        props = text_members(member(crypto, "algorithmProperties", dict, where) or {},
                             where + ".algorithmProperties")
        named = mapping.unresolved(name) if unresolved else mapping.algorithm(
            name, props, member(crypto, "oid", str, where))
        # A protocol or suite written as an algorithm has the primitive of the other form.
        return [(named, named.algorithm if named.category == "tls" else props["primitive"])], None
    at = where + ".protocolProperties"
    props = member(crypto, "protocolProperties", dict, where) or {}
    kind, version = member(props, "type", str, at), member(props, "version", str, at)
    suites = []
    for suite, suite_at in objects(props, "cipherSuites", at):
        suite_name = member(suite, "name", str, suite_at)
        strings(suite, "identifiers", suite_at)
        suites.append((mapping.suite(suite_name, in_suite_list=True) if suite_name else None,
                       "cipher-suite"))
    if version and mapping.says_unresolved(version):
        version = None
    if unresolved or (mapping.says_unresolved(name) and not version and not suites):
        return [(mapping.unresolved(name), "protocol")], None
    named = mapping.protocol(name, kind, version)
    has_version = version or " " in named.canonical  # "TLSv1.2" as the name states one too
    if not has_version and any(suite for suite, _ in suites):
        return suites, named
    return [(named, "protocol")] + suites, None


def once_per_usage(items):
    """(items, repeats). items must be sorted.

    What one call uses counts once, however many assets say it: a protocol version or cipher
    suite once per line, any other name once per column. Without a column a repeat cannot be
    told from a second call on the line, and two unresolved algorithms may be two algorithms.
    """
    kept, repeats, seen = [], [], set()
    for item in items:
        name = item["name"]
        tls = item["primitive"] in ("protocol", "cipher-suite")
        key = (item["file"], item["line"], None if tls else item["column"], name.canonical,
               tuple(sorted(name.details.items())))
        if (tls or item["column"] is not None and name.resolved) and key in seen:
            repeats.append(item)
            continue
        seen.add(key)
        kept.append(item)
    return kept, repeats


def listed(item):
    return {"file": item["file"], "line": item["line"], "algorithm": item["name"].raw,
            "canonical": item["name"].canonical, "category": item["name"].category}


def read_items(bom, mapping, prefixes=(), sample=""):
    """(items, apart). items are scored:
    {file, line, column, name (Name), primitive, api, library, context}

    apart is what is not scored, as {kind: list}:
    unlocated       named assets without a usable place, with the reason
    otherAssets     keys, certificates, unknown asset types
    bareProtocols   protocol names of assets that have cipher suites and no version (as items)
    repeated        items that say again what another item says about the same usage
    """
    items, unlocated, others, bare_protocols = [], [], [], []
    for name, asset_type, crypto, comp, where in bom.crypto_assets():
        handling = mapping.data["assetTypes"].get(asset_type)
        places = occurrences(comp, where)
        if handling != "scored":
            others.extend(other_asset(name, asset_type, crypto, where, places, prefixes, sample))
            continue
        apis = property_values(comp, "pqtrail:api", where)
        named, bare = names_of(mapping, name, asset_type, crypto,
                               property_values(comp, "pqtrail:resolution", where), where)
        if None in [n for n, _ in named]:
            others.append({"name": name, "assetType": asset_type, "file": None, "line": None,
                           "reason": "cipher suite without a name"})
            named = [pair for pair in named if pair[0]]
        for place in places or [None]:
            try:
                if place is None:
                    raise Unusable("no occurrence")
                file, line = clean_location(place["location"], place["line"], prefixes, sample)
            except Unusable as err:
                unlocated.extend({
                    "algorithm": n.raw, "canonical": n.canonical, "category": n.category,
                    "reason": str(err),
                    "location": place and place["location"], "line": place and place["line"]}
                    for n, _ in named)
                continue
            api = api_of(place["context"], apis)
            items.extend({"file": file, "line": line, "column": place["column"], "name": n,
                          "primitive": primitive, "api": api, "library": library_of(api),
                          "context": place["context"]}
                         for n, primitive in named)
            if bare:
                bare_protocols.append({
                    "file": file, "line": line, "column": place["column"], "name": bare,
                    "primitive": "protocol", "api": api, "library": library_of(api),
                    "context": place["context"], "bare": True})
    items.sort(key=item_key)
    bare_protocols.sort(key=item_key)
    items, repeats = once_per_usage(items)
    return items, {"unlocated": unlocated, "otherAssets": others,
                   "bareProtocols": bare_protocols, "repeated": [listed(r) for r in repeats]}


def other_asset(name, asset_type, crypto, where, places, prefixes, sample):
    material = member(crypto, "relatedCryptoMaterialProperties", dict, where) or {}
    reason = {"related-crypto-material": "key material is not labelled",
              "certificate": "certificates are not labelled"}.get(
                  asset_type, "no assetType" if asset_type is None else "unknown assetType")
    for place in places or [None]:
        try:
            file, line = clean_location(place["location"], place["line"], prefixes, sample) \
                if place else (None, None)
        except Unusable:
            file, line = None, None
        yield {"name": name, "assetType": asset_type,
               "materialType": member(material, "type", str, where), "file": file, "line": line,
               "reason": reason}


def item_key(item):
    """Order of items that does not depend on the order of the components."""
    name = item["name"]
    return (item["file"], item["line"], name.canonical, sorted(name.details.items()), name.raw,
            item["primitive"] or "", item["api"] or "", item["context"])
