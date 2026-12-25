"""Name normalisation, driven by mapping-v2.json.

An algorithm name, an OID and the algorithmProperties are read into one `Name`: the
algorithm, the details that were stated (size, mode, hash, curve) and the canonical
spelling of corpus/jsts/CONVENTIONS.md. Nothing here knows which tool wrote the file or
whether the asset is a label or a finding.
"""
import re
from pathlib import Path

from strictjson import InputError, load

MAPPING = Path(__file__).with_name("mapping-v2.json")
UNRESOLVED = "UNRESOLVED"
MAX_NAME = 120  # longer than any known name; longer ones are compared as they are
OID = re.compile(r"(?:urn:oid:|oid[:.])?([0-2](?:\.\d+){2,})", re.I)
SLOTS = ("size", "mode", "hash", "curve")


def fold(text):
    """Case and separators do not distinguish names ("id-" is the prefix of OID names)."""
    text = re.sub(r"^id-", "", text.strip().lower())
    return re.sub(r"[-_/ .()+,:]", "", text)


class Name:
    """A normalised name.

    canonical   the comparison key
    details     stated size, mode, hash and curve
    extra       the part of the details that the canonical spelling has no place for
    notes       contradictions inside the asset (the name wins)
    by_primitive  CSPRNG only because the primitive is drbg; no rule knows the name
    """

    def __init__(self, raw, canonical, algorithm=None, category="other", details=None,
                 extra=None, notes=()):
        self.raw = raw
        self.canonical = canonical
        self.algorithm = algorithm
        self.category = category
        self.details = details or {}
        self.extra = extra or {}
        self.notes = list(notes)
        self.by_primitive = False

    @property
    def resolved(self):
        return self.canonical != UNRESOLVED


def render(template, slots):
    text = re.sub(r"\[([^\]<]*)<(\w+)>\]",
                  lambda m: m[1] + slots[m[2]] if m[2] in slots else "", template)
    return re.sub(r"<(\w+)>", lambda m: slots[m[1]], text)


class Mapping:
    def __init__(self, path=MAPPING):
        self.data, self.sha256 = load(path)
        if self.data.get("version") != "2":
            raise InputError("%s: not a version 2 mapping" % path)
        self.version, self.date = self.data["version"], self.data["date"]
        self.algorithms = self.data["algorithms"]
        self.tokens = {kind: {alias: name for name, aliases in table.items() for alias in aliases}
                       for kind, table in self.data["tokens"].items()}
        self.protocols = {alias: name for name, aliases in self.data["protocols"].items()
                          for alias in aliases}
        self.rules = [(re.compile(self._expand(rule["match"])), rule)
                      for rule in self.data["rules"]]
        self.families = [(re.compile(f["match"]), f["family"])
                         for f in self.data["familyLevel"]["names"]]
        self.named_generators = re.compile(self.data["namedGenerators"])
        self.not_generators = re.compile(self.data["notGenerators"])
        self.family_apis = re.compile(self.data["familyLevel"]["apis"])
        self.ecdh_apis = re.compile(self.data["familyLevel"]["ecdhApis"])

    def _expand(self, pattern):
        for kind, table in self.tokens.items():
            words = "|".join(sorted(table, key=lambda w: (-len(w), w)))
            pattern = pattern.replace("<%s>" % kind, "(?P<%s>%s)" % (kind, words))
        return pattern

    # --- reading ------------------------------------------------------------------

    def _parse(self, text):
        """(algorithm, details) of a spelled name, or None."""
        if len(text) > MAX_NAME:
            return None
        key = fold(text)
        # The function without the object it is called on, if that names no generator.
        last = key if self.named_generators.search(key) else \
            fold(re.split(r"[./:#\s]", text.strip())[-1])
        for pattern, rule in self.rules:
            m = pattern.fullmatch(last if rule.get("anyPrefix") else key)
            if not m:
                continue
            details = {k: v for k, v in rule.items() if k in SLOTS}
            for slot, word in m.groupdict().items():
                if word is not None and slot in SLOTS:
                    details[slot] = self.tokens[slot][word] if slot in self.tokens else word
            return rule["algorithm"], details
        return None

    def _curve(self, value):
        if value in self.data["curveOids"]:
            return self.data["curveOids"][value]
        registry, _, rest = value.partition("/")
        if rest and registry.lower() in self.data["curveRegistries"]:
            value = rest
        return self.tokens["curve"].get(fold(value), fold(value))

    def _stated(self, props):
        """The details that algorithmProperties state, as [(slot, value)]."""
        out = []
        size = re.fullmatch(r"([1-9]\d{0,5})(?: ?-?bits?)?",
                            (props.get("parameterSetIdentifier") or "").strip(), re.I)
        if size:
            out.append(("size", size[1]))
        mode = fold(props.get("mode") or "")
        if mode in self.tokens["mode"]:  # "other" and "unknown" state nothing
            out.append(("mode", self.tokens["mode"][mode]))
        for key in ("ellipticCurve", "curve"):
            if props.get(key) and fold(props[key]) not in ("other", "unknown"):
                out.append(("curve", self._curve(props[key])))
        return out

    def algorithm(self, name, props=None, oid=None):
        """Name of an algorithm asset. props: algorithmProperties (strings only are read)."""
        props = props or {}
        notes = []
        in_name = OID.fullmatch(name.strip())
        if in_name:
            oid = oid or in_name[1]
        m = OID.fullmatch((oid or "").strip())
        by_oid = self._parse(self.data["oids"].get(m[1], "")) if m else None
        parsed = self._parse(name)
        stated = self._stated(props)
        if m and m[1] in self.data["curveOids"]:
            stated.append(("curve", self.data["curveOids"][m[1]]))

        if parsed is None and by_oid is None:
            return self._unknown(name, in_name, stated, props)
        if parsed is None:
            algorithm, details = by_oid
        else:
            algorithm, details = parsed
            if by_oid and by_oid[0] == algorithm:
                stated = list(by_oid[1].items()) + stated
            elif by_oid and by_oid[0] in self._schemes_of(algorithm) and "size" not in details:
                algorithm, details = by_oid[0], {**by_oid[1], **details}
            elif by_oid:
                notes.append("OID %s names another algorithm" % m[1])
        for slot, value in stated:
            if details.setdefault(slot, value) != value:
                notes.append("%s: %s in the name or first property, also %s stated"
                             % (slot, details[slot], value))
        return self._finish(name, self._scheme(algorithm, details, props), details, notes)

    def says_unresolved(self, name):
        return fold(name) in self.data["unresolvedNames"]

    def unresolved(self, name):
        return Name(name, UNRESOLVED, category="unresolved")

    def _unknown(self, name, is_oid, stated, props):
        """No rule knows the name: a protocol or suite form, a random generator by its
        primitive, or only the spelling."""
        for other in (self._protocol_word(name), self.suite(name)):
            if other:
                return other
        if self.says_unresolved(name):
            return self.unresolved(name)
        canonical = is_oid[1] if is_oid else fold(name)
        details = dict(reversed(stated))
        named_generator = self.named_generators.search(canonical)
        if (props.get("primitive") or "").lower() == "drbg" and not (
                named_generator or is_oid or self.not_generators.search(canonical)):
            out = self._finish(name, self._scheme("CSPRNG", details, props), details, [])
            out.by_primitive = out.canonical == "CSPRNG"
            return out
        return Name(name, canonical, category="random" if named_generator else "other",
                    details=details, extra=details)

    def _schemes_of(self, algorithm):
        return {s["to"] for s in self.algorithms[algorithm].get("schemes", ())}

    def _scheme(self, algorithm, details, props):
        """RSA with a stated scheme is that scheme, but RSA-<size> keeps its name."""
        spec = self.algorithms[algorithm]
        if spec.get("sizeKeepsName") and "size" in details:
            return algorithm
        for scheme in spec.get("schemes", ()):
            if all((props.get(k) or "").lower() == v for k, v in scheme.items() if k != "to"):
                return scheme["to"]
        return algorithm

    def _finish(self, raw, algorithm, details, notes):
        spec = self.algorithms[algorithm]
        for slot, table in spec.get("rename", {}).items():
            target = table.get(details.get(slot))
            if target:  # SHA-2 with 256 is SHA-256, ECDH on Curve25519 is X25519
                details = {k: v for k, v in details.items() if k != slot}
                details.update({k: v for k, v in target.items() if k != "algorithm"})
                algorithm = target["algorithm"]
                spec = self.algorithms[algorithm]
                break
        details = {k: v for k, v in details.items() if k not in spec.get("ignore", ())}
        if "curve" in details and details.get("hash") == \
                spec.get("schemeHash", {}).get(details["curve"], "-"):
            del details["hash"]  # ES256 is ECDSA-P-256 in CONVENTIONS section 5
        canonical = render(spec["name"], details)
        if "sizes" in spec and "size" in details:
            if details["size"] in spec["sizes"]:
                del details["size"]
            else:  # two-key 3DES is not DES-EDE3
                canonical = fold(canonical + "size" + details["size"])
        extra = {k: v for k, v in details.items() if "<%s>" % k not in spec["name"]}
        return Name(raw, canonical, algorithm, spec["category"], details, extra, notes)

    # --- protocols and cipher suites ------------------------------------------------

    def _protocol_word(self, text):
        word = self.protocols.get(fold(text)) if len(text) <= MAX_NAME else None
        return Name(text, word, "protocol", "tls") if word else None

    def protocol(self, name, kind=None, version=None):
        """Name of a protocol asset; protocolProperties win over the name."""
        kind = "" if fold(kind or "") in ("other", "unknown") else (kind or "")
        named = self._protocol_word(name)
        if version:
            texts = [version, kind + version, name + version]
        else:
            texts = [name, kind]
        for text in texts:
            found = self._protocol_word(text)
            if found:
                notes = []
                if named and named.canonical not in (found.canonical, found.canonical.split()[0]):
                    notes.append("the name says %s" % named.canonical)
                return Name(name, found.canonical, "protocol", "tls", notes=notes)
        return Name(name, fold((kind or name) + version if version else name or kind),
                    "protocol", "tls")

    def suite(self, name, in_suite_list=False):
        """Name of a cipher suite in its IANA spelling.

        Outside a cipherSuites list only the forms that name one suite are recognised;
        inside one, an unknown name is kept as it is written.
        """
        if len(name) > MAX_NAME:
            return Name(name, fold(name), "cipher-suite", "tls") if in_suite_list else None
        dashed = re.sub(r"[\s_]", "-", name.strip().upper())
        spelled = dashed.replace("-", "_")
        iana = re.fullmatch(r"(?:TLS|SSL)_((?:[A-Z0-9]+_)+WITH_[A-Z0-9_]+)", spelled)
        if iana:
            canonical = "TLS_" + iana[1]
        elif re.fullmatch(r"TLS_(?:AES|CHACHA20|SM4)_[A-Z0-9_]+", spelled):
            canonical = spelled
        else:
            canonical = self._openssl(dashed) or (spelled if in_suite_list else None)
        if canonical is None:
            return None
        canonical = canonical.replace("_ANON_", "_anon_")
        # The name before RFC 7905 was final; the same suite.
        if canonical.endswith("_WITH_CHACHA20_POLY1305"):
            canonical += "_SHA256"
        return Name(name, canonical, "cipher-suite", "tls")

    def _openssl(self, dashed):
        table = self.data["cipherSuites"]
        for prefix, exchange in table["exchange"].items():
            bulk = table["bulk"].get(dashed[len(prefix):]) if dashed.startswith(prefix) else None
            if bulk:
                return "TLS_%s_WITH_%s" % (exchange, bulk)
        return None

    # --- comparing --------------------------------------------------------------------

    def family_of(self, canonical):
        for pattern, family in self.families:
            m = pattern.fullmatch(canonical)
            if m:
                return m.expand(family)
        return None

    def relation(self, a, b, api):
        """How two names are the same algorithm, or None. Symmetric in a and b.

        identical, normalised       the same algorithm with the same details
        family-level                one side leaves out a parameter that `api` does not name
        hash-not-in-conventions     one side adds a hash that CONVENTIONS names never carry
        """
        if not (a.resolved and b.resolved):
            return "identical" if a.resolved == b.resolved else None
        if any(a.details[k] != b.details[k] for k in a.details.keys() & b.details.keys()):
            return None
        if a.canonical == b.canonical:
            return "identical" if a.raw == b.raw else "normalised"
        for long, short in ((a, b), (b, a)):
            family = self.family_of(long.canonical)
            if family == short.canonical and (
                    self.family_apis.search(api)
                    or family == "ECDH" and self.ecdh_apis.search(api)):
                return "family-level"
            if long.algorithm == short.algorithm and "hash" in long.details \
                    and self.algorithms.get(long.algorithm, {}).get("hashOptional") \
                    and render(self.algorithms[long.algorithm]["name"],
                               {k: v for k, v in long.details.items() if k != "hash"}) \
                    == short.canonical:
                return "hash-not-in-conventions"
        return None
