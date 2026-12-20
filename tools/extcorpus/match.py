#!/usr/bin/env python3
"""Match scanner results against the converted external corpus and measure.

usage: match.py CONVERTED_DIR RESULTS_DIR OUTPUT.json [--allow-missing]

The matching rules are described in README.md.
"""
import json
import re
import sys
from pathlib import Path

UNRESOLVED = "UNRESOLVED"
LINE_TOLERANCE = 1
LINE_WINDOW = 10  # bound of the tier-2 "same statement, other line" rule

# --- scanner output -------------------------------------------------------------


def load_findings(results_dir, sample):
    """The only function that knows the shape of the scanner output.

    Returns [{file, line, name, primitive, resolved, api, library}] or None if
    there is no result file for the sample.
    """
    for path in (results_dir / (sample + ".cbom.json"), results_dir / (sample + ".json"),
                 results_dir / sample / "expected.cbom.json"):
        if path.is_file():
            break
    else:
        return None
    findings = []
    for comp in json.loads(path.read_text()).get("components") or []:
        crypto = comp.get("cryptoProperties") or {}
        if comp.get("type") != "cryptographic-asset" or \
                crypto.get("assetType") not in ("algorithm", "protocol"):
            continue
        props = comp.get("properties") or []
        resolution = [p["value"] for p in props if p["name"] == "pqtrail:resolution"]
        apis = [p["value"] for p in props if p["name"] == "pqtrail:api"]
        name = comp["name"]
        resolved = name != UNRESOLVED and resolution[:1] != ["unresolved"]
        primitive = (crypto.get("algorithmProperties") or {}).get("primitive") \
            or ("protocol" if crypto["assetType"] == "protocol" else None)
        for occ in (comp.get("evidence") or {}).get("occurrences") or []:
            context = (occ.get("additionalContext") or "").split()
            api = context[0] if context and not context[0].startswith("pqtrail:") \
                else (apis[0] if len(apis) == 1 else None)
            findings.append({
                "file": re.sub(r"^\./", "", occ["location"]), "line": occ.get("line") or 0,
                "name": name if resolved else UNRESOLVED, "primitive": primitive,
                "resolved": resolved, "api": api, "library": library_of_hint(api),
            })
    return findings


def library_of_hint(api):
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


# --- naming-equivalence table (tier 2, sub-reason "name") -----------------------

# Explicit aliases, on top of ignoring case, "-", "_" and "/".
ALIASES = [
    (r"eddsaed25519|ed25519", "ed25519"),
    (r"pbkdf2(?:hmac)?(sha\d+)", r"pbkdf2\1"),
    (r"(?:rsasha|rsassapkcs1(?:v15)?sha)(\d+)", r"rsassapkcs1sha\1"),
]

# Qualified name -> family-level name (CONVENTIONS, "Family-level names").
FAMILY = [
    (r"AES-\d+-(GCM|CBC|CTR|KW)", r"AES-\1"),
    (r"HMAC-SHA-\d+", "HMAC"),
    (r"(ECDSA|ECDH)-(P-\d+|secp256k1)", r"\1"),
    (r"(RSA-PSS|RSASSA-PKCS1)-SHA-\d+", r"\1"),
    (r"BLAKE2b-\d+", "BLAKE2b"),
]

# APIs where the dropped parameter is carried by a key or an option, not named by
# the algorithm argument of the call. Elsewhere a missing suffix is an error.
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


def name_relation(label, finding):
    """"same" (tier 1), "naming" (tier 2) or None (different algorithm)."""
    a, b = label["name"], finding["name"]
    if a == b:
        return "same"
    if UNRESOLVED in (a, b):
        return None
    if spelling(a) == spelling(b):
        return "naming"
    # An ECDH derive call names no curve; the curve is in the key.
    if re.search(r"subtle\.derive(Key|Bits)$", label["api"]) \
            and {family_of(a) or a, family_of(b) or b} == {"ECDH"}:
        return "naming"
    if PARAMETER_NOT_IN_CALL.search(label["api"]):
        for long, short in ((a, b), (b, a)):
            fam = family_of(long)
            if fam and spelling(fam) == spelling(short):
                return "naming"
    return None


# --- "same usage, other line" ---------------------------------------------------


def strip_code(line):
    """Drop string literals and // comments so that brackets can be counted."""
    line = re.sub(r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`", "''", line)
    return line.split("//")[0]


def same_statement(lines, a, b):
    """True if lines a and b (1-based) belong to one call expression or chain."""
    lo, hi = sorted((a, b))
    if lo < 1 or hi > len(lines) or hi - lo > LINE_WINDOW:
        return False
    depth = 0
    for i in range(lo, hi):
        for ch in strip_code(lines[i - 1]):
            depth += (ch in "([{") - (ch in ")]}")
            if depth < 0:
                return False
        if depth == 0 and not lines[i].lstrip().startswith("."):
            return False
    return True


# --- one-to-one assignment ------------------------------------------------------


def assign(n_left, edges):
    """Maximum matching of minimum total cost. edges: {(left, right): cost tuple}."""
    if not edges:
        return {}
    size = len(next(iter(edges.values())))
    zero = (0,) * size
    add = lambda x, y: tuple(i + j for i, j in zip(x, y))
    match_l, match_r = {}, {}
    while True:
        # Cheapest augmenting path from any free left node (Bellman-Ford).
        dist = {("l", i): zero for i in range(n_left) if i not in match_l}
        prev = {}
        changed = True
        while changed:
            changed = False
            for (l, r), cost in sorted(edges.items()):
                if match_l.get(l) == r or ("l", l) not in dist:
                    continue
                d = add(dist[("l", l)], cost)
                if ("r", r) not in dist or d < dist[("r", r)]:
                    dist[("r", r)], prev[r], changed = d, l, True
                    if r in match_r:
                        back = match_r[r]
                        dist[("l", back)] = add(d, tuple(-c for c in edges[(back, r)]))
        free = [(dist[n], n[1]) for n in dist if n[0] == "r" and n[1] not in match_r]
        if not free:
            return match_l
        r = min(free)[1]
        while r is not None:
            l = prev[r]
            following = match_l.get(l)
            match_l[l], match_r[r] = r, l
            r = following


def match_sample(meta, findings, sources):
    labels = meta["labels"]
    pairs = {}  # label index -> (finding index, tier, reasons)

    def lines_of(file):
        if file not in sources:
            path = Path(meta["sourceRoot"]) / file
            sources[file] = path.read_text().splitlines() if path.is_file() else []
        return sources[file]

    tier1 = {}
    for i, lab in enumerate(labels):
        for j, f in enumerate(findings):
            diff = abs(lab["line"] - f["line"])
            if lab["file"] == f["file"] and diff <= LINE_TOLERANCE \
                    and name_relation(lab, f) == "same":
                tier1[(i, j)] = (diff, int(lab["primitive"] != f["primitive"]),
                                 int(lab["library"] != (f["library"] or lab["library"])))
    for i, j in assign(len(labels), tier1).items():
        pairs[i] = (j, 1, [])

    used = {p[0] for p in pairs.values()}
    tier2, why = {}, {}
    for i, lab in enumerate(labels):
        for j, f in enumerate(findings):
            if i in pairs or j in used or lab["file"] != f["file"]:
                continue
            relation = name_relation(lab, f)
            diff = abs(lab["line"] - f["line"])
            far = diff > LINE_TOLERANCE
            if relation is None or (far and not same_statement(lines_of(lab["file"]),
                                                               lab["line"], f["line"])):
                continue
            reasons = (["line"] if far else []) + (["name"] if relation == "naming" else [])
            tier2[(i, j)] = (len(reasons), diff, int(lab["primitive"] != f["primitive"]))
            why[(i, j)] = reasons
    for i, j in assign(len(labels), tier2).items():
        pairs[i] = (j, 2, why[(i, j)])
    return pairs


# --- measurement ----------------------------------------------------------------

COUNTS = ("labels", "findings", "tier1", "tier2", "fn", "fp", "trapFP", "primitiveDiff",
          "tier2_line", "tier2_name", "unresolvedLabels", "unresolvedFindings",
          "resolvableLabelsGotUnresolved", "unresolvedLabelsGotResolved",
          "adjustedCorrect", "adjustedLabels")


def ratio(a, b):
    return round(a / b, 4) if b else None


def finish(c):
    correct = c["tier1"] + c["tier2"]
    c.update({
        "precision": ratio(correct, c["findings"]), "recall": ratio(correct, c["labels"]),
        "precisionStrict": ratio(c["tier1"], c["findings"]),
        "recallStrict": ratio(c["tier1"], c["labels"]),
        "unresolvedShareOfFindings": ratio(c["unresolvedFindings"], c["findings"]),
        "unresolvedShareOfLabels": ratio(c["unresolvedLabels"], c["labels"]),
        "precisionConventionAdjusted": ratio(c["adjustedCorrect"], c["findings"]),
        "recallConventionAdjusted": ratio(c["adjustedCorrect"], c["adjustedLabels"]),
    })
    return c


def fp_library(finding, labels):
    if finding["library"]:
        return finding["library"]
    near = [l for l in labels if l["file"] == finding["file"]]
    if near:
        return min(near, key=lambda l: abs(l["line"] - finding["line"]))["library"]
    return "unknown"


def measure(converted, results, allow_missing):
    total, halves, libraries = {}, {}, {}
    dumps = {"fn": [], "fp": [], "tier2": [], "primitive": [], "trapFP": []}
    missing = []

    def bucket(table, key):
        return table.setdefault(key, dict.fromkeys(COUNTS, 0))

    metas = sorted(converted.glob("*/meta.json"))
    if not metas:
        sys.exit("no converted samples in %s" % converted)
    total = dict.fromkeys(COUNTS, 0)
    for meta_path in metas:
        meta = json.loads(meta_path.read_text())
        sample = meta["sample"]
        findings = load_findings(results, sample)
        if findings is None:
            missing.append(sample)
            findings = []
        labels = meta["labels"]
        sources = {}
        pairs = match_sample(meta, findings, sources)
        matched = {p[0] for p in pairs.values()}

        def text(file, line):
            if file not in sources:
                path = Path(meta["sourceRoot"]) / file
                sources[file] = path.read_text().splitlines() if path.is_file() else []
            lines = sources[file]
            return lines[line - 1].strip() if 0 < line <= len(lines) else None

        def entry(item, **extra):
            out = {"sample": sample, "file": item["file"], "line": item["line"],
                   "algorithm": item["name"], "primitive": item["primitive"],
                   "api": item.get("api"), "source": text(item["file"], item["line"])}
            out.update(extra)
            return out

        def count(lib, key, n=1):
            for c in (total, bucket(halves, meta["half"]), bucket(libraries, lib)):
                c[key] += n

        # Convention conflicts: an unmatched label that an unmatched finding would
        # satisfy if the label followed CONVENTIONS.md. Sensitivity figure only.
        explained = {}
        for i, lab in enumerate(labels):
            alternative = lab["conventionAlternative"]
            if i in pairs or alternative in (None, "not-counted"):
                continue
            for j, f in enumerate(findings):
                if j not in matched and j not in explained.values() and f["name"] == alternative \
                        and f["file"] == lab["file"] \
                        and abs(f["line"] - lab["line"]) <= LINE_TOLERANCE:
                    explained[i] = j
                    break

        for i, lab in enumerate(labels):
            lib = lab["library"]
            flags = {k: lab[k] for k in ("isTestCode", "outsideConventions",
                                         "conventionAlternative")}
            count(lib, "labels")
            count(lib, "unresolvedLabels", not lab["resolved"])
            alt = lab["conventionAlternative"]
            count(lib, "adjustedLabels", not (alt == "not-counted" and i not in pairs))
            count(lib, "adjustedCorrect", i in pairs or i in explained)
            if i not in pairs:
                count(lib, "fn")
                dumps["fn"].append(entry(lab, origAlgorithm=lab["origAlgorithm"], **flags))
                continue
            j, tier, reasons = pairs[i]
            f = findings[j]
            count(lib, "findings")
            count(lib, "tier%d" % tier)
            count(lib, "unresolvedFindings", not f["resolved"])
            for reason in reasons:
                count(lib, "tier2_" + reason)
            found = {"findingLine": f["line"], "findingAlgorithm": f["name"],
                     "findingPrimitive": f["primitive"]}
            if tier == 2:
                dumps["tier2"].append(entry(lab, reasons=reasons, **found))
            differs = [k for k, v in (("converted", lab["primitive"]),
                                      ("originalLabel", lab["origPrimitive"]))
                       if f["primitive"] != v]
            if differs:
                count(lib, "primitiveDiff")
                dumps["primitive"].append(entry(
                    lab, tier=tier, differsFrom=differs,
                    origPrimitive=lab["origPrimitive"], **found))

        # Unresolved findings sitting where a resolvable label was missed, and the reverse.
        taken = set()
        for i, lab in enumerate(labels):
            if i in pairs:
                continue
            for j, f in enumerate(findings):
                if j not in matched and j not in taken and f["file"] == lab["file"] \
                        and abs(f["line"] - lab["line"]) <= LINE_TOLERANCE \
                        and f["resolved"] != lab["resolved"]:
                    taken.add(j)
                    count(lab["library"], "resolvableLabelsGotUnresolved"
                          if lab["resolved"] else "unresolvedLabelsGotResolved")
                    break

        for j, f in enumerate(findings):
            if j in matched:
                continue
            lib = fp_library(f, labels)
            trap = next((t for t in meta["traps"] if t["file"] == f["file"]
                         and abs(t["line"] - f["line"]) <= LINE_TOLERANCE), None)
            count(lib, "findings")
            count(lib, "fp")
            count(lib, "unresolvedFindings", not f["resolved"])
            dumps["fp"].append(entry(f, library=lib, trap=bool(trap),
                                     explainedByConvention=j in explained.values()))
            if trap:
                count(lib, "trapFP")
                dumps["trapFP"].append(entry(f, trapLine=trap["line"], why=trap["why"]))

    if missing and not allow_missing:
        sys.exit("no scanner result for: %s (--allow-missing counts them as empty)"
                 % ", ".join(missing))
    return {
        "total": finish(total),
        "half": {k: finish(v) for k, v in sorted(halves.items())},
        "library": {k: finish(v) for k, v in sorted(libraries.items())},
        "samples": len(metas), "missingResults": missing,
        "notes": {"fpLibrary": "api hint of the finding, else the nearest labelled usage in "
                               "the same file, else 'unknown'",
                  "headline": "precision/recall count tier1+tier2 as correct"},
        **dumps,
    }


def main(argv):
    args = [a for a in argv[1:] if a != "--allow-missing"]
    if len(args) != 3:
        sys.exit(__doc__)
    report = measure(Path(args[0]), Path(args[1]), "--allow-missing" in argv)
    Path(args[2]).write_text(json.dumps(report, indent=2) + "\n")
    print("%-22s %6s %6s %5s %5s %4s %4s %6s %7s %7s" % (
        "group", "labels", "found", "t1", "t2", "fn", "fp", "trapFP", "prec", "recall"))
    rows = [("total", report["total"])] + list(report["half"].items()) \
        + list(report["library"].items())
    for name, c in rows:
        print("%-22s %6d %6d %5d %5d %4d %4d %6d %7s %7s" % (
            name, c["labels"], c["findings"], c["tier1"], c["tier2"], c["fn"], c["fp"],
            c["trapFP"], c["precision"], c["recall"]))


if __name__ == "__main__":
    main(sys.argv)
