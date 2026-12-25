"""Score result files against label files, and compare two label sets."""
from pathlib import Path

import compat_v1
import reader
from matching import LINE_TOLERANCE, SAME_NAME, assign, at_position, match, near
from names import Name
from strictjson import InputError, load, member, objects, required, shown, strings

LABEL_FILE = "expected.cbom.json"

# --- samples ------------------------------------------------------------------------


class Sources:
    """Source lines of one sample. Never reads outside its folder."""

    def __init__(self, root):
        self.root = Path(root)
        self.files = {}
        self.missing = set()

    def lines(self, file):
        if file not in self.files:
            self.files[file] = self._read(file)
        return self.files[file]

    def has(self, file):
        self.lines(file)
        return file not in self.missing

    def _read(self, file):
        try:
            path = (self.root / file).resolve()
            if path.is_relative_to(self.root.resolve()) and path.is_file():
                return path.read_text(encoding="utf-8", errors="replace").splitlines()
        except (OSError, ValueError):
            pass
        self.missing.add(file)
        return []

    def text(self, file, line):
        lines = self.lines(file)
        return lines[line - 1].strip() if 0 < line <= len(lines) else None


class Sample:
    """Labels of one sample and what is known about it."""

    def __init__(self, folder, mapping, compat_v1_rules=False, source_root=None):
        self.name = folder.name
        self.inputs = {}
        self.not_scored = {"bareProtocols": [], "repeated": []}  # of the label file
        self.bare_protocols = []
        self.places = []  # --not-scored
        meta_path = folder / "meta.json"
        meta = {}
        if meta_path.is_file():
            meta, self.inputs["meta.json"] = load(meta_path)
        at = str(meta_path)
        self.half = member(meta, "half", str, at)
        root = source_root / folder.name if source_root else member(meta, "sourceRoot", str, at)
        self.sources = Sources(root or folder)
        self.traps = [{"file": required(t, "file", str, where),
                       "line": required(t, "line", int, where),
                       "why": member(t, "why", str, where)}
                      for t, where in objects(meta, "traps", at)]
        if compat_v1_rules and "labels" in meta:
            self.labels = [meta_label(lab, where) for lab, where in objects(meta, "labels", at)]
        else:
            self.labels = self._read_labels(folder / LABEL_FILE, mapping, compat_v1_rules)

    def _read_labels(self, path, mapping, compat_v1_rules):
        bom = reader.Bom(path)
        self.inputs[path.name] = bom.sha256
        if compat_v1_rules:
            labels, unlocated = compat_v1.read_items(bom, lambda location: location)
            bad_labels = unlocated
        else:
            labels, apart = reader.read_items(bom, mapping, sample=self.name)
            bad_labels = apart["unlocated"] + apart["otherAssets"]
            self.bare_protocols = apart["bareProtocols"]
            self.not_scored = {"bareProtocols": [reader.listed(b) for b in self.bare_protocols],
                               "repeated": apart["repeated"]}
        for bad in bad_labels:
            raise InputError("%s: label %s cannot be scored: %s" % (
                path, shown(bad.get("algorithm") or bad.get("name")), bad["reason"]))
        for lab in labels:
            lab.update({
                "library": lab["library"] or "unknown", "origAlgorithm": lab["name"].raw,
                "origPrimitive": lab["primitive"], "outsideConventions": False,
                "isTestCode": "pqtrail:context=test" in lab["context"].split(),
                "conventionAlternative": None})
        return labels


def meta_label(lab, where):
    """A label as tools/extcorpus/convert.py writes it into meta.json."""
    out = {key: required(lab, key, str, where) for key in ("file", "api", "library")}
    out["line"] = required(lab, "line", int, where)
    out["name"] = Name(*[required(lab, "name", str, where)] * 2)
    for key in ("primitive", "origAlgorithm", "origPrimitive", "conventionAlternative"):
        out[key] = member(lab, key, str, where)
    for key in ("isTestCode", "outsideConventions"):
        out[key] = member(lab, key, bool, where)
    return out


def load_samples(root, mapping, compat_v1_rules=False, source_root=None):
    """({name: Sample}, folders without labels)."""
    if not root.is_dir():
        raise InputError("%s: not a folder" % root)
    samples, skipped = {}, []
    for folder in sorted(p for p in root.iterdir() if p.is_dir()):
        if (folder / LABEL_FILE).is_file() or \
                compat_v1_rules and (folder / "meta.json").is_file():
            samples[folder.name] = Sample(folder, mapping, compat_v1_rules, source_root)
        else:
            skipped.append(folder.name)
    if not samples:
        raise InputError("%s: no sample folder with %s" % (root, LABEL_FILE))
    return samples, skipped


def load_scope(path, samples):
    """({sample: set of measured files}, SHA-256) of a scope file {"samples": {name: [file]}}."""
    doc, sha256 = load(path)
    table = required(doc, "samples", dict, str(path))
    at = str(path) + ": samples"
    for names, text in ((samples.keys() - table.keys(), "not listed"),
                        (table.keys() - samples.keys(), "listed, but has no labels")):
        if names:
            raise InputError("%s: %s: %s" % (at, text, ", ".join(sorted(map(shown, names)))))
    scope = {}
    for name in table:
        try:
            scope[name] = {reader.clean_file(f) for f in strings(table, name, at)}
        except reader.Unusable as err:
            raise InputError("%s.%s: %s" % (at, name, err)) from None
        for lab in samples[name].labels:
            if lab["file"] not in scope[name]:
                raise InputError("%s.%s: label in %s, which is outside the scope"
                                 % (at, name, shown(lab["file"])))
    return scope, sha256


PLACE_KEYS = ("file", "line", "api", "kind", "why")
PLACE_KINDS = ("operation", "key", "tls", "excluded", "not-followed")


def load_not_scored(path, samples, scope):
    """Put the places of a --not-scored file {sample: [{file, line, api, kind, why}]}
    into the samples.

    Returns the SHA-256 of the file.
    """
    doc, sha256 = load(path)
    for name in doc:
        if name not in samples:
            raise InputError("%s: %s has no labels" % (path, shown(name)))
        required(doc, name, list, str(path))
        for entry, at in objects(doc, name, str(path)):
            for key in entry:
                if key not in PLACE_KEYS:
                    raise InputError("%s: unknown key %s" % (at, shown(key)))
            place = {k: required(entry, k, int if k == "line" else str, at) for k in PLACE_KEYS}
            for key in ("api", "why"):
                if not place[key].strip():
                    raise InputError("%s.%s: empty" % (at, key))
            if place["kind"] not in PLACE_KINDS:
                raise InputError("%s.kind: %s is not one of %s" % (
                    at, shown(place["kind"]), ", ".join(PLACE_KINDS)))
            if not 1 <= place["line"] <= reader.MAX_LINE:
                raise InputError("%s.line: %d is not a line number" % (at, place["line"]))
            try:
                place["file"] = reader.clean_file(place["file"])
            except reader.Unusable as err:
                raise InputError("%s.file: %s" % (at, err)) from None
            if scope and place["file"] not in scope[name]:
                raise InputError("%s: %s is outside the scope" % (at, shown(place["file"])))
            if any(all(p[k] == place[k] for k in ("file", "line", "api"))
                   for p in samples[name].places):
                raise InputError("%s: this place is given twice" % at)
            samples[name].places.append(place)
        samples[name].places.sort(key=lambda p: (p["file"], p["line"], p["api"]))
    return sha256


def result_file(results, sample):
    for path in (results / (sample + ".cbom.json"), results / (sample + ".json"),
                 results / sample / LABEL_FILE):
        if path.is_file():
            return path
    return None


# --- measurement ----------------------------------------------------------------------

COUNTS = ("labels", "findings", "tier1", "tier2", "fn", "fp", "trapFP", "primitiveDiff",
          "tier2_line", "tier2_name", "unresolvedLabels", "unresolvedFindings",
          "resolvableLabelsGotUnresolved", "unresolvedLabelsGotResolved")
COUNTS_V1 = ("adjustedCorrect", "adjustedLabels")
COUNTS_V2 = ("familyLevelFinding", "familyLevelLabel", "hashNotInConventions", "normalisedNames",
             "fnWithOtherAsset", "unresolvedTier1", "unresolvedTier2", "fpAtUnresolvedLabel",
             "matchedByPrimitive", "unlocated", "repeated", "bareProtocols", "notScoredPlaces",
             "notScoredAtUnresolvedLabel")


def ratio(a, b):
    return round(a / b, 4) if b else None


def figures(c, divide=ratio):
    correct = c["tier1"] + c["tier2"]
    return {
        "precision": divide(correct, c["findings"]), "recall": divide(correct, c["labels"]),
        "precisionStrict": divide(c["tier1"], c["findings"]),
        "recallStrict": divide(c["tier1"], c["labels"])}


def resolved_only(c):
    """The second headline: without UNRESOLVED labels and the findings at their positions."""
    out = {"labels": c["labels"] - c["unresolvedLabels"],
           "tier1": c["tier1"] - c["unresolvedTier1"], "tier2": c["tier2"] - c["unresolvedTier2"],
           "fp": c["fp"] - c["fpAtUnresolvedLabel"]}
    correct = out["tier1"] + out["tier2"]
    out["fn"] = out["labels"] - correct
    out["findings"] = correct + out["fp"]
    not_scored = c["notScoredPlaces"] - c["notScoredAtUnresolvedLabel"]
    return {**out, **figures(out),
            "precisionUnlocatedAsFP": ratio(correct, out["findings"] + c["unlocated"]),
            "precisionNotScoredAsFP": ratio(correct, out["findings"] + not_scored)}


def finish(c):
    c.update(figures(c))
    c.update({
        "unresolvedShareOfFindings": ratio(c["unresolvedFindings"], c["findings"]),
        "unresolvedShareOfLabels": ratio(c["unresolvedLabels"], c["labels"])})
    if "adjustedLabels" in c:
        c.update({
            "precisionConventionAdjusted": ratio(c["adjustedCorrect"], c["findings"]),
            "recallConventionAdjusted": ratio(c["adjustedCorrect"], c["adjustedLabels"])})
    else:
        c["precisionUnlocatedAsFP"] = ratio(c["tier1"] + c["tier2"],
                                            c["findings"] + c["unlocated"])
        c["precisionNotScoredAsFP"] = ratio(c["tier1"] + c["tier2"],
                                            c["findings"] + c["notScoredPlaces"])
        c["resolvedOnly"] = resolved_only(c)
    return c


def mean_of_samples(rows):
    """Mean of the figures of the samples that have labels; every sample weighs the same.

    A sample without findings has no precision and is left out of that mean only.
    """
    rows = [c for c in rows if c["labels"]]
    out = {"samples": len(rows), "samplesWithFindings": sum(c["findings"] > 0 for c in rows)}
    for key in ("precision", "recall", "precisionStrict", "recallStrict"):
        values = [figures(c, lambda a, b: a / b if b else None)[key] for c in rows]
        values = [v for v in values if v is not None]  # rounded once, at the end
        out[key] = ratio(sum(values), len(values))
    return out


class Tally:
    """Counts and lists of one tool over all samples."""

    def __init__(self, mapping, v1):
        self.relation = compat_v1.relation if v1 else mapping.relation
        self.v1 = v1
        self.keys = COUNTS + (COUNTS_V1 if v1 else COUNTS_V2)
        self.total = dict.fromkeys(self.keys, 0)
        self.groups = {k: {} for k in (("half", "library", "sample") if v1 else
                                       ("half", "category", "library", "sample"))}
        self.lists = {k: [] for k in ("fn", "fp", "tier2", "primitive", "trapFP")
                      + (() if v1 else ("normalised", "byPrimitive"))}
        self.places = {kind: {"listed": 0, "found": 0, "findings": 0} for kind in PLACE_KINDS}

    def add(self, sample, findings, apart=None):
        """Score one sample; returns the findings that are listed and not scored, by kind."""
        scorer = Scorer(self, sample, findings, apart or {})
        scorer.run()
        return scorer.left_out

    def report(self):
        out = {"total": finish(self.total)}
        if not self.v1:
            rows = list(self.groups["sample"].values())
            out["sampleMean"] = {**mean_of_samples(rows), "resolvedOnly": mean_of_samples(
                [resolved_only(c) for c in rows])}
            out["notScoredByKind"] = self.places
        for kind, table in self.groups.items():
            out[kind] = {k: finish(v) for k, v in sorted(table.items())}
        return {**out, **self.lists}


class Scorer:
    """One sample of one tool."""

    def __init__(self, tally, sample, findings, apart):
        self.tally, self.sample, self.findings, self.apart = tally, sample, findings, apart
        self.labels = sample.labels
        self.pairs = match(self.labels, findings, tally.relation, sample.sources.lines,
                           grouped=not tally.v1)
        self.matched = {pair[0] for pair in self.pairs.values()}
        self.left_out = {} if tally.v1 else {"repeated": [], "bareProtocols": [],
                                             "notScoredPlaces": []}
        self.at_places = []  # (finding, its entry in left_out)
        self.unresolved_labels = [lab for lab in self.labels if not lab["name"].resolved]
        self.at_line = {}
        for j, found in enumerate(findings):
            self.at_line.setdefault((found["file"], found["line"]), []).append(j)
        self.nearest = {}
        # A sample without labels and findings has a row too.
        tally.groups["sample"].setdefault(sample.name, dict.fromkeys(tally.keys, 0))

    def near_findings(self, item):
        return sorted(j for line in range(item["line"] - LINE_TOLERANCE,
                                          item["line"] + LINE_TOLERANCE + 1)
                      for j in self.at_line.get((item["file"], line), ()))

    def count(self, category, library, key, n=1):
        """Add n to the total and to every group."""
        groups = {"half": self.sample.half, "library": library, "sample": self.sample.name,
                  "category": category}
        self.tally.total[key] += n
        for kind, table in self.tally.groups.items():
            if groups[kind] is not None:
                table.setdefault(groups[kind], dict.fromkeys(self.tally.keys, 0))[key] += n

    def entry(self, item, **extra):
        out = {"sample": self.sample.name, "file": item["file"], "line": item["line"],
               "algorithm": item["name"].raw, "primitive": item["primitive"],
               "api": item.get("api"),
               "source": self.sample.sources.text(item["file"], item["line"])}
        if not self.tally.v1:
            out["canonical"] = item["name"].canonical
            if item["name"].extra:
                out["statedButNotInName"] = item["name"].extra
            if item["name"].notes:
                out["contradictions"] = item["name"].notes
        out.update(extra)
        return out

    def run(self):
        explained = self.explained_by_convention() if self.tally.v1 else {}
        for i, lab in enumerate(self.labels):
            self.score_label(i, lab, explained)
        self.count_resolution_mismatches()
        explaining = set(explained.values())
        stated = {}  # (file, line, name): names of the findings there that are accounted for
        for j in sorted(self.matched) + [j for j in range(len(self.findings))
                                         if j not in self.matched]:
            found = self.findings[j]
            said = stated.setdefault((found["file"], found["line"], found["name"].canonical), [])
            kind = None
            if j not in self.matched:
                kind = None if self.tally.v1 else self.reason_not_to_score(found, said)
                if kind:
                    self.leave_out(found, kind)
                else:
                    self.score_false_positive(found, j in explaining)
            if kind in (None, "notScoredPlaces"):
                said.append(found["name"])
        if not self.tally.v1:
            self.find_places()
            for entry in self.apart.get("unlocated", ()):
                self.count(entry["category"], "unknown", "unlocated")
            for entry in self.apart.get("repeated", ()):  # merged while reading: same column
                self.count(entry["category"], self.nearest_library(entry), "repeated")

    def reason_not_to_score(self, found, said):
        """The kind of an unmatched finding that is listed and no FP, or None."""
        lines_of = self.sample.sources.lines
        if found.get("bare") or any(
                bare["name"].canonical == found["name"].canonical
                and at_position(bare, found, lines_of) for bare in self.sample.bare_protocols):
            return "bareProtocols"
        if any(same_details(found["name"], name) for name in said):
            return "repeated"
        return "notScoredPlaces" if any(near(p, found) for p in self.sample.places) else None

    def leave_out(self, found, kind):
        def count(key, n=1):
            self.count(found["name"].category, self.library_of_false_positive(found), key, n)

        count(kind)
        entry = reader.listed(found)
        self.left_out[kind].append(entry)
        if kind == "notScoredPlaces":
            count("notScoredAtUnresolvedLabel", self.at_unresolved_label(found))
            self.at_places.append((found, entry))

    def at_unresolved_label(self, found):
        return any(at_position(lab, found, self.sample.sources.lines)
                   for lab in self.unresolved_labels)

    def find_places(self):
        """Which places of --not-scored the tool found: one statement finds one place.

        A statement is a name on a line. What a TLS call uses (version, suites) is one.
        """
        places, edges, statements = self.sample.places, {}, []
        for found, _ in self.at_places:
            name = "TLS" if found["name"].category == "tls" else found["name"].canonical
            statements.append((found["file"], found["line"], name))
        order = {s: i for i, s in enumerate(sorted(set(statements)))}
        for (found, _), statement in zip(self.at_places, statements):
            for p, place in enumerate(places):
                if near(place, found):
                    edges[(p, order[statement])] = (abs(place["line"] - found["line"]),)
        place_of = {statement: p for p, statement in assign(edges)}
        for place in places:
            self.tally.places[place["kind"]]["listed"] += 1
        for p in place_of.values():
            self.tally.places[places[p]["kind"]]["found"] += 1
        for (_, entry), statement in zip(self.at_places, statements):
            p = place_of.get(order[statement])
            if p is None:  # another statement found the place already
                p = min((cost, p) for (p, s), cost in edges.items() if s == order[statement])[1]
            place = places[p]
            self.tally.places[place["kind"]]["findings"] += 1
            entry.update(placeLine=place["line"], api=place["api"], kind=place["kind"],
                         why=place["why"])

    def explained_by_convention(self):
        """v1: unmatched labels that a free finding satisfies under conventionAlternative."""
        explained = {}
        for i, lab in enumerate(self.labels):
            alternative = lab["conventionAlternative"]
            if i in self.pairs or alternative in (None, "not-counted"):
                continue
            for j in self.near_findings(lab):
                if j not in self.matched and j not in explained.values() \
                        and self.findings[j]["name"].raw == alternative:
                    explained[i] = j
                    break
        return explained

    def score_label(self, i, lab, explained):
        def count(key, n=1):
            self.count(lab["name"].category, lab["library"], key, n)

        lists = self.tally.lists
        count("labels")
        count("unresolvedLabels", not lab["name"].resolved)
        if self.tally.v1:
            not_counted = lab["conventionAlternative"] == "not-counted" and i not in self.pairs
            count("adjustedLabels", not not_counted)
            count("adjustedCorrect", i in self.pairs or i in explained)
        if i not in self.pairs:
            count("fn")
            extra = {"origAlgorithm": lab["origAlgorithm"]}
            for key in ("isTestCode", "outsideConventions", "conventionAlternative"):
                extra[key] = lab[key]
            here = [o for o in self.apart.get("otherAssets", ()) if o["file"] and near(o, lab)]
            if here:
                count("fnWithOtherAsset")
                extra["otherAssetsHere"] = [
                    {k: o.get(k) for k in ("name", "assetType", "materialType", "line")}
                    for o in here]
            lists["fn"].append(self.entry(lab, **extra))
            return

        j, tier, reasons, relation = self.pairs[i]
        found = self.findings[j]
        count("findings")
        count("tier%d" % tier)
        count("unresolvedFindings", not found["name"].resolved)
        for reason in reasons:
            count("tier2_" + reason)
        pair = {"findingLine": found["line"], "findingAlgorithm": found["name"].raw,
                "findingPrimitive": found["primitive"]}
        if not self.tally.v1:
            if not lab["name"].resolved:
                count("unresolvedTier%d" % tier)
            pair.update(self.describe_relation(lab, found, relation, count))
            if relation == "normalised":
                lists["normalised"].append(self.entry(lab, tier=tier, **pair))
            by_primitive = [n.raw for n in (lab["name"], found["name"]) if n.by_primitive]
            if by_primitive:
                count("matchedByPrimitive")
                lists["byPrimitive"].append(self.entry(
                    lab, tier=tier, onlyByPrimitive=by_primitive, **pair))
        if tier == 2:
            lists["tier2"].append(self.entry(lab, reasons=reasons, **pair))
        differs = [k for k, v in (("converted", lab["primitive"]),
                                  ("originalLabel", lab["origPrimitive"]))
                   if found["primitive"] != v]
        if differs:
            count("primitiveDiff")
            lists["primitive"].append(self.entry(
                lab, tier=tier, differsFrom=differs, origPrimitive=lab["origPrimitive"], **pair))

    @staticmethod
    def describe_relation(lab, found, relation, count):
        out = {"findingCanonical": found["name"].canonical, "relation": relation}
        if found["name"].extra:
            out["findingStatedButNotInName"] = found["name"].extra
        if found["name"].notes:
            out["findingContradictions"] = found["name"].notes
        if relation == "normalised":
            count("normalisedNames")
        elif relation in ("family-level", "hash-not-in-conventions"):
            finding_has_less = len(found["name"].canonical) < len(lab["name"].canonical)
            out["lessDetail"] = "finding" if finding_has_less else "label"
            if relation == "family-level":
                count("familyLevelFinding" if finding_has_less else "familyLevelLabel")
            else:
                count("hashNotInConventions")
        return out

    def count_resolution_mismatches(self):
        """Unresolved findings where a resolvable label was missed, and the reverse."""
        taken = set()
        for i, lab in enumerate(self.labels):
            if i in self.pairs:
                continue
            for j in self.near_findings(lab):
                if j not in self.matched and j not in taken \
                        and self.findings[j]["name"].resolved != lab["name"].resolved:
                    taken.add(j)
                    self.count(lab["name"].category, lab["library"], "resolvableLabelsGotUnresolved"
                               if lab["name"].resolved else "unresolvedLabelsGotResolved")
                    break

    def score_false_positive(self, found, explained):
        library, category = self.library_of_false_positive(found), found["name"].category
        trap = next((t for t in self.sample.traps if near(t, found)), None)
        self.count(category, library, "findings")
        self.count(category, library, "fp")
        self.count(category, library, "unresolvedFindings", not found["name"].resolved)
        extra = {"library": library, "trap": bool(trap)}
        if self.tally.v1:
            extra["explainedByConvention"] = explained
        elif self.at_unresolved_label(found):
            self.count(category, library, "fpAtUnresolvedLabel")
            extra["atUnresolvedLabel"] = True
        self.tally.lists["fp"].append(self.entry(found, **extra))
        if trap:
            self.count(category, library, "trapFP")
            self.tally.lists["trapFP"].append(
                self.entry(found, trapLine=trap["line"], why=trap["why"]))

    def library_of_false_positive(self, found):
        return found["library"] or self.nearest_library(found)

    def nearest_library(self, found):
        place = (found["file"], found["line"])
        if place not in self.nearest:
            labels = [lab for lab in self.labels if lab["file"] == found["file"]]
            self.nearest[place] = min(
                labels, key=lambda lab: abs(lab["line"] - found["line"]))["library"] \
                if labels else "unknown"
        return self.nearest[place]


def same_details(a, b):
    """No stated detail differs (the names are known to be the same)."""
    return all(a.details[k] == b.details[k] for k in a.details.keys() & b.details.keys())


def strip_only(prefixes, sample):
    """--strip-prefix for --compat v1, which otherwise takes locations as they are."""
    def clean(location):
        for prefix in sorted((p.replace("{sample}", sample).rstrip("/") for p in prefixes),
                             key=len, reverse=True):
            if location.startswith(prefix + "/"):
                return location[len(prefix) + 1:]
        return location
    return clean


def score_tool(results, samples, mapping, options):
    """Report of one tool. options: scope, prefixes, allow_missing, v1."""
    if not results.is_dir():
        raise InputError("%s: not a folder" % results)
    v1, scope = options["v1"], options["scope"]
    tally = Tally(mapping, v1)
    files, warnings = {}, []
    apart = {"outsideScope": [], "unlocated": [], "otherAssets": [], "bareProtocols": [],
             "repeated": []}
    if not v1:
        apart["notScoredPlaces"] = []
    paths = {name: result_file(results, name) for name in samples}
    missing = [name for name, path in paths.items() if path is None]
    if missing and not options["allow_missing"]:
        raise InputError("%s: no result for: %s (--allow-missing counts them as empty)"
                         % (results, ", ".join(missing)))
    for name, sample in samples.items():
        if paths[name] is None:
            tally.add(sample, [])
            continue
        bom = reader.Bom(paths[name])
        here, bare = {}, []
        if v1:
            findings, here["unlocated"] = compat_v1.read_items(
                bom, strip_only(options["prefixes"], name))
        else:
            findings, here = reader.read_items(bom, mapping, options["prefixes"], name)
            bare = here.pop("bareProtocols")
            for found in findings + bare:
                found["library"] = None  # an API hint only pqtrail writes; see README
        files[name] = {
            "file": str(paths[name].relative_to(results)), "sha256": bom.sha256,
            "specVersion": bom.spec_version, "tools": bom.tools}
        unlocated = here["unlocated"]
        known = scope[name] if scope else {lab["file"] for lab in sample.labels}
        if known and findings and not any(f["file"] in known for f in findings):
            warnings.append("%s: no finding is in a %s file; is --strip-prefix right?"
                            % (name, "measured" if scope else "labelled"))
        if scope:
            outside = [f for f in findings if f["file"] not in scope[name]]
            findings = [f for f in findings if f["file"] in scope[name]]
            here["outsideScope"] = [reader.listed(f) for f in outside]
        if unlocated:
            warnings.append("%s: %d assets without a usable location, not scored (first: %s)"
                            % (name, len(unlocated), unlocated[0]["reason"]))
        # A bare name can only match a label that is bare as well; otherwise it is listed.
        left_out = tally.add(sample, findings + bare, here)
        scored = len(findings) + len(bare) - sum(map(len, left_out.values()))
        for kind, entries in left_out.items():
            here[kind] = here.get(kind, []) + entries
        files[name].update(scored=scored, **{k: len(v) for k, v in here.items()})
        for kind, entries in here.items():
            apart[kind] += [{"sample": name, **entry} for entry in entries]
    stated = {(t["name"], t["version"]) for f in files.values() for t in f["tools"]}
    report = {
        "metadataTools": [{"name": n, "version": v} for n, v in
                          sorted(stated, key=lambda t: (t[0] or "", t[1] or ""))],
        "samples": len(samples), "missingResults": missing, "warnings": warnings}
    report.update(tally.report())
    report["notScored"] = {k: len(v) for k, v in apart.items()}
    report.update(apart)
    report["results"] = files
    return report


# --- agreement of two label sets --------------------------------------------------------


def same_name_only(mapping):
    def relation(a, b, api):
        found = mapping.relation(a, b, api)
        return found if found in SAME_NAME else None
    return relation


def label_entry(item):
    return {"file": item["file"], "line": item["line"], "algorithm": item["name"].raw,
            "canonical": item["name"].canonical, "primitive": item["primitive"],
            "api": item["api"]}


def kind_of_disagreement(mapping, a, b):
    if a["name"].resolved != b["name"].resolved:
        return "resolved-or-unresolved"
    for long, short in ((a, b), (b, a)):
        if mapping.family_of(long["name"].canonical) == short["name"].canonical:
            return "detail"
    return "name"


def compare_labels(a, b, mapping):
    """Agreement of two samples: matched, disagreements, onlyInA, onlyInB."""
    out = {"matched": [], "disagreements": [], "onlyInA": [], "onlyInB": []}
    pairs = match(a.labels, b.labels, same_name_only(mapping),
                  lambda file: a.sources.lines(file) or b.sources.lines(file))
    for i, (j, _, reasons, relation) in sorted(pairs.items()):
        out["matched"].append({"a": label_entry(a.labels[i]), "b": label_entry(b.labels[j]),
                               "relation": relation, "otherLine": "line" in reasons})
    left = [lab for i, lab in enumerate(a.labels) if i not in pairs]
    used = {pair[0] for pair in pairs.values()}
    right = [lab for j, lab in enumerate(b.labels) if j not in used]
    close = assign({(i, j): (abs(x["line"] - y["line"]), int(x["primitive"] != y["primitive"]))
                    for i, x in enumerate(left) for j, y in enumerate(right) if near(x, y)})
    close = dict(close.keys())  # {left: right}
    for i, j in sorted(close.items()):
        out["disagreements"].append({
            "a": label_entry(left[i]), "b": label_entry(right[j]),
            "kind": kind_of_disagreement(mapping, left[i], right[j])})
    out["onlyInA"] = [label_entry(x) for i, x in enumerate(left) if i not in close]
    out["onlyInB"] = [label_entry(y) for j, y in enumerate(right) if j not in close.values()]
    return out


def agreement_figures(parts):
    c = {k: len(v) for k, v in parts.items()}
    c["agreement"] = ratio(c["matched"], sum(c.values()))
    in_a = c["matched"] + c["disagreements"] + c["onlyInA"]
    in_b = c["matched"] + c["disagreements"] + c["onlyInB"]
    return {"labelsA": in_a, "labelsB": in_b, **c, "f1": ratio(2 * c["matched"], in_a + in_b)}


def agree(samples_a, samples_b, mapping):
    for names, where in ((samples_a.keys() - samples_b.keys(), "second"),
                         (samples_b.keys() - samples_a.keys(), "first")):
        if names:
            raise InputError("samples missing in the %s label set: %s"
                             % (where, ", ".join(sorted(names))))
    total = {"matched": [], "disagreements": [], "onlyInA": [], "onlyInB": []}
    per_sample = {}
    for name in samples_a:
        parts = compare_labels(samples_a[name], samples_b[name], mapping)
        per_sample[name] = agreement_figures(parts)
        for key, entries in parts.items():
            total[key] += [{"sample": name, **e} for e in entries]
    return {"total": agreement_figures(total), "sample": per_sample, **total}
