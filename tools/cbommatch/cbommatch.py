#!/usr/bin/env python3
"""Score CycloneDX 1.6/1.7 CBOMs of any tool against the same labels with the same rules.

  cbommatch.py score LABELS --results NAME=DIR [--results NAME=DIR ...] --out REPORT.json
  cbommatch.py agree LABELS_A LABELS_B --out REPORT.json

The rules are in README.md, the name tables in mapping-v2.json.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent

from names import Mapping  # noqa: E402
from score import (  # noqa: E402
    agree, load_not_scored, load_samples, load_scope, score_tool)
from strictjson import InputError  # noqa: E402

COLUMNS = ("labels", "findings", "tier1", "tier2", "fn", "fp", "trapFP", "precision", "recall",
           "precisionStrict", "recallStrict")
HEADS = ("labels", "found", "t1", "t2", "fn", "fp", "trapFP", "prec", "recall", "precS", "recS")
COLUMNS_V2 = COLUMNS[:7] + ("unlocated",) + COLUMNS[7:] + (
    "precisionUnlocatedAsFP", "precisionNotScoredAsFP")
HEADS_V2 = HEADS[:7] + ("unloc",) + HEADS[7:] + ("precU", "precN")
MEAN = ("samples", "samplesWithFindings", "precision", "recall", "precisionStrict", "recallStrict")
MEAN_HEADS = ("samples", "withF", "prec", "recall", "precS", "recS")
PLACE_HEADS = ("oper", "key", "tls", "exclud", "notfol")  # PLACE_KINDS of score.py
AGREEMENT = ("labelsA", "labelsB", "matched", "disagreements", "onlyInA", "onlyInB", "agreement",
             "f1")


def printable(text):
    return "".join(c if c.isprintable() else "?" for c in str(text))


def table(heads, rows):
    """rows: [(label, values)]"""
    width = max([len(printable(label)) for label, _ in rows] + [10])
    lines = ["%-*s" % (width, "") + "".join(" %7s" % h[:7] for h in heads)]
    for label, values in rows:
        lines.append("%-*s" % (width, printable(label)) + "".join(
            " %7s" % ("-" if v is None else "%.4f" % v if isinstance(v, float) else v)
            for v in values))
    return lines


def score_text(report):
    mapping = report["matcher"]["mapping"]
    out = ["cbommatch, rules %s, mapping version %s, sha256 %s"
           % (report["matcher"]["rules"], mapping["version"], mapping["sha256"]),
           "prec/recall: tier 1 + 2; precS/recS (strict): tier 1 only", ""]
    v2 = report["matcher"]["rules"] == "v2"
    heads, columns = (HEADS_V2, COLUMNS_V2) if v2 else (HEADS, COLUMNS)

    def values(c):
        return [c.get(k) for k in columns]

    out += table(heads, [(name, values(t["total"])) for name, t in report["tools"].items()])
    if v2:
        out += headlines_v2(report["tools"])
    out += ["labels not scored: bareProtocols %(bareProtocols)d, repeated %(repeated)d"
            % report["inputs"]["labelsNotScored"]]
    for name, tool in report["tools"].items():
        made_by = ", ".join("%s %s" % (t["name"], t["version"]) for t in tool["metadataTools"])
        out += ["", "== %s (metadata.tools: %s)" % (printable(name),
                                                    printable(made_by) or "not stated")]
        for kind in ("half", "category", "library", "sample"):
            if tool.get(kind):
                out += ["by " + kind]
                out += table(heads, [(k, values(c)) for k, c in tool[kind].items()])
        total = tool["total"]
        if "familyLevelFinding" in total:
            out.append("matched on a family-level name: %d (finding has less detail), %d (label "
                       "has less); hash outside CONVENTIONS names: %d" % (
                           total["familyLevelFinding"], total["familyLevelLabel"],
                           total["hashNotInConventions"]))
            names = sorted({n for e in tool["byPrimitive"] for n in e["onlyByPrimitive"]})
            out.append("matched only by the primitive drbg: %d%s" % (
                total["matchedByPrimitive"],
                " (%s)" % ", ".join(map(printable, names)) if names else ""))
        out.append("not scored: %s" % ", ".join(
            "%s %d" % item for item in tool["notScored"].items()))
        out += ["warning: " + printable(w) for w in tool["warnings"]]
    return out


def headlines_v2(tools):
    """The second headline and the means, for the first lines of the text."""
    out = ["precU: precision if findings without a usable location (unloc) were FP",
           "precN: precision if findings at places of --not-scored were FP", "",
           "resolved only: without UNRESOLVED labels and findings at their positions; compare "
           "tools with this one (fpAtU: FP left out for that)"]
    keep = [i for i, k in enumerate(COLUMNS_V2) if k not in ("trapFP", "unlocated")]
    out += table([HEADS_V2[i] for i in keep] + ["fpAtU"], [
        (name, [t["total"]["resolvedOnly"][COLUMNS_V2[i]] for i in keep]
         + [t["total"]["fpAtUnresolvedLabel"]]) for name, t in tools.items()])
    kinds = {name: t["notScoredByKind"] for name, t in tools.items()}
    if any(k["listed"] for by_kind in kinds.values() for k in by_kind.values()):
        out += ["", "places of --not-scored, found/listed"]
        out += table(PLACE_HEADS, [(name, ["%(found)d/%(listed)d" % k for k in by_kind.values()])
                                   for name, by_kind in kinds.items()])
        out += ["findings there"]
        out += table(PLACE_HEADS, [(name, [k["findings"] for k in by_kind.values()])
                                   for name, by_kind in kinds.items()])
    for title, part in (("all labels", lambda m: m), ("resolved only", lambda m: m["resolvedOnly"])):
        out += ["", "mean of the samples that have labels, %s" % title]
        out += table(MEAN_HEADS, [(name, [part(t["sampleMean"])[k] for k in MEAN])
                                  for name, t in tools.items()])
    return out + [""]


def agree_text(report):
    out = ["cbommatch agree, mapping version %(version)s, sha256 %(sha256)s"
           % report["matcher"]["mapping"], ""]
    rows = [("total", report["total"])] + list(report["sample"].items())
    return out + table(("inA", "inB", "matched", "differ", "onlyA", "onlyB", "agree", "f1"),
                       [(name, [c[k] for k in AGREEMENT]) for name, c in rows])


def matcher(mapping, rules):
    code = hashlib.sha256()  # the rules that are not data: the mapping alone does not fix them
    for path in sorted(HERE.glob("*.py")):
        code.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return {"name": "cbommatch", "rules": rules, "codeSha256": code.hexdigest(), "mapping": {
        "version": mapping.version, "date": mapping.date, "sha256": mapping.sha256}}


def labels_not_scored(samples):
    """Counts and entries of what the label files state and the rules do not score."""
    out = {}
    for kind in ("bareProtocols", "repeated"):
        entries = [{"sample": s.name, **e} for s in samples.values() for e in s.not_scored[kind]]
        out[kind], out[kind + "List"] = len(entries), entries
    return out


def missing_sources(*label_sets):
    """(labelled files without a source, number of labelled files).

    With two label sets a source that one of them has is enough, as in agree().
    """
    found = {}
    for samples in label_sets:
        for s in samples.values():
            for file in {lab["file"] for lab in s.labels}:
                key = "%s/%s" % (s.name, file)
                found[key] = found.get(key, False) or any(
                    other[s.name].sources.has(file) for other in label_sets if s.name in other)
    return sorted(key for key, has in found.items() if not has), len(found)


def source_warnings(missing, count):
    if not missing:
        return []
    return ["%d of %d labelled files have no source, so the same-statement rule is off there "
            "(first: %s)" % (len(missing), count, missing[0])]


def run_score(args, mapping):
    v1 = args.compat == "v1"
    samples, skipped = load_samples(args.labels, mapping, v1, args.source_root)
    scope, scope_sha256 = load_scope(args.scope, samples) if args.scope else (None, None)
    if args.not_scored and v1:
        raise InputError("--not-scored does not exist in the rules of --compat v1")
    places_sha256 = load_not_scored(args.not_scored, samples, scope) if args.not_scored else None
    missing, labelled = missing_sources(samples)
    options = {"scope": scope, "prefixes": args.strip_prefix, "v1": v1,
               "allow_missing": args.allow_missing}
    tools = {}
    for text in args.results:
        name, equals, folder = text.partition("=")
        if not (name and equals and folder):
            raise InputError("--results %s: expected NAME=DIR" % text)
        if name in tools:
            raise InputError("--results: %s is given twice" % name)
        tools[name] = score_tool(Path(folder), samples, mapping, options)
    return {
        "matcher": matcher(mapping, "v1" if v1 else "v2"),
        "inputs": {
            "labels": {s.name: s.inputs for s in samples.values()},
            "labelsNotScored": labels_not_scored(samples),
            "foldersWithoutLabels": skipped, "scopeSha256": scope_sha256,
            "notScoredSha256": places_sha256,
            "stripPrefix": args.strip_prefix, "allowMissing": args.allow_missing,
            "sourcesNotFound": missing},
        "warnings": source_warnings(missing, labelled),
        "tools": tools}


def run_agree(args, mapping):
    a, skipped_a = load_samples(args.labels_a, mapping, source_root=args.source_root)
    b, skipped_b = load_samples(args.labels_b, mapping, source_root=args.source_root)
    result = agree(a, b, mapping)
    missing, labelled = missing_sources(a, b)
    inputs = {"labelsA": {s.name: s.inputs for s in a.values()},
              "labelsB": {s.name: s.inputs for s in b.values()},
              "labelsNotScored": {"a": labels_not_scored(a), "b": labels_not_scored(b)},
              "foldersWithoutLabels": {"a": skipped_a, "b": skipped_b},
              "sourcesNotFound": missing}
    return {"matcher": matcher(mapping, "v2"), "inputs": inputs,
            "warnings": source_warnings(missing, labelled), **result}


def parse(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    score = commands.add_parser("score", help="score result files against labels",
                                allow_abbrev=False)
    score.add_argument("labels", type=Path, help="folder with <sample>/expected.cbom.json")
    score.add_argument("--results", action="append", required=True, metavar="NAME=DIR",
                       help="results of one tool: DIR/<sample>.cbom.json or .json; repeatable")
    score.add_argument("--scope", type=Path, help="measured files per sample (JSON)")
    score.add_argument("--not-scored", type=Path, metavar="FILE",
                       help="places of real cryptography that the labels do not count (JSON)")
    score.add_argument("--strip-prefix", action="append", default=[], metavar="PREFIX",
                       help="path prefix to remove from locations; {sample} is the sample name; "
                            "applies to every tool; repeatable")
    score.add_argument("--allow-missing", action="store_true",
                       help="a sample without a result file counts as empty")
    score.add_argument("--compat", choices=["v1"], help="rules of tools/extcorpus/match.py")
    score.set_defaults(run=run_score, text=score_text)
    compare = commands.add_parser("agree", help="compare two label sets of the same files",
                                  allow_abbrev=False)
    compare.add_argument("labels_a", type=Path)
    compare.add_argument("labels_b", type=Path)
    compare.set_defaults(run=run_agree, text=agree_text)
    for command in (score, compare):
        command.add_argument("--source-root", type=Path,
                             help="sources at DIR/<sample>/ (default: meta.json, else the "
                                  "sample folder)")
        command.add_argument("--out", type=Path, required=True, help="JSON report")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse(argv)
    try:
        report = args.run(args, Mapping())
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (InputError, OSError) as err:
        print("cbommatch: error: %s" % printable(err), file=sys.stderr)
        return 2
    text = "\n".join(args.text(report)) + "\n"
    sys.stdout.write(text.encode("ascii", "backslashreplace").decode())
    tools = report.get("tools", {}).values()
    for warning in report["warnings"] + [w for tool in tools for w in tool["warnings"]]:
        print("cbommatch: warning: %s" % printable(warning), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
