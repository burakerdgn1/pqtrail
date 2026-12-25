"""Position rule, tiers and one-to-one assignment of tools/extcorpus/match.py.

Only the name relation is passed in. A pair needs the same file and a name relation;
tier 1: at most LINE_TOLERANCE lines apart and the same name; tier 2: a naming difference,
or both lines inside one call expression or method chain, at most LINE_WINDOW lines apart.
"""
import re

from strictjson import InputError

LINE_TOLERANCE = 1
LINE_WINDOW = 10
# Limits for one connected group: possible pairs times the smaller side.
MAX_WORK, MAX_WORK_V1_TIES = 20_000_000, 1_000_000
SAME_NAME = ("identical", "normalised")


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


def near(a, b):
    return a["file"] == b["file"] and abs(a["line"] - b["line"]) <= LINE_TOLERANCE


def at_position(a, b, lines_of):
    """The whole position rule: near, or in the same statement."""
    return a["file"] == b["file"] and (
        near(a, b) or same_statement(lines_of(a["file"]), a["line"], b["line"]))


def connected(edges):
    """The edges in groups that share no left and no right node, each group sorted."""
    root = {}

    def find(node):
        while root.setdefault(node, node) != node:
            root[node] = root[root[node]]
            node = root[node]
        return node

    for left, right in edges:
        root[find(("l", left))] = find(("r", right))
    groups = {}
    for edge in sorted(edges):
        groups.setdefault(find(("l", edge[0])), []).append(edge)
    return groups.values()


def assign(edges, left_size=None, right_size=None, v1_ties=False):
    """Maximum matching of minimum total cost: {(left, right): number of pairs}.

    edges: {(left, right): cost tuple}. left_size and right_size: how many equal items a node
    stands for (default 1). Groups that share no node cannot influence each other.
    v1_ties: choose among equally cheap paths as tools/extcorpus/match.py does; that needs the
    whole search each time. Without it the first cheapest path is taken, which is much faster.
    """
    flow = {}
    for group in connected(edges):
        sides = [len({edge[k] for edge in group}) for k in (0, 1)]
        if len(group) * min(sides) > (MAX_WORK_V1_TIES if v1_ties else MAX_WORK):
            raise InputError("too many equal names close together (%d x %d, %d possible pairs)"
                             % (*sides, len(group)))
        flow.update(assign_group([(e, edges[e]) for e in group], left_size or {},
                                 right_size or {}, v1_ties))
    return flow


def assign_group(ordered, left_size, right_size, v1_ties):
    zero = (0,) * len(ordered[0][1])
    cost_of = dict(ordered)
    left_free = {left: left_size.get(left, 1) for (left, _), _ in ordered}
    right_free = {right: right_size.get(right, 1) for (_, right), _ in ordered}
    flow = {}
    into = {right: {} for right in right_free}  # right: {left: pairs}
    last_cost = zero  # the cost of the paths never falls, so another path this cheap is optimal
    while True:
        # Cheapest augmenting path from any free left node (Bellman-Ford).
        dist = {("l", left): zero for left, free in left_free.items() if free}
        came_from = {}
        changed, end = True, None
        while changed and end is None:
            changed = False
            for (left, right), cost in ordered:
                if ("l", left) not in dist or \
                        flow.get((left, right), 0) == left_size.get(left, 1):
                    continue
                d = tuple(x + y for x, y in zip(dist[("l", left)], cost))
                if ("r", right) in dist and d >= dist[("r", right)]:
                    continue
                dist[("r", right)], came_from[("r", right)], changed = d, left, True
                if not v1_ties and right_free[right] and d <= last_cost:
                    end = right
                    break
                for back in into[right]:
                    returned = tuple(x - y for x, y in zip(d, cost_of[(back, right)]))
                    if ("l", back) not in dist or returned < dist[("l", back)]:
                        dist[("l", back)], came_from[("l", back)] = returned, right
            if not v1_ties:
                ordered = ordered[::-1]  # reaches both ends of a long chain in a few passes
        if end is None:
            ends = [(dist[("r", right)], right) for right, free in right_free.items()
                    if free and ("r", right) in dist]
            if not ends:
                return flow
            last_cost, end = min(ends)
        path, right = [], end
        while True:
            left = came_from[("r", right)]
            path.append((left, right, 1))
            if ("l", left) not in came_from:
                break
            right = came_from[("l", left)]
            path.append((left, right, -1))
        units = min([right_free[end], left_free[left]]
                    + [flow[(x, y)] for x, y, sign in path if sign < 0])
        left_free[left] -= units
        right_free[end] -= units
        for x, y, sign in path:
            flow[(x, y)] = into[y][x] = flow.get((x, y), 0) + sign * units
            if not flow[(x, y)]:
                del flow[(x, y)], into[y][x]


# --- the two tiers ----------------------------------------------------------------------


def by_file(items):
    files = {}
    for i, item in enumerate(items):
        files.setdefault(item["file"], []).append(i)
    return files


def equal_items(items, indexes, grouped, by_api):
    """[(representative, [indexes])]; without `grouped` every item stands for itself.

    by_api: the API of a label decides about family-level names, that of a finding nothing.
    """
    groups = {}
    for i in indexes:
        item = items[i]
        key = i
        if grouped:
            name = item["name"]
            key = (item["line"], name.canonical, tuple(sorted(name.details.items())),
                   item["primitive"], item["library"], item["api"] if by_api else None)
        groups.setdefault(key, []).append(i)
    return [(items[members[0]], members) for members in groups.values()]


def match(labels, findings, relation, lines_of, grouped=True):
    """{label index: (finding index, tier, reasons, relation)}.

    relation(label name, finding name, API of the label); lines_of(file) gives source lines.
    `grouped` assigns equal items together. The figures are the same; which of several equally
    good assignments is taken may differ, so --compat v1 turns it off.
    """
    pairs = {}
    found_in = by_file(findings)
    for file, left in by_file(labels).items():
        if file in found_in:
            try:
                pairs.update(match_file(labels, findings, left, found_in[file], relation,
                                        lines_of, grouped))
            except InputError as err:
                raise InputError("%s: %s" % (ascii(file)[1:-1], err)) from None
    return pairs


def match_file(labels, findings, left, right, relation, lines_of, grouped):
    pairs = {}

    def run_tier(tier, cost_and_reasons):
        used = {pair[0] for pair in pairs.values()}
        some_labels = equal_items(labels, [i for i in left if i not in pairs], grouped, True)
        some_findings = equal_items(findings, [j for j in right if j not in used], grouped, False)
        at_line = {}
        for y, (found, _) in enumerate(some_findings):
            at_line.setdefault(found["line"], []).append(y)
        edges, why = {}, {}
        for x, (lab, _) in enumerate(some_labels):
            for line in range(lab["line"] - LINE_WINDOW, lab["line"] + LINE_WINDOW + 1):
                for y in at_line.get(line, ()):
                    found = some_findings[y][0]
                    rel = relation(lab["name"], found["name"], lab["api"] or "")
                    edge = rel and cost_and_reasons(lab, found, rel, abs(lab["line"] - line))
                    if edge:
                        edges[(x, y)], why[(x, y)] = edge
        flow = assign(edges, {x: len(m) for x, (_, m) in enumerate(some_labels)},
                      {y: len(m) for y, (_, m) in enumerate(some_findings)},
                      v1_ties=not grouped)
        waiting = [iter(members) for _, members in some_labels]
        offered = [iter(members) for _, members in some_findings]
        for (x, y), units in sorted(flow.items()):
            for _ in range(units):
                i, j = next(waiting[x]), next(offered[y])
                pairs[i] = (j, tier, why[(x, y)], relation(
                    labels[i]["name"], findings[j]["name"], labels[i]["api"] or ""))

    def tier1(lab, found, rel, diff):
        if diff <= LINE_TOLERANCE and rel in SAME_NAME:
            return (diff, int(lab["primitive"] != found["primitive"]),
                    int(lab["library"] != (found["library"] or lab["library"]))), []
        return None

    def tier2(lab, found, rel, diff):
        far = diff > LINE_TOLERANCE
        if far and not same_statement(lines_of(lab["file"]), lab["line"], found["line"]):
            return None
        reasons = (["line"] if far else []) + ([] if rel in SAME_NAME else ["name"])
        return (len(reasons), diff, int(lab["primitive"] != found["primitive"])), reasons

    run_tier(1, tier1)
    run_tier(2, tier2)
    return pairs
