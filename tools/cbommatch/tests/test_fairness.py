"""Rules that keep the score from depending on pqtrail's vocabulary or on a tool's habits."""
import itertools
import json
import random
import time

from support import InProcess, asset, component, protocol, write

from names import Mapping

M = Mapping()
HASH, ENCRYPT = "node:crypto.createHash", "webcrypto.subtle.encrypt"
S1 = "TLS_AES_128_GCM_SHA256"


def unresolved(*places):
    return asset("UNRESOLVED", places, resolution="unresolved")


class ResolvedOnly(InProcess):
    """The headline without UNRESOLVED labels and without findings at their places."""

    def second(self, *args):
        self.report = self.score_one(*args)
        return self.report["total"]["resolvedOnly"]

    def test_a_tool_without_a_marker_loses_nothing(self):
        self.label("s", asset("MD5", [("a.js", 1)]), unresolved(("a.js", 10)))
        perfect = {"labels": 1, "findings": 1, "tier1": 1, "tier2": 0, "fn": 0, "fp": 0,
                   "precision": 1.0, "recall": 1.0, "precisionStrict": 1.0, "recallStrict": 1.0,
                   "precisionUnlocatedAsFP": 1.0, "precisionNotScoredAsFP": 1.0}
        for at_choice, first in (
                ([unresolved(("a.js", 10))], {"fn": 0, "fp": 0}),
                ([], {"fn": 1, "fp": 0}),
                ([asset("SHA-256", [("a.js", 10)]), asset("SHA-1", [("a.js", 11)])],
                 {"fn": 1, "fp": 2})):
            self.result("s", asset("MD5", [("a.js", 1)]), *at_choice)
            self.assertEqual(self.second(), perfect)
            self.assertCounts(self.report, labels=2, **first)

    def test_errors_elsewhere_stay(self):
        self.label("s", asset("MD5", [("a.js", 1)]), unresolved(("a.js", 10)))
        self.result("s", asset("SHA-1", [("a.js", 1), ("a.js", 12), ("b.js", 10)]),
                    unresolved(("a.js", 1)))
        got = self.second()
        self.assertEqual((got["fn"], got["fp"], got["precision"], got["recall"]), (1, 4, 0.0, 0.0))

    def test_a_finding_that_matches_a_resolved_label_stays(self):
        self.label("s", asset("MD5", [("a.js", 9)]), unresolved(("a.js", 10)))
        self.result("s", asset("MD5", [("a.js", 10)]))
        got = self.second()
        self.assertEqual((got["tier1"], got["findings"], got["recall"]), (1, 1, 1.0))

    def test_position_is_v1s_same_statement_too(self):
        source = "f(\n a ? 'x'\n  : 'y',\n b,\n);\ng();\n"
        self.label("s", unresolved(("a.js", 1)), a=source)
        self.result("s", asset("MD5", [("a.js", 4), ("a.js", 6)]))
        self.assertEqual(self.second()["fp"], 1)
        self.assertEqual([f.get("atUnresolvedLabel", False) for f in self.report["fp"]],
                         [True, False])

    def test_unresolved_label_found_on_another_line(self):
        self.label("s", unresolved(("a.js", 1)), a="f(\n a,\n b,\n c)\n")
        self.result("s", unresolved(("a.js", 4)))
        got = self.second()
        self.assertCounts(self.report, tier2=1, labels=1)
        self.assertEqual((got["labels"], got["tier2"], got["fn"], got["findings"]), (0, 0, 0, 0))

    def test_what_it_leaves_out_is_printed_beside_it(self):
        self.label("s", asset("MD5", [("a.js", 1)]), unresolved(("a.js", 10)))
        self.result("s", asset("MD5", [("a.js", 1)]), asset("MD4", [("a.js", 9), ("a.js", 10)]))
        self.score()
        lines = self.stdout.splitlines()
        start = next(i for i, x in enumerate(lines) if x.startswith("resolved only"))
        self.assertEqual(lines[start + 2].split()[1:][lines[start + 1].split().index("fpAtU")], "2")

    def test_strict_and_raw_and_groups(self):
        self.label("s", asset("AES-256-GCM", [("a.js", 1)], api=ENCRYPT),
                   asset("MD5", [("a.js", 5)], api=HASH), unresolved(("a.js", 9)))
        self.result("s", asset("AES-GCM", [("a.js", 1)]), asset("MD5", [("a.js", 5)]),
                    unresolved(("a.js", 9)))
        got = self.second()
        self.assertEqual((got["recall"], got["recallStrict"], got["precisionStrict"]),
                         (1.0, 0.5, 0.5))
        self.assertEqual(self.report["category"]["hash"]["resolvedOnly"]["recall"], 1.0)
        self.assertEqual(self.report["category"]["unresolved"]["resolvedOnly"]["labels"], 0)
        self.assertIn("resolved only", self.stdout)

    def test_not_in_compat_v1(self):
        self.label("s", unresolved(("a.js", 1)))
        self.result("s")
        self.score("--compat", "v1")
        text = (self.dir / "report.json").read_text() + self.stdout
        for word in ("resolvedOnly", "resolved only", "sampleMean", "UnlocatedAsFP"):
            self.assertNotIn(word, text)


class RandomGenerators(InProcess):
    GENERIC = ["CSPRNG", "csprng", "SecureRandom", "randomBytes", "crypto.randomBytes",
               "node:crypto.randomBytes", "getRandomValues", "crypto.getRandomValues",
               "randomUUID", "randomInt", "randomFill", "randomFillSync", "DRBG", "PRNG", "RNG",
               "CSRNG", "UUIDv4", "NativePRNG", "window.crypto.getRandomValues",
               "crypto.webcrypto.getRandomValues", "globalThis.crypto.randomUUID()",
               "java.security.SecureRandom", "node:crypto/randomInt", "sodium.randombytes_buf"]
    BY_PRIMITIVE = ["random", "nonce source", "x", "os.urandom"]
    NAMED = ["CTR-DRBG", "CTR_DRBG", "AES-256-CTR-DRBG", "CTR-DRBG-AES-256", "Hash_DRBG",
             "Hash-DRBG-SHA-256", "HMAC-DRBG", "HMAC_DRBG(SHA-512)", "Dual_EC_DRBG", "Fortuna",
             "Yarrow", "SHA1PRNG", "ANSI X9.31", "FIPS 186-2 PRNG", "Mersenne Twister", "MT19937",
             "Math.random", "xorshift128+", "ISAAC", "Foo-DRBG", "ChaCha20-DRBG", "LCG", "MT",
             "Mersenne Twister 19937", "java.util.Random", "java.util.Random.nextInt",
             "std::mt19937", "Fortuna.randomBytes", "xorshift.randomInt", "Hash_DRBG.randomBytes",
             "Dual_EC_DRBG.randomBytes", "SplittableRandom", "ThreadLocalRandom"]

    def test_generic_names(self):
        label = M.algorithm("CSPRNG", {"primitive": "drbg"})
        for primitive in ("drbg", "other", None):
            for name in self.GENERIC:
                got = M.algorithm(name, {"primitive": primitive})
                self.assertEqual((got.canonical, got.category), ("CSPRNG", "random"), name)
                self.assertTrue(M.relation(label, got, ""))
                self.assertTrue(M.relation(got, label, ""))
        for name in self.BY_PRIMITIVE:
            self.assertEqual(M.algorithm(name, {"primitive": "drbg"}).canonical, "CSPRNG", name)
            self.assertNotEqual(M.algorithm(name, {"primitive": "hash"}).canonical, "CSPRNG")
            self.assertNotEqual(M.algorithm(name).canonical, "CSPRNG")

    def test_named_constructions_stay_different(self):
        label = M.algorithm("CSPRNG", {"primitive": "drbg"})
        for name, primitive in itertools.product(self.NAMED, ("drbg", None)):
            got = M.algorithm(name, {"primitive": primitive})
            self.assertNotEqual(got.canonical, "CSPRNG", name)
            self.assertEqual(got.category, "random", name)
            self.assertIsNone(M.relation(label, got, ENCRYPT), name)
            self.assertIsNone(M.relation(got, label, ENCRYPT), name)
            self.assertEqual(M.algorithm(got.canonical).canonical, got.canonical)

    def test_construction_in_the_properties(self):
        for props in ({"mode": "ctr"}, {"algorithmFamily": "Fortuna"},
                      {"algorithmFamily": "Yarrow"}):
            got = M.algorithm("DRBG", {"primitive": "drbg", **props})
            self.assertNotEqual(got.canonical, "CSPRNG", props)
        self.assertEqual(M.algorithm("DRBG", {"mode": "ctr"}).canonical, "CTR-DRBG")
        self.assertEqual(M.algorithm("DRBG", {"algorithmFamily": "Fortuna",
                                              "parameterSetIdentifier": "256"}).canonical,
                         "Fortuna")

    def test_names_that_say_nothing_or_something_else(self):
        for name in ("", " ", "KDF", "X9.63-KDF", "hash", "MAC", "cipher", "signature"):
            got = M.algorithm(name, {"primitive": "drbg"})
            self.assertNotEqual((got.canonical, got.by_primitive), ("CSPRNG", True), name)
            self.assertEqual(got.category, "other", name)
        for name in ("Random", "insecureRandomBytes", "myRandomInt", "randomBytesFoo"):
            self.assertEqual(M.algorithm(name).category, "other", name)

    def test_matched_only_through_the_primitive_is_listed(self):
        self.label("s", asset("CSPRNG", [("a.js", 1), ("a.js", 5)], "drbg"))
        self.result("s", asset("os.urandom", [("a.js", 1), ("a.js", 9)], "drbg"),
                    asset("randomBytes", [("a.js", 5)], "drbg"))
        report = self.score_one()
        self.assertCounts(report, tier1=2, fp=1, matchedByPrimitive=1)
        self.assertEqual([(e["line"], e["onlyByPrimitive"]) for e in report["byPrimitive"]],
                         [(1, ["os.urandom"])])
        self.assertIn("only by the primitive drbg: 1 (os.urandom)", self.stdout)
        # The other direction: the label is the one without a known name.
        self.label("s", asset("os.urandom", [("a.js", 1)], "drbg"))
        self.result("s", asset("CSPRNG", [("a.js", 1)], "drbg"))
        self.assertCounts(self.score_one(), tier1=1, matchedByPrimitive=1)

    def test_known_other_algorithms_are_not_generators(self):
        self.assertEqual(M.algorithm("SHA-256", {"primitive": "drbg"}).canonical, "SHA-256")
        self.assertEqual(M.algorithm("x", {"primitive": "drbg"}, "1.2.840.113549.2.5").canonical,
                         "MD5")
        self.assertFalse(M.algorithm("unknown", {"primitive": "drbg"}).resolved)
        # An OID names one specific thing, known here or not.
        self.assertEqual(M.algorithm("1.2.3.4.5", {"primitive": "drbg"}).canonical, "1.2.3.4.5")

    def test_scored(self):
        self.label("s", asset("CSPRNG", [("a.js", 1), ("a.js", 5)], "drbg"))
        self.result("s", asset("randomBytes", [("a.js", 1)], "drbg"),
                    asset("CTR-DRBG", [("a.js", 5)], "drbg"))
        self.assertCounts(self.score_one(), tier1=1, fn=1, fp=1)


class Repeats(InProcess):
    COLUMNS = {"none": (None, None, None), "same": (7, 7, 7), "different": (7, 20, 40)}

    def places(self, columns, n):
        return [{"location": "a.js", "line": 3, **({} if c is None else {"offset": c})}
                for c in self.COLUMNS[columns][:n]]

    def test_same_cost_with_and_without_columns(self):
        for columns, n in itertools.product(self.COLUMNS, (1, 2, 3)):
            self.label("s", asset("MD5", self.places("different", 1)))
            self.result("s", asset("md5", self.places(columns, n)))
            report = self.score_one()
            self.assertCounts(report, tier1=1, findings=1, fp=0, repeated=n - 1)
            self.assertEqual(report["notScored"]["repeated"], n - 1)
            self.assertEqual(len(report["repeated"]), n - 1)

    def test_wrong_statement_repeated_costs_one(self):
        for columns, n in itertools.product(self.COLUMNS, (1, 2, 3)):
            self.label("s", asset("MD5", [("a.js", 3)]))
            self.result("s", asset("SHA-1", self.places(columns, n)))
            self.assertCounts(self.score_one(), tier1=0, findings=1, fp=1, repeated=n - 1)

    def test_two_labelled_calls_need_two_findings(self):
        self.label("s", asset("MD5", self.places("different", 2)))
        for columns, n, tp in (("none", 1, 1), ("none", 2, 2), ("different", 1, 1),
                               ("different", 2, 2), ("different", 3, 2), ("none", 3, 2),
                               ("same", 2, 1)):  # the same call twice is not two calls
            self.result("s", asset("MD5", self.places(columns, n)))
            self.assertCounts(self.score_one(), labels=2, tier1=tp, fn=2 - tp, fp=0)

    def test_only_the_same_name_on_the_same_line(self):
        self.label("s", asset("RSASSA-PKCS1-SHA-256", [("a.js", 3)], parameterSetIdentifier="2048"))
        for other in (asset("SHA-1", [("a.js", 3)]), asset("RS256", [("a.js", 4)]),
                      asset("RS256", [("b.js", 3)]), asset("RS384", [("a.js", 3)]),
                      asset("RS256", [("a.js", 3)], parameterSetIdentifier="4096")):
            self.result("s", asset("RS256", [("a.js", 3)], parameterSetIdentifier="2048"), other)
            self.assertCounts(self.score_one(), tier1=1, fp=1, repeated=0)

    def test_repeat_of_a_family_level_pair_and_of_unresolved(self):
        self.label("s", asset("AES-256-GCM", [("a.js", 3)], api=ENCRYPT), unresolved(("a.js", 9)))
        self.result("s", asset("AES-GCM", [("a.js", 3), ("a.js", 3)]),
                    unresolved(("a.js", 9), ("a.js", 9)))
        self.assertCounts(self.score_one(), tier1=1, tier2=1, fp=0, repeated=2)


class NotScoredPlaces(InProcess):
    def setUp(self):
        super().setUp()
        self.label("s", asset("MD5", [("a.js", 3)]))
        self.label("other")
        self.result("other", asset("MD5", [("a.js", 20)]))
        self.file = self.dir / "places.json"
        self.place = {"file": "a.js", "line": 20, "api": "node:crypto.randomUUID", "kind": "excluded",
                      "why": "section 5"}

    def test_unmatched_finding_there_is_listed(self):
        write(self.file, {"s": [self.place]})
        self.result("s", asset("MD5", [("a.js", 3)]), asset("CSPRNG", [("a.js", 21)]),
                    asset("foo", [("a.js", 19)]), asset("CSPRNG", [("a.js", 22), ("b.js", 20)]))
        report = self.score_one("--not-scored", self.file)
        self.assertCounts(report, tier1=1, fp=3, notScoredPlaces=2)  # 2 in s, 1 in "other"
        self.assertEqual(report["notScored"]["notScoredPlaces"], 2)
        self.assertEqual({(p["line"], p["why"]) for p in report["notScoredPlaces"]},
                         {(19, "section 5"), (21, "section 5")})
        self.assertCounts(self.score_one(), fp=5, notScoredPlaces=0)

    def test_a_match_counts_as_usual(self):
        write(self.file, {"s": [{**self.place, "line": 3}]})
        self.result("s", asset("MD5", [("a.js", 3)]))
        self.assertCounts(self.score_one("--not-scored", self.file), tier1=1, findings=2, fn=0)
        self.result("s")
        self.assertCounts(self.score_one("--not-scored", self.file), tier1=0, fn=1)

    def test_bad_files(self):
        self.result("s")
        for doc, message in (
                ({"x": []}, "has no labels"), ({"s": {}}, "expected a list"),
                ({"s": ["a.js"]}, "expected an object"), ({"s": None}, "s: missing"),
                ({"s": [{**self.place, "line": "20"}]}, "expected an integer"),
                ({"s": [{**self.place, "line": 0}]}, "not a line number"),
                ({"s": [{**self.place, "line": -4}]}, "not a line number"),
                ({"s": [{**self.place, "file": "/a.js"}]}, "absolute path"),
                ({"s": [{**self.place, "why": " "}]}, "why: empty"),
                ({"s": [{**self.place, "kind": "other"}]}, "kind: 'other' is not one of"),
                ({"s": [{**self.place, "kind": 1}]}, "expected a string"),
                ({"s": [{**self.place, "note": "x"}]}, "unknown key 'note'"),
                ({"s": [self.place, self.place]}, "given twice"),
                *(({"s": [{k: v for k, v in self.place.items() if k != key}]}, key + ": missing")
                  for key in self.place)):
            write(self.file, doc)
            self.assertIn(message, self.score_fails("--not-scored", self.file))
        write(self.file, "{")
        self.assertIn("not valid JSON", self.score_fails("--not-scored", self.file))

    def test_precision_with_these_findings_as_fp(self):
        """A tool that also says MD4 at every such place does not look perfect."""
        write(self.file, {"s": [{**self.place, "line": n} for n in (10, 20, 30)]})
        self.result("other")
        self.result("s", asset("MD5", [("a.js", 3)]), asset("MD4", [("a.js", n)
                                                                    for n in (10, 20, 30)]))
        total = self.score_one("--not-scored", self.file)["total"]
        self.assertEqual((total["precision"], total["precisionNotScoredAsFP"]), (1.0, 0.25))
        self.assertEqual(total["resolvedOnly"]["precisionNotScoredAsFP"], 0.25)
        lines = self.stdout.splitlines()
        for i in [i for i, x in enumerate(lines) if x.split()[:1] == ["labels"]][:2]:
            self.assertEqual(lines[i + 1].split()[1:][lines[i].split().index("precN")], "0.2500")

    def test_not_at_unresolved_labels_in_the_second_headline(self):
        self.label("s", asset("MD5", [("a.js", 3)]), unresolved(("a.js", 20)))
        write(self.file, {"s": [self.place]})
        self.result("s", asset("MD5", [("a.js", 3)]), asset("MD4", [("a.js", 20)]))
        total = self.score_one("--not-scored", self.file)["total"]
        self.assertEqual(total["precisionNotScoredAsFP"], 0.3333)  # with the FP in "other"
        self.result("other")
        total = self.score_one("--not-scored", self.file)["total"]
        self.assertEqual(total["precisionNotScoredAsFP"], 0.5)
        self.assertEqual(total["resolvedOnly"]["precisionNotScoredAsFP"], 1.0)

    def test_repeats_cost_the_same_there(self):
        write(self.file, {"s": [self.place]})
        self.result("other")
        for columns in ((None, None), (4, 4), (4, 9)):
            self.result("s", asset("MD5", [("a.js", 3)]), asset("CSPRNG", [
                {"location": "a.js", "line": 20, **({} if c is None else {"offset": c})}
                for c in columns]))
            self.assertCounts(self.score_one("--not-scored", self.file), notScoredPlaces=1,
                              repeated=1, precisionNotScoredAsFP=0.5)

    def test_places_found_per_kind(self):
        kinds = ("operation", "key", "tls", "excluded", "not-followed")
        write(self.file, {
            "s": [{**self.place, "kind": kind, "line": 20 + 10 * i}
                  for i, kind in enumerate(kinds)]
                 + [{**self.place, "kind": "not-followed", "line": n} for n in (100, 101)],
            "other": [{**self.place, "kind": "not-followed", "file": "b.js"}]})
        self.result("other")

        def by_kind(*findings):
            self.result("s", *findings)
            report = self.score_one("--not-scored", self.file)
            self.assertEqual(list(report["notScoredByKind"]), list(kinds))
            self.assertEqual(sum(k["findings"] for k in report["notScoredByKind"].values()),
                             report["total"]["notScoredPlaces"])
            return {k: (v["found"], v["listed"], v["findings"])
                    for k, v in report["notScoredByKind"].items() if v["found"]}

        self.assertEqual(by_kind(), {})
        self.assertEqual(by_kind(asset("x", [("a.js", 21), ("a.js", 40)])),
                         {"operation": (1, 1, 1), "tls": (1, 1, 1)})
        self.assertIn("1/1", self.stdout)
        self.assertIn("0/4", self.stdout)
        # Two names at one place find it once; one finding between two places finds one.
        self.assertEqual(by_kind(asset("x", [("a.js", 30)]), asset("y", [("a.js", 30)])),
                         {"key": (1, 1, 2)})
        self.assertEqual(by_kind(asset("x", [("a.js", 101)])), {"not-followed": (1, 4, 1)})
        self.assertEqual(by_kind(asset("x", [("a.js", 100), ("a.js", 102)])),
                         {"not-followed": (2, 4, 2)})
        # What one TLS call uses is one statement.
        write(self.file, {"s": [{**self.place, "kind": "tls", "line": n} for n in (40, 41)]})
        got = by_kind(protocol("TLS", [("a.js", 40)], type="tls", version="1.2", suites=[S1]))
        self.assertEqual(got, {"tls": (1, 2, 2)})
        # The nearest place; between two equally near ones the order in the file is irrelevant.
        for lines, line, kind in (((20, 21), 21, "tls"), ((20, 22), 21, "key")):
            places = [{**self.place, "kind": k, "line": n} for k, n in zip(("key", "tls"), lines)]
            for order in (places, places[::-1]):
                write(self.file, {"s": order})
                self.assertEqual(by_kind(asset("x", [("a.js", line)])), {kind: (1, 1, 1)})
        # A finding that belongs to a label finds no place.
        write(self.file, {"s": [{**self.place, "line": 3}]})
        self.assertEqual(by_kind(asset("MD5", [("a.js", 3)])), {})
        self.assertEqual(by_kind(asset("MD5", [("a.js", 3)] * 2)), {})

    def test_places_of_a_missing_result_are_listed(self):
        write(self.file, {"s": [self.place]})
        report = self.score_one("--not-scored", self.file, "--allow-missing")
        self.assertEqual(report["notScoredByKind"]["excluded"],
                         {"listed": 1, "found": 0, "findings": 0})

    def test_scope_and_compat(self):
        self.result("s")
        write(self.file, {"s": [self.place]})
        scope = write(self.dir / "scope.json", {"samples": {"s": ["a.js"], "other": ["a.js"]}})
        self.score("--not-scored", self.file, "--scope", scope)
        write(self.file, {"s": [{**self.place, "file": "b.js"}]})
        self.assertIn("outside the scope",
                      self.score_fails("--not-scored", self.file, "--scope", scope))
        self.assertIn("--compat v1", self.score_fails("--not-scored", self.file, "--compat", "v1"))

    def test_the_file_is_part_of_the_record(self):
        self.result("s")
        write(self.file, {"s": [self.place]})
        self.assertRegex(self.score("--not-scored", self.file)["inputs"]["notScoredSha256"],
                         "^[0-9a-f]{64}$")


class Reporting(InProcess):
    def test_missing_sources_are_warned(self):
        self.label("s", asset("MD5", [("a.js", 3), ("b.js", 3)]), a="x\n")
        self.result("s")
        report = self.score()
        self.assertEqual(report["inputs"]["sourcesNotFound"], ["s/b.js"])
        self.assertIn("1 of 2 labelled files have no source", self.stderr)
        self.assertIn("s/b.js", self.stderr)
        write(self.dir / "labels" / "s" / "b.js", "")
        self.score()
        self.assertNotIn("source", self.stderr)

    def test_unlocated_as_false_positive(self):
        self.label("s", asset("MD5", [("a.js", 3)]))
        self.result("s", asset("MD5", [("a.js", 3)]), asset("SHA-1"),
                    asset("SHA-256", [{"location": "a.js"}, {"location": "/x", "line": 2}]))
        report = self.score_one()
        self.assertCounts(report, unlocated=3, precision=1.0, precisionUnlocatedAsFP=0.25)
        self.assertEqual(report["total"]["resolvedOnly"]["precisionUnlocatedAsFP"], 0.25)
        self.assertEqual(report["sample"]["s"]["unlocated"], 3)
        head = next(x for x in self.stdout.splitlines() if "labels" in x and "found" in x)
        row = next(x for x in self.stdout.splitlines() if x.startswith("t "))
        self.assertEqual(row.split()[1:][head.split().index("unloc")], "3")
        self.assertIn("0.2500", row)

    def test_bare_tls_finding_where_the_labels_bare_tls_is_listed(self):
        def tls(**kwargs):
            return protocol("TLS", [("a.js", 3)], type="tls", **kwargs)

        self.label("s", tls(suites=[S1]))
        for bare in (tls(), asset("TLS", [("a.js", 4)])):
            self.result("s", tls(suites=[S1]), bare)
            report = self.score_one()
            self.assertCounts(report, labels=1, tier1=1, fp=0)
            self.assertEqual(report["notScored"]["bareProtocols"], 2)
        # Another protocol, another place or a label that states a version: an error as before.
        for bare in (protocol("DTLS", [("a.js", 3)], type="dtls"), asset("TLS", [("a.js", 9)])):
            self.result("s", bare)
            self.assertCounts(self.score_one(), fn=1, fp=1)
        self.label("s", tls(version="1.2"))
        self.result("s", tls())
        self.assertCounts(self.score_one(), fn=1, fp=1)
        # The other direction: the label is only "TLS", the finding says so and lists suites.
        self.label("s", tls())
        self.result("s", tls(suites=[S1]))
        self.assertCounts(self.score_one(), labels=1, tier1=1, fn=0, fp=1)

    def test_mean_over_samples(self):
        self.label("big", *[asset("MD5", [("a.js", 5 * i)]) for i in range(1, 9)])
        self.label("small", asset("MD5", [("a.js", 3)]), unresolved(("a.js", 9)))
        self.label("silent", asset("MD5", [("a.js", 3)]))
        self.label("only-unresolved", unresolved(("a.js", 3)))
        self.label("trap")
        self.result("big", *[asset("MD5", [("a.js", 5 * i)]) for i in range(1, 9)])
        self.result("small", asset("MD5", [("a.js", 3)]), asset("SHA-1", [("a.js", 20)]))
        for sample in ("silent", "only-unresolved"):
            self.result(sample)
        self.result("trap", asset("MD5", [("a.js", 3)]))
        mean = self.score_one()["sampleMean"]
        self.assertEqual(mean["samples"], 4)  # not "trap": it has no labels
        self.assertEqual(mean["samplesWithFindings"], 2)
        self.assertEqual((mean["precision"], mean["recall"]), (0.75, 0.375))
        self.assertEqual(mean["resolvedOnly"], {
            "samples": 3, "samplesWithFindings": 2, "precision": 0.75, "recall": 0.6667,
            "precisionStrict": 0.75, "recallStrict": 0.6667})
        self.assertIn("mean of the samples", self.stdout)


class Speed(InProcess):
    def timed(self, labels, findings, *args):
        self.label("s", *labels)
        self.result("s", *findings)
        start = time.monotonic()
        report = self.score_one(*args)
        self.assertLess(time.monotonic() - start, 5)
        return report

    def test_many_equal_names_on_one_line(self):
        report = self.timed([asset("MD5", [("a.js", 3)] * 200)],
                            [asset("md5", [("a.js", 3)] * 5000)])
        self.assertCounts(report, tier1=200, fp=0, repeated=4800)

    def test_many_equal_names_on_neighbouring_lines(self):
        report = self.timed([asset("MD5", [("a.js", 1 + i % 50) for i in range(200)])],
                            [asset("md5", [("a.js", 1 + i % 50) for i in range(400)])])
        self.assertCounts(report, tier1=200, fp=0, repeated=200)

    def test_long_run_of_neighbouring_lines(self):
        """1000 lines in a row with the same name: each could match three findings."""
        lines = [("a.js", i) for i in range(1, 1001)]
        for findings, tp in ((lines, 1000), (lines[1:] + [("a.js", 1001)], 1000),
                             (lines[::2], 500)):
            report = self.timed([asset("MD5", lines)], [asset("md5", findings)])
            self.assertCounts(report, tier1=tp, fn=1000 - tp, fp=0)

    def test_documented_limit(self):
        self.label("s", asset("MD5", [("a.js", 3)] * 200))
        self.result("s", asset("MD5", [("a.js", 3)] * 5000))
        start = time.monotonic()
        self.assertIn("a.js: too many equal names", self.score_fails("--compat", "v1"))
        self.assertLess(time.monotonic() - start, 5)

    def test_items_that_differ_are_not_grouped(self):
        at = [("a.js", 3)]
        # primitive: the label takes the finding that has the same one
        both = [asset("MD5", at, "hash"), asset("MD5", at, "mac")]
        for label in both:
            self.assertCounts(self.timed([label], both), tier1=1, primitiveDiff=0, repeated=1)
        # a detail that the name does not show
        sizes = [asset("RS256", at, "signature", parameterSetIdentifier=n)
                 for n in ("2048", "4096")]
        for label in sizes:
            self.assertCounts(self.timed([label], sizes), tier1=1, fp=1)
        # the API of the label: only one of the two may match a name without the size
        labels = [asset("AES-256-GCM", at, api=api)
                  for api in (ENCRYPT, "webcrypto.subtle.generateKey")]
        self.assertCounts(self.timed(labels, [asset("AES-GCM", at)] * 2), tier2=1, fn=1)

    def test_grouping_equal_items_changes_no_figure(self):
        """The grouped assignment against the item-by-item one, on random crowded files."""
        from matching import match
        rng = random.Random(5)
        names = [M.algorithm(n) for n in ("MD5", "md5", "SHA-1", "AES-GCM", "AES-256-GCM")]
        for _ in range(300):
            def items(n):
                return [{"file": "a", "line": rng.randrange(1, 7), "name": rng.choice(names),
                         "primitive": rng.choice("xy"), "library": None,
                         "api": rng.choice([ENCRYPT, None])} for _ in range(n)]

            a, b = items(rng.randrange(9)), items(rng.randrange(12))
            source = [rng.choice(["f(", " a,", ")", ".x("]) for _ in range(8)]
            results = [match(a, b, M.relation, lambda _: source, grouped=g) for g in (True, False)]
            cost = [(sum(p[1] == 1 for p in r.values()),
                     sum(abs(a[i]["line"] - b[p[0]]["line"]) for i, p in r.items() if p[1] == 1))
                    for r in results]
            self.assertEqual(cost[0], cost[1])
            self.assertEqual(len({p[0] for p in results[0].values()}), len(results[0]))


class Symmetry(InProcess):
    def test_other_direction_swaps_fn_and_fp(self):
        """Without repeats and lists of its own, labels and findings may change places."""
        rng = random.Random(3)
        names = ["MD5", "sha256", "SHA-256", "randomBytes", "CSPRNG", "RSA-OAEP", "RSA-OAEP-256"]
        for _ in range(25):
            a, b = ([asset(n, [("a.js", 3 * rng.randrange(1, 9))]) for n in rng.sample(names, 5)]
                    for _ in "ab")
            seen = []
            for labels, findings in ((a, b), (b, a)):
                self.label("s", *labels)
                self.result("s", *findings)
                total = self.score_one()["total"]
                seen.append((total["tier1"], total["tier2"], total["fn"], total["fp"] +
                             total["repeated"]))
            self.assertEqual(seen[0][:2], seen[1][:2])

    def test_tool_name_changes_nothing(self):
        self.label("s", asset("CSPRNG", [("a.js", 3)]), unresolved(("a.js", 9)))
        reports = []
        for tool in ("pqtrail", "cdxgen", "CBOMkit"):
            self.result("s", asset("randomBytes", [("a.js", 3), ("a.js", 3)]),
                        asset("MD5", [("a.js", 9)]), component("k", {"assetType": "certificate"}),
                        tools=[{"name": tool}])
            report = self.score_one()
            del report["results"], report["metadataTools"]
            reports.append(json.dumps(report))
        self.assertEqual(len(set(reports)), 1)
