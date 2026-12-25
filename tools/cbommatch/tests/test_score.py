"""Reading, positions, scope, figures and error messages of `cbommatch.py score`."""
import hashlib
import json
import random
import unittest
from pathlib import Path

from support import ToolCase, asset, bom, component, protocol, write

from names import MAPPING
from reader import Unusable, clean_location

FIXTURES = Path(__file__).with_name("fixtures")
CREATE_HASH = "node:crypto.createHash"
ENCRYPT = "webcrypto.subtle.encrypt"


class Examples(ToolCase):
    """The hand-written cdxgen-shaped and CBOMkit-shaped files."""

    def test_both_tools_by_hand(self):
        out = self.dir / "r.json"
        code, stdout, stderr = self.cli(
            "score", FIXTURES / "labels", "--results", "cdxgen=%s" % (FIXTURES / "cdxgen"),
            "--results", "cbomkit=%s" % (FIXTURES / "cbomkit"),
            "--strip-prefix", "/work/{sample}", "--out", out)
        self.assertEqual(code, 0, stderr)
        report = json.loads(out.read_text())
        cdxgen, cbomkit = report["tools"]["cdxgen"], report["tools"]["cbomkit"]
        self.assertCounts(cdxgen, labels=7, findings=6, tier1=5, tier2=0, fn=2, fp=1,
                          precision=0.8333, recall=0.7143)
        self.assertEqual([f["algorithm"] for f in cdxgen["fn"]],
                         ["ECDH-P-256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"])
        self.assertEqual([(f["algorithm"], f["line"]) for f in cdxgen["fp"]], [("md5", 12)])
        self.assertEqual([(u["canonical"], u["reason"]) for u in cdxgen["unlocated"]],
                         [("SHA-512", "no occurrence")])
        self.assertCounts(cbomkit, labels=7, findings=8, tier1=7, tier2=0, fn=0, fp=1)
        self.assertEqual(cbomkit["otherAssets"][0]["materialType"], "private-key")
        self.assertEqual(cdxgen["metadataTools"],
                         [{"name": "cdxgen", "version": "0.0.0-synthetic"}])
        self.assertEqual(cbomkit["metadataTools"][0]["name"], "CBOMkit")
        self.assertEqual(cdxgen["category"]["tls"]["fn"], 1)
        self.assertEqual(cdxgen["library"]["node:tls"]["tier1"], 1)
        self.assertEqual(cdxgen["sample"]["app"]["labels"], 7)
        for word in ("cdxgen", "cbomkit", "by category", "by sample", "0.8333", "precS"):
            self.assertIn(word, stdout)

        # What a reader needs to repeat the run.
        self.assertRegex(report["matcher"].pop("codeSha256"), "^[0-9a-f]{64}$")
        self.assertEqual(report["matcher"], {"name": "cbommatch", "rules": "v2", "mapping": {
            "version": "2", "date": "2026-12-24",
            "sha256": hashlib.sha256(MAPPING.read_bytes()).hexdigest()}})
        for path, digest in (
                ("labels/app/expected.cbom.json",
                 report["inputs"]["labels"]["app"]["expected.cbom.json"]),
                ("cdxgen/app.json", cdxgen["results"]["app"]["sha256"])):
            self.assertEqual(digest, hashlib.sha256((FIXTURES / path).read_bytes()).hexdigest())

    def test_examples_are_marked_synthetic(self):
        files = sorted(FIXTURES.rglob("*.json"))
        self.assertEqual(len(files), 3)
        for path in files:
            marks = json.loads(path.read_text())["metadata"]["properties"]
            self.assertEqual(marks[0]["name"], "synthetic")


class Rules(ToolCase):
    def pair(self, label, *findings, api=CREATE_HASH, source=None):
        self.label("s", label, **({"a": source} if source else {}))
        self.result("s", *findings)
        return self.score_one()

    def test_tls_is_expanded_into_version_and_suites(self):
        self.label("s", protocol("TLS 1.2", [("a.js", 3)], type="tls", version="1.2"),
                   protocol("TLS", [("a.js", 3)], type="tls",
                            suites=["TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA"]))
        self.result("s", asset("TLSv1.2", [("a.js", 3)]),
                    protocol("tls", [("a.js", 3)], type="tls",
                             suites=["AES128-SHA", "TLS_AES_128_GCM_SHA256"]))
        self.assertCounts(self.score_one(), labels=3, findings=3, tier1=3, normalisedNames=2)

    def test_wrong_tls_version_and_suite_are_errors(self):
        self.label("s", protocol("TLS", [("a.js", 3)], type="tls", version="1.2",
                                 suites=["ECDHE-RSA-AES128-GCM-SHA256"]))
        self.result("s", protocol("TLS", [("a.js", 3)], type="tls", version="1.3",
                                  suites=["ECDHE-RSA-AES256-GCM-SHA384"]))
        self.assertCounts(self.score_one(), tier1=0, tier2=0, fn=2, fp=2)

    def test_family_level_is_tier_2_and_recorded(self):
        report = self.pair(asset("AES-256-GCM", [("a.js", 3)], api=ENCRYPT),
                           asset("AES", [("a.js", 3)], mode="gcm"))
        self.assertCounts(report, tier1=0, tier2=1, tier2_name=1, familyLevelFinding=1,
                          familyLevelLabel=0, precisionStrict=0.0, precision=1.0)
        pair = report["tier2"][0]
        self.assertEqual((pair["relation"], pair["lessDetail"], pair["reasons"]),
                         ("family-level", "finding", ["name"]))

    def test_label_with_less_detail_is_counted_apart(self):
        report = self.pair(asset("AES-GCM", [("a.js", 3)], api=ENCRYPT),
                           asset("AES-256-GCM", [("a.js", 3)]))
        self.assertCounts(report, tier2=1, familyLevelFinding=0, familyLevelLabel=1)

    def test_family_level_is_an_error_at_other_apis(self):
        report = self.pair(asset("AES-256-GCM", [("a.js", 3)], api="node:crypto.createCipheriv"),
                           asset("AES-GCM", [("a.js", 3)]))
        self.assertCounts(report, tier2=0, fn=1, fp=1)

    def test_api_of_the_finding_opens_no_door(self):
        report = self.pair(asset("AES-256-GCM", [("a.js", 3)], api="node:crypto.createCipheriv"),
                           asset("AES-GCM", [("a.js", 3)], api=ENCRYPT))
        self.assertCounts(report, tier2=0, fn=1, fp=1)

    def test_hash_outside_conventions_is_counted_apart(self):
        report = self.pair(asset("RSA-OAEP", [("a.js", 3)]), asset("RSA-OAEP-256", [("a.js", 3)]))
        self.assertCounts(report, tier2=1, hashNotInConventions=1, familyLevelFinding=0)

    def test_unresolved_and_resolved_do_not_match(self):
        self.label("s", asset("UNRESOLVED", [("a.js", 3)], resolution="unresolved"),
                   asset("SHA-1", [("a.js", 9)]), asset("UNRESOLVED", [("a.js", 20)]))
        self.result("s", asset("SHA-256", [("a.js", 3)]), asset("unknown", [("a.js", 9)]),
                    asset("Unknown", [("a.js", 20)]))
        self.assertCounts(self.score_one(), tier1=1, fn=2, fp=2, unresolvedLabelsGotResolved=1,
                          resolvableLabelsGotUnresolved=1)

    def test_tolerance_and_same_statement(self):
        source = "x(\n a,\n b,\n c,\n);\ny();\n"
        for line, counts in ((2, {"tier1": 1}), (4, {"tier2_line": 1, "tier2": 1}),
                             (6, {"tier1": 0, "tier2": 0, "fn": 1, "fp": 1})):
            report = self.pair(asset("MD5", [("a.js", 1)]), asset("md5", [("a.js", line)]),
                               source=source)
            self.assertCounts(report, **counts)

    def test_source_root(self):
        self.label("s", asset("MD5", [("a.js", 1)]))
        self.result("s", asset("MD5", [("a.js", 3)]))
        self.assertCounts(self.score_one(), tier2=0)
        self.assertEqual(self.score()["inputs"]["sourcesNotFound"], ["s/a.js"])
        write(self.dir / "src" / "s" / "a.js", "x(\n a,\n b);\n")
        self.assertCounts(self.score_one("--source-root", self.dir / "src"), tier2=1)

    def test_traps_from_meta(self):
        self.label("s")
        write(self.dir / "labels" / "s" / "meta.json",
              {"half": "h", "traps": [{"file": "a.js", "line": 4, "why": "comment"}]})
        self.result("s", asset("MD5", [("a.js", 5)]), asset("MD5", [("a.js", 9)]))
        report = self.score_one()
        self.assertCounts(report, labels=0, fp=2, trapFP=1, recall=None, precision=0.0)
        self.assertEqual(report["half"]["h"]["fp"], 2)

    def test_keys_and_certificates_are_listed_not_scored(self):
        key = component("RSA-2048", {"assetType": "related-crypto-material",
                                     "relatedCryptoMaterialProperties": {"type": "private-key"}},
                        [("a.js", 3)])
        report = self.pair(
            asset("RSA-2048", [("a.js", 3)]), key,
            component("CN=x", {"assetType": "certificate"}, [("a.js", 30)]),
            component("odd", {"assetType": "gadget"}), component("bare", {}))
        self.assertCounts(report, findings=0, fn=1, fp=0, fnWithOtherAsset=1)
        self.assertEqual(report["notScored"], {
            "outsideScope": 0, "unlocated": 0, "otherAssets": 4, "bareProtocols": 0,
            "repeated": 0, "notScoredPlaces": 0})
        self.assertEqual(report["fn"][0]["otherAssetsHere"][0]["materialType"], "private-key")
        self.assertEqual([o["reason"] for o in report["otherAssets"]],
                         ["key material is not labelled", "certificates are not labelled",
                          "unknown assetType", "no assetType"])

    def test_nested_components_are_read(self):
        report = self.pair(asset("MD5", [("a.js", 3)]),
                           {"type": "library", "name": "l",
                            "components": [asset("md5", [("a.js", 3)])]})
        self.assertCounts(report, tier1=1)

    def test_order_and_tool_name_do_not_matter(self):
        rng = random.Random(1)
        names = ["MD5", "md5", "SHA-256", "AES-GCM", "AES-256-GCM", "UNRESOLVED", "RSA-OAEP",
                 "RSA-OAEP-256"]
        labels = [asset(rng.choice(names), [("a.js", rng.randrange(1, 9))], api=ENCRYPT)
                  for _ in range(20)]
        findings = [asset(rng.choice(names), [("a.js", rng.randrange(1, 9))]) for _ in range(20)]
        reports = []
        for tool in ("pqtrail", "cdxgen", "CBOMkit", None):
            rng.shuffle(findings)
            rng.shuffle(labels)
            self.label("s", *labels, a="f(\n" + " a,\n" * 8 + ");\n")
            self.result("s", *findings, tools=tool and [{"name": tool, "version": "1"}])
            report = self.score_one()
            del report["results"], report["metadataTools"]
            reports.append(report)
        self.assertEqual(reports[0], reports[1])
        self.assertEqual(reports[0], reports[2])
        self.assertEqual(reports[0], reports[3])

    def test_api_hint_of_a_tool_does_not_steer(self):
        """pqtrail writes API ids, other tools do not: same result with and without."""
        self.label("s", asset("MD5", [("a.js", 3)], api=CREATE_HASH),
                   asset("MD5", [("a.js", 3)], api="crypto-js.MD5"))
        self.result("s", asset("MD5", [("a.js", 3), ("a.js", 40)], api=CREATE_HASH))
        with_hint = self.score_one()
        self.result("s", asset("MD5", [("a.js", 3), ("a.js", 40)]))
        self.assertEqual(with_hint["library"], self.score_one()["library"])


class Locations(ToolCase):
    def test_forms(self):
        prefixes = ["/work/{sample}", "C:\\ws\\{sample}\\", "repo"]
        for text, line in (
                ("src/a.js", 7), ("./src/a.js", 7), ("src//a.js", 7), ("src/x/../a.js", 7),
                ("src\\a.js", 7), (".\\src\\a.js", 7), ("/work/s1/src/a.js", 7),
                ("C:\\ws\\s1\\src\\a.js", 7), ("c.js/../src/a.js", 7), ("repo/src/a.js", 7),
                ("src/a.js:7", None), ("src/a.js:7:12", None), ("src/a.js#7", None),
                ("src/a.js#L7", None), ("src/a.js:7", 7), ("C:/ws/s1/src/a.js:7:1", None)):
            self.assertEqual(clean_location(text, line, prefixes, "s1"), ("src/a.js", 7), text)

    def test_unusable(self):
        for text, line, reason in (
                ("", 7, "no location"), ("  ", 7, "no location"), ("a.js", None, "no line"),
                ("a.js", 0, "no line"), ("a.js:0", None, "no line"),
                ("a.js:7", 8, "the location says line 7"),
                ("/other/a.js", 7, "absolute path"), ("/work/s10/a.js", 7, "absolute path"),
                ("D:\\a.js", 7, "absolute path"), ("../a.js", 7, "outside the sample"),
                ("x/../../a.js", 7, "outside the sample"), ("/work/s1", 7, "names no file"),
                (".", 7, "names no file")):
            with self.assertRaisesRegex(Unusable, reason):
                clean_location(text, line, ["/work/{sample}"], "s1")

    def test_unlocated_findings_are_listed_and_warned(self):
        self.label("s", asset("MD5", [("a.js", 3)]))
        self.result("s", asset("MD5", [("/w/a.js", 3), {"location": "a.js"}, {"line": 3}]),
                    asset("SHA-1"))
        report = self.score_one()
        self.assertCounts(report, findings=0, fn=1, fp=0)
        self.assertEqual(sorted(u["reason"] for u in report["unlocated"]),
                         ["absolute path that no --strip-prefix removes", "no line",
                          "no location", "no occurrence"])
        self.assertIn("4 assets without a usable location", self.stderr)
        self.assertCounts(self.score_one("--strip-prefix", "/w"), tier1=1)

    def test_wrong_folder_is_warned(self):
        self.label("s", asset("MD5", [("a.js", 3)]))
        self.result("s", asset("MD5", [("app/a.js", 3)]))
        self.assertCounts(self.score_one(), fp=1, fn=1)
        self.assertIn("is --strip-prefix right?", self.stderr)

    def test_sources_outside_the_sample_are_never_read(self):
        write(self.dir / "labels" / "secret.js", "secret\n")
        self.label("s", asset("MD5", [("a.js", 1)]))
        (self.dir / "labels" / "s" / "link.js").symlink_to(self.dir / "labels" / "secret.js")
        self.result("s", asset("MD5", [("link.js", 1), ("../secret.js", 1)]),
                    asset("SHA-1", [("nul\x00.js", 1)]))
        self.score()
        self.assertNotIn("secret\"", (self.dir / "report.json").read_text())
        self.score("--compat", "v1")
        self.assertNotIn("\"secret\"", (self.dir / "report.json").read_text())


class Scope(ToolCase):
    def setUp(self):
        super().setUp()
        self.label("s", asset("MD5", [("a.js", 3)]))
        self.label("empty")
        self.result("s", asset("MD5", [("a.js", 3), ("b.js", 5), ("c.js", 5)]))
        self.result("empty", asset("MD5", [("z.js", 1)]))
        self.file = self.dir / "scope.json"

    def test_outside_scope_is_listed_not_scored(self):
        write(self.file, {"samples": {"s": ["./a.js", "b.js"], "empty": []}})
        report = self.score_one("--scope", self.file)
        self.assertCounts(report, tier1=1, fp=1, findings=2)
        self.assertEqual([(o["sample"], o["file"]) for o in report["outsideScope"]],
                         [("empty", "z.js"), ("s", "c.js")])
        self.assertCounts(self.score_one(), fp=3)

    def test_bad_scope(self):
        for doc, message in (
                ({"samples": {"s": ["a.js"]}}, "not listed: 'empty'"),
                ({"samples": {"s": ["a.js"], "empty": [], "x": []}}, "has no labels"),
                ({"samples": {"s": ["b.js"], "empty": []}}, "outside the scope"),
                ({"samples": {"s": "a.js", "empty": []}}, "expected a list"),
                ({"samples": {"s": [1], "empty": []}}, "expected a string"),
                ({"samples": {"s": ["/a.js"], "empty": []}}, "absolute path"),
                ({}, "samples: missing")):
            write(self.file, doc)
            self.assertIn(message, self.score_fails("--scope", self.file))


class BadInput(ToolCase):
    def setUp(self):
        super().setUp()
        self.label("s", asset("MD5", [("a.js", 3)]))

    def raw(self, text):
        write(self.dir / "t" / "s.json", text)
        return self.score_fails()

    def test_missing_result(self):
        self.label("s2")
        self.result("s", asset("MD5", [("a.js", 3)]))
        self.assertIn("no result for: s2", self.score_fails())
        report = self.score_one("--allow-missing")
        self.assertEqual(report["missingResults"], ["s2"])
        self.assertCounts(report, tier1=1)

    def test_not_json(self):
        good = json.dumps(bom())
        for text, message in (
                ("", "not valid JSON"), ("{", "not valid JSON"), ("[]", "not an object"),
                ("[" * 200000, "nested too deeply"),
                ('{"a":' * 100000 + "1" + "}" * 100000, "nested too deeply"),
                ('{"bomFormat":%s1%s}' % ("[" * 300, "]" * 300), "nested too deeply"),
                (good[:-1] + ', "components": []}', "duplicate key 'components'"),
                (good[:-1] + ', "x": NaN}', "NaN is not JSON"),
                (good[:-1] + ', "x": -Infinity}', "is not JSON"),
                (good[:-1] + ', "x": 1e999}', "out of range"),
                (good[:-1] + ', "x": %s}' % ("9" * 5000), "number with 5000 digits")):
            self.assertIn(message, self.raw(text))
        (self.dir / "t" / "s.json").write_bytes(b'{"a": "\xff"}')
        self.assertIn("not valid JSON", self.score_fails())

    def test_not_a_supported_cbom(self):
        for doc, message in (
                ({}, "not a CycloneDX document"), ({"bomFormat": "SPDX"}, "not a CycloneDX"),
                ({"bomFormat": "CycloneDX"}, "specVersion: missing"),
                (bom(spec="1.4"), "only 1.6 and 1.7"), (bom(spec=1.6), "expected a string")):
            self.assertIn(message, self.raw(json.dumps(doc)))

    def test_wrong_types(self):
        def crypto(**kwargs):
            return component("x", {"assetType": "algorithm", **kwargs}, [("a.js", 3)])

        for comp, message in (
                ("x", "components[0]: expected an object"),
                ({"type": "cryptographic-asset"}, "components[0].name: missing"),
                ({"type": "cryptographic-asset", "name": 5}, "name: expected a string, got 5"),
                ({"type": "cryptographic-asset", "name": "x", "cryptoProperties": []},
                 "cryptoProperties: expected an object"),
                (crypto(oid=5), "oid: expected a string"),
                (crypto(algorithmProperties="x"), "algorithmProperties: expected an object"),
                (crypto(algorithmProperties={"mode": ["gcm"]}), "mode: expected a string"),
                (crypto(algorithmProperties={"parameterSetIdentifier": 256}),
                 "parameterSetIdentifier: expected a string"),
                (protocol("TLS", type="tls", version=1.2), "version: expected a string"),
                (component("TLS", {"assetType": "protocol",
                                   "protocolProperties": {"cipherSuites": ["x"]}}),
                 "cipherSuites[0]: expected an object"),
                (asset("x", [{"location": 5, "line": 3}]), "location: expected a string"),
                (asset("x", [{"location": "a.js", "line": "3"}]), "line: expected an integer"),
                (asset("x", [{"location": "a.js", "line": True}]), "line: expected an integer"),
                (asset("x", [{"location": "a.js", "line": 3.5}]), "line: expected an integer"),
                (asset("x", [{"location": "a.js", "line": -1}]), "is not a line number"),
                (asset("x", [{"location": "a.js", "line": 10 ** 12}]), "is not a line number"),
                ({**asset("x"), "evidence": {"occurrences": {}}}, "occurrences: expected a list"),
                ({**asset("x"), "properties": ["p"]}, "properties[0]: expected an object")):
            self.assertIn(message, self.raw(json.dumps(bom(comp))))
        for tools, message in (("x", "tools: expected a list or an object"),
                               ([1], "tools[0]: expected an object"),
                               ({"components": [{"name": 1}]}, "name: expected a string")):
            self.assertIn(message, self.raw(json.dumps(bom(tools=tools))))

    def test_compat_v1_gives_errors_too(self):
        write(self.dir / "t" / "s.json", bom({"type": "cryptographic-asset"}))
        self.assertIn("name: missing", self.score_fails("--compat", "v1"))

    def test_labels_must_be_scorable(self):
        self.result("s")
        for comp, message in (
                (asset("MD5"), "no occurrence"), (asset("MD5", [("/a.js", 3)]), "absolute path"),
                (component("k", {"assetType": "related-crypto-material"}), "not labelled")):
            self.label("s", comp)
            self.assertIn(message, self.score_fails())

    def test_usage_errors(self):
        self.result("s")
        labels, out = self.dir / "labels", self.dir / "o.json"
        self.assertIn("expected NAME=DIR",
                      self.fails("score", labels, "--results", "x", "--out", out))
        self.assertIn("given twice", self.fails("score", labels, "--results", "a=t",
                                                "--results", "a=t", "--out", out))
        self.assertIn("not a folder", self.fails("score", labels, "--results", "a=no",
                                                 "--out", out))
        self.assertIn("not a folder", self.fails("score", "no", "--results", "a=t", "--out", out))
        self.assertIn("no sample folder", self.fails("score", self.dir / "t", "--results", "a=t",
                                                     "--out", out))

    def test_hostile_text_is_printed_safely(self):
        self.result("s", asset("\x1b[2J\ud800" + "x" * 5000, [("\x1b[31m\ud800.js", 3)]),
                    tools=[{"name": "\x1b[2J\ud800"}])
        report = self.score_one()
        self.assertCounts(report, fp=1)
        self.assertNotIn("\x1b", self.stdout + self.stderr)

    def test_metadata_tools_in_both_forms(self):
        for tools, names in (
                ([{"vendor": "v", "name": "old", "version": "1"}], ["old"]),
                ({"components": [{"name": "c"}], "services": [{"name": "s"}]}, ["c", "s"]),
                (None, [])):
            self.result("s", tools=tools)
            self.assertEqual([t["name"] for t in self.score_one()["metadataTools"]], names)


if __name__ == "__main__":
    unittest.main()
