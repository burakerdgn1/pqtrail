"""`cbommatch.py agree`: two label sets of the same files."""
import json

from support import ToolCase, asset, bom, protocol, write

ENCRYPT = "webcrypto.subtle.encrypt"


class Agree(ToolCase):
    def labels(self, side, sample, *components):
        write(self.dir / side / sample / "expected.cbom.json", bom(*components, spec="1.7"))

    def agree(self, a="a", b="b", *args):
        out = self.dir / "agree.json"
        code, self.stdout, stderr = self.cli("agree", self.dir / a, self.dir / b, "--out", out,
                                             *args)
        self.assertEqual(code, 0, stderr)
        return json.loads(out.read_text())

    def two_sets(self):
        self.labels("a", "s", asset("SHA-256", [("x.js", 1)]), asset("MD5", [("x.js", 5)]),
                    asset("AES-GCM", [("x.js", 9)], api=ENCRYPT), asset("SHA-1", [("x.js", 20)]),
                    asset("SHA-256", [("x.js", 30)]),
                    protocol("TLS 1.2", [("x.js", 40)], type="tls", version="1.2"))
        self.labels("b", "s", asset("sha256", [("x.js", 2)]), asset("SHA-1", [("x.js", 5)]),
                    asset("AES-256-GCM", [("x.js", 9)], api=ENCRYPT),
                    asset("SHA-1", [("y.js", 20)]), asset("UNRESOLVED", [("x.js", 31)]),
                    asset("MD5", [("x.js", 60)]), asset("TLSv1.2", [("x.js", 40)]))

    def test_by_hand(self):
        self.two_sets()
        report = self.agree()
        # matched: SHA-256, TLS 1.2; differing: MD5/SHA-1, AES, SHA-256/UNRESOLVED
        self.assertEqual(report["total"], {
            "labelsA": 6, "labelsB": 7, "matched": 2, "disagreements": 3, "onlyInA": 1,
            "onlyInB": 2, "agreement": 0.25, "f1": round(4 / 13, 4)})
        self.assertEqual([(d["a"]["canonical"], d["b"]["canonical"], d["kind"])
                          for d in report["disagreements"]],
                         [("MD5", "SHA-1", "name"), ("AES-GCM", "AES-256-GCM", "detail"),
                          ("SHA-256", "UNRESOLVED", "resolved-or-unresolved")])
        self.assertEqual([x["file"] for x in report["onlyInA"]], ["x.js"])
        self.assertEqual([x["file"] for x in report["onlyInB"]], ["x.js", "y.js"])
        self.assertIn("0.2500", self.stdout)

    def test_symmetric(self):
        self.two_sets()
        ab, ba = self.agree(), self.agree("b", "a")
        for key in ("matched", "disagreements", "agreement", "f1"):
            self.assertEqual(ab["total"][key], ba["total"][key])
        self.assertEqual(ab["onlyInA"], ba["onlyInB"])
        self.assertEqual(ab["onlyInB"], ba["onlyInA"])

    def test_same_set_and_empty_set(self):
        self.two_sets()
        self.assertEqual(self.agree("a", "a")["total"]["agreement"], 1.0)
        self.labels("e", "s")
        total = self.agree("e", "e")["total"]
        self.assertEqual((total["agreement"], total["f1"]), (None, None))
        self.assertEqual(self.agree("a", "e")["total"]["agreement"], 0.0)

    def test_same_statement_counts_as_the_same_position(self):
        self.labels("a", "s", asset("MD5", [("x.js", 1)]))
        self.labels("b", "s", asset("MD5", [("x.js", 3)]))
        self.assertEqual(self.agree()["total"]["matched"], 0)
        write(self.dir / "src" / "s" / "x.js", "f(\n a,\n b);\n")
        report = self.agree("a", "b", "--source-root", self.dir / "src")
        self.assertTrue(report["matched"][0]["otherLine"])

    def test_samples_must_be_the_same(self):
        self.two_sets()
        self.labels("a", "extra")
        self.assertIn("missing in the second label set: extra", self.fails(
            "agree", self.dir / "a", self.dir / "b", "--out", self.dir / "o.json"))
