"""The same facts written as different assets must give the same score."""
import itertools
import json

from support import REPO, InProcess, asset, bom, protocol, write

AT = [("a.js", 3)]
S1, S2 = "TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA"


def tls(**kwargs):
    return protocol("TLS", AT, type="tls", **kwargs)


# TLS 1.2 with two suites at one call
FORMS = {
    "one asset": [tls(version="1.2", suites=[S1, S2])],
    "version and suites apart": [tls(version="1.2"), tls(suites=[S1, S2])],
    "one asset per suite": [tls(version="1.2", suites=[S1]), tls(version="1.2", suites=[S2])],
    "suites apart from each other": [tls(version="1.2"), tls(suites=[S1]), tls(suites=[S2])],
    "suites repeated": [tls(version="1.2", suites=[S1, S2]), tls(suites=[S2, S1])],
    "version in the name": [protocol("TLSv1.2", AT, type="tls", suites=[S1, S2])],
    "algorithm assets": [asset("TLSv1.2", AT), asset(S1, AT, "other"), asset("AES128-SHA", AT)],
}


class Shapes(InProcess):
    def total(self, labels, findings):
        self.label("s", *labels)
        self.result("s", *findings)
        self.report = self.score_one()
        total = dict(self.report["total"])
        for key in ("normalisedNames", "repeated", "bareProtocols"):
            del total[key]  # how and how often a name was written, not whether it matches
        return total

    def test_tls_forms_in_both_directions(self):
        totals = []
        for a, b in itertools.product(FORMS, repeat=2):
            totals.append(self.total(FORMS[a], FORMS[b]))
            self.assertCounts(self.report, labels=3, findings=3, tier1=3, fn=0, fp=0,
                              primitiveDiff=0)
            self.assertEqual(totals[0], totals[-1], (a, b))

    def test_tls_errors_stay_errors_in_every_form(self):
        wrong = {
            "missing suite": ("1.2", [S1], {"tier1": 2, "fn": 1, "fp": 0}),
            "wrong suite": ("1.2", [S1, "AES256-SHA"], {"tier1": 2, "fn": 1, "fp": 1}),
            "extra suite": ("1.2", [S1, S2, "AES256-SHA"], {"tier1": 3, "fn": 0, "fp": 1}),
            "wrong version": ("1.3", [S1, S2], {"tier1": 2, "fn": 1, "fp": 1}),
            "no version": (None, [S1, S2], {"tier1": 2, "fn": 1, "fp": 0}),
        }
        for name, (version, suites, counts) in wrong.items():
            stated = {"version": version} if version else {}
            forms = [[tls(suites=suites, **stated)],
                     ([tls(**stated)] if version else []) + [tls(suites=suites)]]
            for form, labels in itertools.product(forms, FORMS.values()):
                self.total(labels, form)
                self.assertCounts(self.report, tier2=0, **counts)
            for form in forms:  # the other direction: FN and FP change places
                self.total(form, FORMS["one asset"])
                self.assertCounts(self.report, tier1=counts["tier1"], fn=counts["fp"],
                                  fp=counts["fn"])
            self.assertTrue(name)

    def test_two_versions_that_share_a_list(self):
        apart = [tls(version="1.2"), tls(version="1.3"), tls(suites=[S1, S2])]
        each = [tls(version="1.2", suites=[S1, S2]), tls(version="1.3", suites=[S1, S2])]
        for labels, findings in itertools.product((apart, each), repeat=2):
            self.total(labels, findings)
            self.assertCounts(self.report, labels=4, tier1=4, fn=0, fp=0)

    def test_bare_protocol_is_listed(self):
        self.label("s", tls(suites=[S1]))
        self.result("s", tls(suites=[S1]))
        report = self.score()
        tool = report["tools"]["t"]
        self.assertCounts(tool, labels=1, findings=1, tier1=1)
        self.assertEqual(tool["notScored"]["bareProtocols"], 1)
        self.assertEqual((tool["bareProtocols"][0]["file"], tool["bareProtocols"][0]["line"]),
                         ("a.js", 3))
        self.assertEqual(report["inputs"]["labelsNotScored"]["bareProtocols"], 1)
        self.assertIn("bareProtocols 1", self.stdout)

    def test_protocol_without_suites_or_unresolved_keeps_its_item(self):
        nameless = protocol("TLS", AT, type="tls")
        nameless["cryptoProperties"]["protocolProperties"]["cipherSuites"] = [{}]
        for item in (tls(), tls(suites=[]), nameless, tls(version="1.2"),
                     protocol("UNRESOLVED", AT, "unresolved", type="tls"),
                     protocol("UNRESOLVED", AT, "unresolved", type="tls", suites=[S1])):
            self.total([tls()] if item is nameless else [item], [item])
            self.assertCounts(self.report, labels=1, findings=1, tier1=1)
            self.assertEqual(self.report["bareProtocols"], [])
        self.total([tls(version="1.2")], [tls()])
        self.assertCounts(self.report, fn=1, fp=1)

    def test_compat_v1_keeps_the_bare_item(self):
        self.label("s", tls(suites=[S1]))
        self.result("s", tls(suites=[S1]), tls(suites=[S1]))
        self.assertCounts(self.score_one("--compat", "v1"), labels=1, findings=2, tier1=1, fp=1)

    def test_one_asset_with_places_or_several_assets(self):
        places = [("a.js", 3), ("a.js", 9), ("b.js", 3)]
        one, several = [asset("MD5", places)], [asset("MD5", [p]) for p in places]
        nested = [{"type": "library", "name": "l", "components": several[:2]}, several[2]]
        totals = [self.total(a, b) for a in (one, several, nested) for b in (one, several, nested)]
        self.assertCounts(self.report, tier1=3, fn=0, fp=0)
        self.assertEqual(totals, [totals[0]] * 9)

    def test_repeated_asset_at_the_same_column_counts_once(self):
        def at(column):
            return {"location": "a.js", "line": 3, "offset": column}

        once = [asset("SHA-256", [at(7)])]
        for twice in ([asset("sha256", [at(7)]), asset("x", [at(7)], oid="2.16.840.1.101.3.4.2.1")],
                      [asset("SHA-256", [at(7), at(7)])],
                      [asset("SHA-256", [{"location": "a.js:3:7"}, {"location": "a.js:3:7"}])]):
            for a, b in ((once, twice), (twice, once), (twice, twice)):
                self.total(a, b)
                self.assertCounts(self.report, labels=1, findings=1, tier1=1, fp=0, fn=0)
            self.total(once, twice)
            self.assertEqual(self.report["notScored"]["repeated"], 1)
        # Two calls on one line, and two names at one column, stay two usages.
        two = [asset("SHA-256", [at(7), at(40)])]
        self.total(two, two)
        self.assertCounts(self.report, labels=2, tier1=2)
        self.total(once, [asset("SHA-256", [at(7)]), asset("SHA-1", [at(7)])])
        self.assertCounts(self.report, tier1=1, fp=1)
        unresolved = [asset("UNRESOLVED", [at(7), at(7)])]  # alg and enc of one JWE call
        self.total(unresolved, unresolved)
        self.assertCounts(self.report, labels=2, tier1=2)

    def test_repeat_without_a_column_is_not_an_fp_either(self):
        self.total([asset("MD5", AT)],
                   [asset("MD5", AT), asset("md5", AT), asset("MD5", [("b", 1)])])
        self.assertCounts(self.report, tier1=1, fp=1, repeated=1)
        self.total([asset("MD5", AT * 2)], [asset("MD5", AT * 2)])
        self.assertCounts(self.report, tier1=2, fp=0, repeated=0)

    def test_corpus_labels_lose_only_bare_items(self):
        """Merging must not remove a labelled usage of corpus/jsts."""
        write(self.dir / "t" / "x", "")
        out = self.dir / "r.json"
        code, _, stderr = self.cli("score", REPO / "corpus" / "jsts", "--results",
                                   "t=%s" % (self.dir / "t"), "--allow-missing", "--out", out)
        self.assertEqual(code, 0, stderr)
        lost = json.loads(out.read_text())["inputs"]["labelsNotScored"]
        self.assertGreater(lost["bareProtocols"], 0)
        self.assertEqual(lost["repeated"], 0)

    def test_unknown_version_states_nothing(self):
        self.total([tls(suites=[S1])], [tls(version="unknown", suites=[S1])])
        self.assertCounts(self.report, labels=1, findings=1, tier1=1)

    def test_offset_is_checked(self):
        write(self.dir / "t" / "s.json", bom(asset("MD5", [{"location": "a", "offset": "1"}])))
        self.label("s")
        self.assertIn("offset: expected an integer", self.score_fails())
