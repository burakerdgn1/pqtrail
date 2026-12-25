"""--compat v1 against the unmodified tools/extcorpus scripts, run as subprocesses.

The external corpus here is synthetic. convert.py turns its labels.json files into meta.json,
match.py and `cbommatch.py score --compat v1` read the same files, and every figure and every
list entry that match.py writes must be in our report with the same value.
"""
import json
import random
import subprocess
import sys

from support import REPO, ToolCase, asset, bom, component, write

EXTCORPUS = REPO / "tools" / "extcorpus"


def usage(line, api, algorithm, primitive="hash", resolved=True, file="src/a.js", **extra):
    return {"file": file, "line": line, "api": api, "algorithm": algorithm,
            "primitive": primitive, "resolved": resolved, "isTestCode": False, **extra}


def found(name, line, file="src/a.js", primitive="hash", context=None, **kwargs):
    place = {"location": file, "line": line}
    if context:
        place["additionalContext"] = context
    return asset(name, [place], primitive, **kwargs)


MULTILINE = """const x = createCipheriv(
  'aes-128-gcm',
  key,
  iv,
);
other();
chain(a)
  .setProtectedHeader({ alg: 'HS256' })
  .sign(key);
f("(", // (
  1);
"""

LONG_CALL = "call(\n" + "  a,\n" * 12 + ");\n"  # 14 lines
SOURCES = {"tier2-line-window-edges": LONG_CALL}  # the other cases use MULTILINE

# name: (usages, traps, findings, what the sample must exercise in the v1 report)
CASES = {
    "tier1-exact-and-one-line-off": (
        [usage(1, "crypto.createHash", "SHA-256"), usage(6, "crypto.createHash", "SHA-1")], [],
        [found("SHA-256", 2), found("SHA-1", 5)],
        {"tier1": 2, "fn": 0, "fp": 0}),
    "tier1-two-lines-off-is-an-error": (
        [usage(6, "crypto.createHash", "SHA-256")], [], [found("SHA-256", 8)],
        {"tier1": 0, "tier2": 0, "fn": 1, "fp": 1}),
    "one-to-one-duplicates": (
        [usage(6, "crypto.createHash", "MD5")], [], [found("MD5", 6), found("MD5", 6)],
        {"tier1": 1, "fp": 1}),
    "assignment-prefers-the-nearer-line": (
        [usage(5, "crypto.createHash", "MD5"), usage(6, "crypto.createHash", "MD5")], [],
        [found("MD5", 6), found("MD5", 7), found("MD5", 4)],
        {"tier1": 2, "fp": 1}),
    "tier2-line-inside-one-call": (
        [usage(1, "crypto.createCipheriv", "AES-128-GCM", "ae"),
         usage(7, "jose.SignJWT", "HS256", "mac"), usage(10, "crypto.createHash", "MD5")], [],
        [found("AES-128-GCM", 4, primitive="ae"), found("HMAC-SHA-256", 9, primitive="mac"),
         found("MD5", 11)],
        {"tier1": 1, "tier2": 2, "tier2_line": 2, "tier2_name": 0}),
    "tier2-line-other-statement-is-an-error": (
        [usage(1, "crypto.createHash", "MD5")], [], [found("MD5", 6)],
        {"tier2": 0, "fn": 1, "fp": 1}),
    "tier2-line-window-edges": (  # 10 lines apart is accepted, 11 is not
        [usage(1, "crypto.createHash", "MD5"), usage(1, "crypto.createHash", "SHA-1")], [],
        [found("MD5", 11), found("SHA-1", 12)],
        {"tier2": 1, "tier2_line": 1, "fn": 1, "fp": 1}),
    "tier2-name-spelling": (
        [usage(1, "crypto.createHash", "SHA-256"), usage(6, "crypto.createSign", "RSA-SHA256"),
         usage(7, "crypto.pbkdf2", "PBKDF2-SHA256", "kdf")], [],
        [found("sha256", 1), found("RSA-SHA256", 6, primitive="signature"),
         found("PBKDF2-SHA-256", 7, primitive="kdf")],
        {"tier1": 0, "tier2": 3, "tier2_name": 3}),
    "tier2-name-and-line": (
        [usage(1, "crypto.createCipheriv", "AES-128-GCM", "ae")], [],
        [found("aes-128-gcm", 4, primitive="ae")],
        {"tier2": 1, "tier2_name": 1, "tier2_line": 1}),
    "tier2-family-restricted-to-apis": (
        [usage(1, "crypto.subtle.encrypt", "AES-128-GCM", "ae"),
         usage(6, "crypto-js.AES.encrypt", "AES-CBC", "block-cipher"),
         usage(8, "crypto.subtle.verify", "ECDSA/P-256", "signature"),
         usage(10, "crypto.subtle.sign", "RSA-PSS-SHA256", "signature")], [],
        [found("AES-GCM", 1, primitive="ae"), found("AES-256-CBC", 6, primitive="block-cipher"),
         found("ECDSA", 8, primitive="signature"), found("RSA-PSS", 10, primitive="signature")],
        {"tier2": 4, "tier2_name": 4}),
    "family-elsewhere-is-an-error": (
        [usage(1, "crypto.createCipheriv", "AES-128-GCM", "ae"),
         usage(6, "crypto.createHmac", "HMAC-SHA256", "mac")], [],
        [found("AES-GCM", 1, primitive="ae"), found("HMAC", 6, primitive="mac")],
        {"tier2": 0, "fn": 2, "fp": 2}),
    "ecdh-derive-quirk-two-curves": (  # v1 accepts two different curves here
        [usage(1, "crypto.subtle.deriveBits", "ECDH/P-256", "key-agree"),
         usage(6, "crypto.subtle.deriveKey", "ECDH/P-384", "key-agree")], [],
        [found("ECDH-P-384", 1, primitive="key-agree"), found("ECDH", 6, primitive="key-agree")],
        {"tier2": 2, "tier2_name": 2}),
    "different-size-hash-curve-mode": (
        [usage(1, "crypto.subtle.encrypt", "AES-128-GCM", "ae"),
         usage(3, "crypto.createHash", "SHA-256"),
         usage(6, "crypto.createECDH", "ECDH/P-256", "key-agree"),
         usage(9, "crypto.subtle.encrypt", "AES-GCM", "ae")], [],
        [found("AES-256-GCM", 1, primitive="ae"), found("SHA-512", 3),
         found("ECDH-P-384", 6, primitive="key-agree"),
         found("AES-CBC", 9, primitive="block-cipher")],
        {"tier1": 0, "tier2": 0, "fn": 4, "fp": 4}),
    "unresolved": (
        [usage(1, "crypto.createHash", None, resolved=False),
         usage(3, "crypto.createHash", "SHA-256"),
         usage(6, "jsonwebtoken.verify", None, "signature", resolved=False)], [],
        [found("UNRESOLVED", 1, resolution="unresolved"),
         found("whatever", 3, resolution="unresolved"), found("HMAC-SHA-256", 6, primitive="mac")],
        {"tier1": 1, "unresolvedLabels": 2, "unresolvedFindings": 2,
         "resolvableLabelsGotUnresolved": 1, "unresolvedLabelsGotResolved": 1}),
    "traps": (
        [usage(1, "crypto.createHash", "MD5")],
        [{"file": "src/a.js", "line": 6, "why": "comment"},
         {"file": "src/a.js", "line": 1, "why": "string"}],
        [found("MD5", 1), found("SHA-1", 7), found("SHA-1", 8), found("SHA-1", 2)],
        {"tier1": 1, "fp": 3, "trapFP": 2}),
    "convention-alternatives": (
        [usage(1, "crypto.randomUUID", "UUIDv4", "drbg"),
         usage(3, "crypto.subtle.importKey", "HKDF", "kdf"),
         usage(6, "crypto.createSign", "SHA-256", "signature"),
         usage(8, "crypto.subtle.generateKey", "RSA-OAEP", "pke", keySizeBits=2048),
         usage(10, "argon2.verify", None, "kdf", resolved=False)], [],
        [found("UNRESOLVED", 6, primitive="signature"),
         found("RSA-2048", 8, primitive="pke"), found("Argon2", 10, primitive="kdf")],
        {"fn": 5, "fp": 3, "adjustedCorrect": 3, "adjustedLabels": 3}),
    "libraries-and-hints": (
        [usage(1, "@noble/hashes/blake2.blake2b", "BLAKE2b-256"),
         usage(6, "tweetnacl.box", "X25519-XSalsa20-Poly1305", "ae"),
         usage(8, "tls.createServer", "TLSv1.2", "protocol")], [],
        [found("BLAKE2b", 1), found("X25519", 6, primitive="key-agree"),
         found("SHA-1", 9, context="@noble/hashes/sha1.sha1 pqtrail:context=test"),
         found("SHA-1", 10, context="pqtrail:context=test", api="crypto-js.SHA1"),
         found("MD5", 4), found("MD5", 4, file="src/unknown.js")],
        {"tier1": 1, "tier2_name": 1, "fn": 2, "fp": 4}),
    "tier1-tie-goes-to-the-hinted-library": (
        [usage(6, "crypto-js.MD5", "MD5"), usage(6, "crypto.createHash", "MD5")], [],
        [found("MD5", 6, context="node:crypto.createHash")],
        {"tier1": 1, "fn": 1}),
    "tier2-tie-goes-to-the-same-primitive": (
        [usage(6, "x.a", "FOO-1", "mac"), usage(6, "x.b", "FOO-1", "hash")], [],
        [found("foo1", 6)],
        {"tier2": 1, "fn": 1, "primitiveDiff": 0}),
    "one-finding-explains-one-label": (
        [usage(6, "crypto.createSign", "SHA-256", "signature"),
         usage(7, "crypto.createSign", "SHA-256", "signature")], [],
        [found("UNRESOLVED", 6, primitive="signature")],
        {"fn": 2, "fp": 1, "adjustedCorrect": 1, "adjustedLabels": 2}),
    "no-line-is-line-0": (
        [usage(2, "crypto.createHash", "MD5")], [], [asset("MD5", [{"location": "src/a.js"}])],
        {"fn": 1, "fp": 1}),
    "input-quirks": (
        [usage(1, "crypto.createHash", "MD5"), usage(6, "crypto.createHash", "SHA-1")], [],
        [asset("MD5", [{"location": "./src/a.js"}], "hash"),  # no line counts as line 0
         asset("SHA-1"),  # no occurrence: dropped
         component("CN=x", {"assetType": "certificate"}, [("src/a.js", 6)]),
         {"type": "library", "name": "l", "components": [found("SHA-1", 6)]},
         found("SHA-1", 6, file="/abs/src/a.js"),
         component("TLS", {"assetType": "protocol"}, [("src/a.js", 9)])],
        {"tier1": 1, "fn": 1, "fp": 2}),
}

HAND_WRITTEN = {name: (usages, traps, findings, SOURCES.get(name, MULTILINE))
                for name, (usages, traps, findings, _) in CASES.items()}

LABEL_POOL = [
    ("crypto.createHash", "SHA-256", "hash"), ("crypto.createHash", "MD5", "hash"),
    ("crypto.createHash", None, "hash"), ("crypto.createHmac", "HMAC-SHA256", "mac"),
    ("crypto.subtle.sign", "HMAC-SHA256", "mac"), ("crypto.subtle.encrypt", "AES-GCM", "ae"),
    ("crypto.subtle.encrypt", "AES-256-GCM", "ae"), ("crypto.createCipheriv", "AES-256-GCM", "ae"),
    ("crypto.subtle.deriveBits", "ECDH/P-256", "key-agree"), ("jose.SignJWT", "RS256", "signature"),
    ("crypto.createSign", "SHA-256", "signature"), ("crypto.randomUUID", "UUIDv4", "drbg"),
    ("node-forge.cipher.createCipher", "AES-128-CBC", "block-cipher"),
]
FINDING_POOL = [
    ("SHA-256", "hash"), ("sha256", "hash"), ("MD5", "hash"), ("UNRESOLVED", "hash"),
    ("HMAC-SHA-256", "mac"), ("HMAC", "mac"), ("AES-GCM", "ae"), ("AES-256-GCM", "ae"),
    ("aes_256_gcm", "block-cipher"), ("ECDH", "key-agree"), ("ECDH-P-384", "key-agree"),
    ("RSASSA-PKCS1-SHA-256", "signature"), ("RSA-SHA256", "signature"), ("CSPRNG", "drbg"),
    ("AES-CBC", "block-cipher"),
]
SOURCE_POOL = ["call(", "f({", "  a,", "  '(',", "  b, // )", ");", "x();", "  .then(y)", "})"]


def random_case(rng):
    """Few lines and few names, so that ties and competing pairs are common."""
    source = "".join(rng.choice(SOURCE_POOL) + "\n" for _ in range(14))
    usages = []
    for _ in range(rng.randrange(7)):
        api, algorithm, primitive = rng.choice(LABEL_POOL)
        usages.append(usage(rng.randrange(1, 15), api, algorithm, primitive,
                            resolved=algorithm is not None, isTestCode=rng.random() < 0.2))
    findings = []
    for _ in range(rng.randrange(8)):
        name, primitive = rng.choice(FINDING_POOL)
        hint = rng.choice([None, None, "node:crypto.createHash", "webcrypto.subtle.sign", "jose.x"])
        findings.append(found(name, rng.randrange(1, 16), primitive=primitive, context=hint))
    traps = [{"file": "src/a.js", "line": rng.randrange(1, 15), "why": "synthetic"}]
    return usages, traps, findings, source


class GoldenV1(ToolCase):
    def prepare(self, cases):
        """cases: {sample: (usages, traps, findings, source)}, split over the two halves."""
        for i, (name, (usages, traps, findings, source)) in enumerate(cases.items()):
            folder = self.dir / "corpus" / ("codex", "gemini")[i % 2] / "samples" / name
            write(folder / "labels.json", {"sample": name, "usages": usages, "traps": traps})
            write(folder / "src" / "a.js", source)
            write(self.dir / "t" / (name + ".cbom.json"), bom(*findings, spec="1.7"))
        self.extcorpus("convert.py", self.dir / "corpus", self.dir / "labels")

    def extcorpus(self, script, *args):
        run = subprocess.run([sys.executable, "-B", str(EXTCORPUS / script), *map(str, args)],
                             capture_output=True, text=True, timeout=60, cwd=self.dir)
        self.assertEqual(run.returncode, 0, run.stderr)

    def both(self, *flags):
        out = self.dir / "v1.json"
        self.extcorpus("match.py", self.dir / "labels", self.dir / "t", out, *flags)
        return json.loads(out.read_text()), self.score_one("--compat", "v1", *flags)

    def assertShared(self, v1, ours):
        shared = v1.keys() - {"notes"}
        self.assertLessEqual({"total", "half", "library", "samples", "missingResults", "fn", "fp",
                              "tier2", "primitive", "trapFP"}, shared)
        for key in sorted(shared):
            self.assertEqual(v1[key], ours[key], key)

    def test_every_rule_by_hand(self):
        self.prepare(HAND_WRITTEN)
        v1, ours = self.both()
        self.assertShared(v1, ours)
        for name, (_, _, _, counts) in CASES.items():
            got = ours["sample"][name]
            self.assertEqual({k: got[k] for k in counts}, counts, name)
        # The fixtures leave no figure of v1 untested at zero.
        self.assertEqual([k for k, v in v1["total"].items() if not v], [])

    def test_random_samples(self):
        rng = random.Random(20261224)
        self.prepare({"r%03d" % i: random_case(rng) for i in range(400)})
        v1, ours = self.both()
        self.assertShared(v1, ours)
        self.assertGreater(v1["total"]["tier2_line"], 20)
        self.assertGreater(v1["total"]["tier2_name"], 20)

    def test_crowded_samples(self):
        """Many equal names on few lines: which of several equally good pairs v1 takes."""
        rng = random.Random(7)
        cases = {}
        for i in range(300):
            usages = [usage(rng.randrange(1, 7), "crypto.createHash", "MD5",
                            rng.choice(["hash", "mac"])) for _ in range(rng.randrange(2, 7))]
            findings = [found("MD5", rng.randrange(1, 7), primitive=rng.choice(["hash", "mac"]),
                              context=rng.choice([None, "node:crypto.createHash", "jose.x"]))
                        for _ in range(rng.randrange(2, 7))]
            cases["c%03d" % i] = (usages, [], findings, "f(\n a,\n b,\n c,\n d,\n e)\n")
        self.prepare(cases)
        self.assertShared(*self.both())

    def test_missing_results(self):
        self.prepare(HAND_WRITTEN)
        (self.dir / "t" / "traps.cbom.json").unlink()
        self.assertIn("no result for: traps", self.score_fails("--compat", "v1"))
        v1, ours = self.both("--allow-missing")
        self.assertShared(v1, ours)
        self.assertEqual(ours["missingResults"], ["traps"])

    def test_what_v1_dropped_is_listed(self):
        self.prepare({"s": CASES["input-quirks"][:3] + (MULTILINE,)})
        ours = self.score_one("--compat", "v1")
        self.assertEqual([u["reason"] for u in ours["unlocated"]], ["no occurrence"])
