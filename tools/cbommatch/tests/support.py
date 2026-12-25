"""Helpers for the tests: every fixture is hand-written and synthetic."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
TOOL = Path(__file__).resolve().parents[1]
REPO = TOOL.parents[1]
sys.path.insert(0, str(TOOL))

import cbommatch  # noqa: E402


def asset(name, places=(), primitive=None, resolution=None, api=None, oid=None, **algorithm):
    """An algorithm component. places: (file, line) pairs or occurrence objects."""
    props = dict(algorithm)
    if primitive:
        props["primitive"] = primitive
    crypto = {"assetType": "algorithm", "algorithmProperties": props}
    if oid:
        crypto["oid"] = oid
    return component(name, crypto, places, resolution, api)


def protocol(name, places=(), resolution=None, api=None, suites=None, **properties):
    props = dict(properties)
    if suites is not None:
        props["cipherSuites"] = [{"name": s} for s in suites]
    return component(name, {"assetType": "protocol", "protocolProperties": props}, places,
                     resolution, api)


def component(name, crypto, places=(), resolution=None, api=None):
    out = {"type": "cryptographic-asset", "name": name, "cryptoProperties": crypto}
    occurrences = [p if isinstance(p, dict) else {"location": p[0], "line": p[1]} for p in places]
    if occurrences:
        out["evidence"] = {"occurrences": occurrences}
    props = []
    if resolution:
        props.append({"name": "pqtrail:resolution", "value": resolution})
    if api:
        props.append({"name": "pqtrail:api", "value": api})
    if props:
        out["properties"] = props
    return out


def bom(*components, tools=None, spec="1.6"):
    out = {"bomFormat": "CycloneDX", "specVersion": spec, "version": 1,
           "components": list(components)}
    if tools is not None:
        out["metadata"] = {"tools": tools}
    return out


def write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return path


class ToolCase(unittest.TestCase):
    """Runs the command line in a temporary folder."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="cbommatch-test-")
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name).resolve()

    def label(self, sample, *components, **files):
        write(self.dir / "labels" / sample / "expected.cbom.json", bom(*components, spec="1.7"))
        for name, text in files.items():
            write(self.dir / "labels" / sample / (name + ".js"), text)

    def result(self, sample, *components, tool="t", **kwargs):
        write(self.dir / tool / (sample + ".json"), bom(*components, **kwargs))

    def cli(self, *args):
        """(exit code, stdout, stderr) of cbommatch.py."""
        run = subprocess.run([sys.executable, "-B", str(TOOL / "cbommatch.py"), *map(str, args)],
                             capture_output=True, text=True, timeout=60, cwd=self.dir)
        return run.returncode, run.stdout, run.stderr

    def score(self, *args, tools=("t",)):
        out = self.dir / "report.json"
        results = [x for t in tools for x in ("--results", "%s=%s" % (t, self.dir / t))]
        code, self.stdout, self.stderr = self.cli(
            "score", self.dir / "labels", *results, "--out", out, *args)
        self.assertEqual(code, 0, self.stderr)
        return json.loads(out.read_text())

    def score_one(self, *args):
        return self.score(*args)["tools"]["t"]

    def fails(self, *args):
        """stderr of a run that must fail with one clear line."""
        code, _, stderr = self.cli(*args)
        self.assertEqual(code, 2, stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertTrue(stderr.startswith("cbommatch: error: "), stderr)
        return stderr

    def score_fails(self, *args):
        return self.fails("score", self.dir / "labels", "--results", "t=%s" % (self.dir / "t"),
                          "--out", self.dir / "report.json", *args)

    def assertCounts(self, report, **counts):
        self.assertEqual({k: report["total"][k] for k in counts}, counts)


class InProcess(ToolCase):
    """ToolCase without a new process per run, for tests that score many small samples."""

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cbommatch.main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()
