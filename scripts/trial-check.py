"""Runs the commands of TRIAL.md in a clean clone and checks what they print.

Every ```sh block is run as it stands in the text, in order and in one shell.
The ```text block after it lists strings that its output must contain. A command
that fails ends the run.

The clone holds HEAD, so uncommitted changes are not tried. Nothing uses the
network: Go and npm read only their local caches, and on macOS a sandbox denies
every connection. If npm's cache does not have the scanner's packages, the
check fails; it is not skipped.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NO_NETWORK = "(version 1)(allow default)(deny network*)"


def steps(text):
    """Returns (commands, expected strings) for every sh block."""
    found = []
    previous = None
    for lang, body in re.findall(r"^```(\w*)\n(.*?)^```$", text, re.M | re.S):
        if lang == "sh":
            found.append((body, []))
        elif lang == "text":
            if previous != "sh":
                sys.exit("trial-check: a text block without commands before it")
            found[-1][1].extend(line for line in body.splitlines() if line)
        previous = lang
    return found


def script(blocks, mark):
    parts = ["set -euo pipefail\n"]
    for i, (body, _) in enumerate(blocks):
        parts.append(f"echo '{mark} {i}'\n{body}")
    return "".join(parts) + f"echo '{mark} end'\n"


def main():
    work = tempfile.mkdtemp(prefix="pqtrail-trial.")
    clone = os.path.join(work, "pqtrail")
    subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + ROOT, clone], check=True)
    with open(os.path.join(clone, "TRIAL.md"), encoding="utf-8") as f:
        blocks = steps(f.read())
    if not blocks or not all(expected for _, expected in blocks):
        sys.exit("trial-check: TRIAL.md has no commands, or commands without an expected output")

    tmp = os.path.join(work, "tmp")
    os.mkdir(tmp)
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
    env.update(TMPDIR=tmp, GOTOOLCHAIN="local", GOPROXY="off", GOFLAGS="-mod=readonly", npm_config_offline="true")
    mark = "@@trial-check"
    command = ["bash", "-c", script(blocks, mark)]
    if shutil.which("sandbox-exec"):
        command = ["sandbox-exec", "-p", NO_NETWORK] + command
    else:
        print("trial-check: no sandbox-exec here; only Go and npm are kept offline")

    print(f"trial-check: {len(blocks)} blocks of TRIAL.md in {clone}")
    start = time.monotonic()
    run = subprocess.run(command, cwd=clone, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    outputs = dict(re.findall(rf"^{mark} (\d+)\n(.*?)(?=^{mark} )", run.stdout + f"\n{mark} stop", re.M | re.S))
    failed = False
    for i, (body, expected) in enumerate(blocks):
        first = body.splitlines()[0]
        output = outputs.get(str(i))
        if output is None:
            print(f"not run  {i + 1}: {first}")
            failed = True
            continue
        missing = [s for s in expected if s not in output]
        last = str(i + 1) not in outputs and run.returncode != 0
        if missing or last:
            failed = True
            print(f"FAILED   {i + 1}: {first}")
            for s in missing:
                print(f"  not in the output: {s}")
            print("  " + "\n  ".join(output.splitlines()[-15:]))
        else:
            print(f"ok       {i + 1}: {first}")
    if failed or run.returncode != 0:
        sys.exit(f"trial-check: FAILED (exit code {run.returncode}), see {work}")
    print(f"trial-check: OK, {len(blocks)} blocks in {time.monotonic() - start:.0f} s")


if __name__ == "__main__":
    main()
