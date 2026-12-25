# Trying pqtrail

This is a trial of about 30 minutes: build, run the demo, scan your own JS/TS repository, verify the result, and see a changed result rejected. Everything runs on your machine. The commands below send nothing anywhere; only `npm ci` and the first `make build` download packages.

`make trial-check` runs the `sh` blocks of sections 3 to 6 in order and compares the output with the `text` blocks below them.

## 1. What it is and what it is not

pqtrail finds cryptography in JS/TS source, writes it as a CycloneDX 1.7 CBOM, evaluates it with policy packs written after BSI, BaFin and IETF documents, and signs each step into a local log. Somebody else can check the result offline.

- It is in early development and not for production.
- It is not a statement of conformity. BSI and BaFin have not reviewed the policies. A result without findings does not mean that the code is free of weak cryptography.
- It does not make a Go inventory. This trial covers JS/TS source only.

The full list is in the README under "Limits".

## 2. Requirements

| Tool | Version | Needed for |
|---|---|---|
| Go | 1.27 or later | the build |
| Node | 16.6 or later by the language features and APIs the scanner uses; tried only with 22.20.0 and 22.23.4 | the scanner |
| npm | the one that comes with Node | the scanner's dependencies |
| Python 3 | any | `make demo` and section 6 |
| OPA | not needed for the trial | only `make check`; tested with 1.23.2. The policy engine is built into pqtrail |

pqtrail was tried on macOS (arm64). The Linux build exists but was not tried with this text.

## 3. Install

### From source (use this one)

You need a copy of this repository that contains this file: the one you were given, or a clone. In its directory:

```sh
npm ci --ignore-scripts --prefix scanners/jsts
make build
bin/pqtrail version
```

```text
commit
```

### The v0.8.0 binary

The signed v0.9.0 archives on the GitHub release contain the scanner's `typescript` package and need only Node; the README section "Verify a release" says how to check them, and the limits below do not apply to them. The older v0.8.0 archives, also signed, have three limits for this trial:

- The archive does not contain the scanner's `typescript` package, so `pqtrail scan` stops with `Cannot find package 'typescript'`. In the unpacked directory, `npm install --ignore-scripts --prefix scanners/jsts typescript@6.0.3` adds it.
- v0.8.0 does not know the profile `de-finance@2027-01`. Use `de-finance@2026-12` with it.
- v0.8.0 cannot verify every package (`bundle.json`) made by the current source, and rejects the ones it does not know: those with an evaluation of `de-finance@2027-01`, as in section 5; those of format v0.3 that also date the use of an approval (`entry_checkpoints`); and all of format v0.4, which record a use of an approval. The commands here make format v0.2. Verify with the build that made the package, or with a newer one.

## 4. The demo

```sh
make demo
```

```text
demo: verify passed; tampered bundle failed as expected
```

It scans the small sample application `corpus/migrate-app`, verifies the result, changes one byte and expects `verify` to fail. That failure is part of the demo.

## 5. Your own repository

Set `REPO` to your repository. The value below is the sample application, so that the commands work as they are. pqtrail reads the repository and does not run or change anything in it. Keys, log and output go to a new directory outside it.

```sh
REPO=corpus/migrate-app
TRIAL=$(mktemp -d)
bin/pqtrail keygen --keys "$TRIAL/keys"
bin/pqtrail scan "$REPO" --profile de-finance@2027-01 --log "$TRIAL/log" --out "$TRIAL/out" --keys "$TRIAL/keys"
```

```text
crypto assets:
findings: critical=
bundle.json
```

Read `$TRIAL/out/report.md` first. Every finding there has a file and line, a message, and the section of the source it comes from. `roadmap.md` sorts the same findings by date. `cbom.json` is the inventory.

`de-finance@2027-01` is a profile for a German financial institution. If that is not you, the findings still name their source, but the BaFin ones do not apply to you.

### Built and published code

By default the scanner skips `dist`, `build` and `out` directories and minified files. In an application repository they usually hold a second copy of your source. `node_modules`, `coverage` and `vendor` are always skipped. If the code you want to see is only there, for example in a published npm package or an unpacked release, add `--include-generated`:

```sh
bin/pqtrail scan "$REPO" --include-generated --profile de-finance@2027-01 --log "$TRIAL/log" --out "$TRIAL/out-generated" --keys "$TRIAL/keys"
```

```text
crypto assets:
```

### Verify

```sh
bin/pqtrail verify "$TRIAL/out/bundle.json" --log "$TRIAL/log" --keys "$TRIAL/keys" --reevaluate
```

```text
OK signatures: Ed25519
OK log: inclusion proofs
no trusted time: no witness was given
scan coverage: skipped.excludedDirs:
OK reevaluate:
```

`--reevaluate` runs the policies again on the signed inventory and compares the results. The lines `scan coverage` say how much was read and how much was skipped; look at them before you trust a short list of findings. "No trusted time" is expected here, see section 7.

## 6. Change a result

Change one byte of the signed bundle and verify it again:

```sh
python3 -c 'import sys; d = bytearray(open(sys.argv[1], "rb").read()); d[len(d) // 2] ^= 1; open(sys.argv[2], "wb").write(d)' "$TRIAL/out/bundle.json" "$TRIAL/changed.json"
bin/pqtrail verify "$TRIAL/changed.json" --log "$TRIAL/log" --keys "$TRIAL/keys" || echo "verify ended with exit code $?"
```

```text
pqtrail verify: FAILED
verify ended with exit code 1
```

You can also change something in a readable file such as `report.md`. `verify` does not notice that, and says so: it checks only the bundle. `--extract DIR` writes the verified files out of the bundle.

## 7. Known limits

- **Time.** Without a witness nobody but you confirms when the scan was made. A witness is a small server that signs the state of the log. It has to be run by somebody other than the owner of the log; otherwise the time is your own statement.
- **Signatures.** The packages carry Ed25519 and ML-DSA-65 signatures. Witness cosignatures are Ed25519 only and the release files are signed with ECDSA P-256 only; neither is post-quantum.
- **Web interface.** It verifies only with its built-in demo keys and cannot show your own packages. Use the command line.
- **No Go inventory.** Of source code, only JS/TS is scanned.
- **Measurement.** The scanner was measured on two outside corpora. The first, frozen result was precision 0.933 and recall 0.833, below the target. The current scanner on the same 60 samples gives 0.853 and 0.873. The second corpus, 31 npm packages, gave 0.979 and 0.966 over all labels, but only with `--include-generated`; the default setting, which this trial uses, was not measured there and its recall over all labels could be at most 0.636, and averaged per package the precision for resolved labels is 0.923. Those labels follow pqtrail's own conventions and were made by AI agents, and the packages were chosen by hand. Neither figure says what to expect in your repository. Details: README, "Measurements".
- **Dynamic code.** `eval`, computed module names and similar uses are reported as `unresolved` or missed.

## 8. Feedback

The questions are in `docs/trial-feedback.md`. Most useful are findings that are wrong, cryptography that you know is in your code and that pqtrail did not list, and policy messages that did not tell you what to do.

Please send the filled form to the person who asked you to try pqtrail, or open an issue on the GitHub repository with the form "Trial feedback" (`.github/ISSUE_TEMPLATE/trial-feedback.yml`). It asks the same ten questions; every field is optional, and an issue is public. Leave out personal data, keys and source code that you may not share. The names of repositories and files are optional; a made-up snippet that shows the same problem is just as good.

Report a security problem privately as described in `SECURITY.md`, not in this form and not in a public issue.
