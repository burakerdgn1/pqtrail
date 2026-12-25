# pqtrail

pqtrail discovers cryptography in JS/TS source, certificate and key files, allowlisted TLS endpoints, local OCI images, and imported CBOMs. It writes a CycloneDX 1.7 CBOM, evaluates that inventory with OPA/Rego policy packs (including BSI TR-02102-1), and signs each step as an in-toto statement with hybrid Ed25519 + ML-DSA-65 signatures in a local transparency log. An auditor can verify the result offline. It does not produce a complete Go cryptographic inventory, does not upload release signatures to Rekor, and is not a production system.

## Status

Status on 2026-12-25. GitHub source is public (`github.com/burakerdgn1/pqtrail`). The latest signed release is v0.9.0 (2026-12-25); its signed artifacts are on the public release, and its release notes are `docs/release-notes-v0.9.0.md`. The signed artifacts of v0.8.0 stay on their own release. F7 (upstream contribution and benchmark) closed on 2026-12-25; its conditions are under Limits. Early development; not for production.

| Component | Status | Measurement / note |
|---|---|---|
| scanner | JS/TS scanner works; measurement target 0.95 / 0.90 was not met | Frozen external measurement (17.12.2026, 60 samples): precision 0.933, recall 0.833. Internal corpus 1.0 is not overall accuracy. Detail: `docs/notes/olcum-dis-korpus.md`, `docs/threat-model.md` |
| CBOM | CycloneDX 1.7 CBOM works | CycloneDX 1.7 schema validation: `internal/cbom/schema/bom-1.7.schema.json`. Own CBOM is a JS/TS scan, not a Go inventory. Record: `demo/own-cbom-2026-12-19/` |
| policy | Policy packs work | Sources and editions: see Policy packs. The NIS CG roadmap pack still rests on a secondary source. Unverified points: each pack's `UNVERIFIED.md` under `policy/` |
| evidence | Hybrid signatures, local log, and offline verify work | Release signatures use a local cosign key with `--tlog-upload=false`. Verification uses `--insecure-ignore-tlog`. No Rekor transparency. Provenance is a local record, not SLSA Build L3. Detail: `docs/release.md`, `docs/adr/`, `docs/notes/f1-rapor.md` |
| server/UI | Server works. The web UI works with its built-in demo keys only | It cannot verify packages from an installation with its own keys. See Limits. Detail: `docs/notes/f4-rapor.md`, `docs/notes/f5-rapor.md` |
| limits | Early development; not for production. F7 closed on 2026-12-25 | CBOMkit PR https://github.com/cbomkit/cbomkit/pull/467 is open. The maintainer reviewed it on 2026-12-23 and requested changes; the fixes, in `tr-02102-1@2026-01.2`, were pushed to the pull request and answered on 2026-12-25. A benchmark draft exists and is not published. GitHub source is public. The signed artifacts of v0.8.0 and v0.9.0 are on their public releases |

## Trying pqtrail

`TRIAL.md` is a trial of about 30 minutes: build, demo, a scan of your own JS/TS repository, verification, and a changed result that must fail. `docs/trial-feedback.md` has the questions afterwards; the GitHub issue form "Trial feedback" (`.github/ISSUE_TEMPLATE/trial-feedback.yml`) asks the same questions, every field optional. Do not report security problems there: see `SECURITY.md`. `make trial-check` runs the commands of that text in a clean clone without network.

## Quick start

Source build. Requires Go >= 1.27 and Node; OPA only for `make check`. Node 16.6 or later follows from the language features and APIs the scanner uses; only Node 22.20.0 and, from the linux_arm64 archive, Node 22.23.4 were tried. The Makefile installs no tools; `npm ci` and the first `make build` download packages (npm packages, Go modules).

```
npm ci --ignore-scripts --prefix scanners/jsts
npm ci --ignore-scripts --prefix web/app
make build
bin/pqtrail version
```

```
bin/pqtrail keygen --keys ./pqtrail-keys
bin/pqtrail scan corpus/migrate-app --profile de-finance@2026-12 --log ./pqtrail-log --out ./out --keys ./pqtrail-keys
bin/pqtrail verify ./out/bundle.json --log ./pqtrail-log --keys ./pqtrail-keys --reevaluate
bin/pqtrail export cbomkit --policy tr-02102-1@2026-01.2 --out ./cbomkit-policy
```

`make demo` runs the same scan and verify path in a fresh temporary directory. A tampered bundle must fail verify. Demo keys stay outside the repository.

Server, UI, and migration: `pqtrail server …`, `web/app`, `pqtrail migrate`, `pqtrail rescan`, `pqtrail hybrid`. The witness must be operated by someone other than the log operator.

Threat model: `docs/threat-model.md`. ADR list: `docs/adr/`.

`make check` is the full local CI. It stops if a required tool is missing and installs nothing. Its govulncheck step goes online for the vulnerability database.

### Policy packs

Since 2026-12-24 a published pack version does not change; a test pins the digests. A change goes into a new version next to the old one, so evidence made with the pinned contents still reproduces with `verify --reevaluate`. Evidence made before a pack last changed does not; `demo/npm-2026-12-17` is such a case. Unverified points and points that are not coded are in each pack's `UNVERIFIED.md`.

| Pack | Source and edition | Nature of the source | Profile |
|---|---|---|---|
| `tr-02102-1@2026-01` | BSI TR-02102-1, version 2026-01 (2026-01-23); BSI note on Classic McEliece (2026-09-29) | technical guideline, recommendations | 2026-12 |
| `tr-02102-1@2026-01.1` | same; reads the DSA end date as the end of 2029 | same | none |
| `tr-02102-1@2026-01.2` | same as 2026-01.1; corrected asset classification (contradictory fields, hybrid names, stated sizes) | same | 2027-01 |
| `tr-02102-2@2026-01` | BSI TR-02102-2, version 2026-01 (2026-01-27) | technical guideline, recommendations | 2026-12 |
| `tr-02102-2@2026-01.1` | same; hybrid TLS 1.3 groups after BSI's web page on TR-02102 (page last updated 2026-12-18) | same | 2027-01 |
| `bafin-am-11-2026@2026-12-07` | BaFin AM 11/2026 (2026-12-07) | supervisory notice | 2026-12 |
| `bafin-am-11-2026@2026-12-07.1` | same; narrower inventory message, Mosca's inequality also for certificates and key files | same | none |
| `bafin-am-11-2026@2026-12-07.2` | same as 2026-12-07.1; asset classification as in `tr-02102-1@2026-01.2` (contradictory primitive or OID, hybrids whose parts do not fit) | same | 2027-01 |
| `ietf-tls-baseline@2022-11` | RFC 7465, 7568, 8996, 9325 (2022-11) | IETF standards and best practice | both |
| `nis-cg-roadmap@2025-06` | NIS CG PQC roadmap (2025-06), from a secondary summary only | roadmap | 2026-12 |
| `pqc-leitlinie-de@2026-09-11` | German national guideline on the move to PQC (BMDS, BMI, BSI; 2026-09-11) | guideline, recommendations | none |
| `pqc-leitlinie-de@2026-09-11.1` | same; asset classification as in `tr-02102-1@2026-01.2` | same | 2027-01 |
| `bsi-ecc-hinweis@2026-12-18` | BSI web page on TR-02102, note on elliptic curves (page last updated 2026-12-18) | precautionary recommendation without a date | none |
| `bsi-ecc-hinweis@2026-12-18.1` | same; asset classification as in `tr-02102-1@2026-01.2` (also the curve names `Edwards25519` and `Edwards448`) | same | 2027-01 |

Profiles: `de-finance@2026-12` and `de-finance@2027-01`. `--profile de-finance` without a version still means 2026-12. BSI and BaFin have not reviewed these policies. A result without findings is not a statement of conformity.

### Witness (time source)

The witness must be operated by someone other than the log operator. Otherwise the recorded time is a self-declaration.

```
bin/pqtrail witness keygen --dir w --name auditor.example/witness
bin/pqtrail witness serve --dir w --state w/state.json --init --log-keys <log public keys>   # --init only on first start
bin/pqtrail scan ... --witness-url http://127.0.0.1:7381 --witness w/witness.vkey
bin/pqtrail verify bundle.json --log L --keys K --witness w/witness.vkey [--max-age 24h]
```

## Verify a release

The signed artifacts of v0.8.0 and v0.9.0 are on their public GitHub releases. GitHub source is public. Download these files from one release into one directory:

- platform archives (`*.tar.gz`)
- matching `.sig` files
- `checksums.txt`
- `provenance.json`
- `cbom.json`
- `cosign.pub`

A verifiable release needs a signed GitHub release, provenance, and the project's own CBOM together. If any of those is missing, do not call it a verifiable release.

Signatures use a local cosign key with `--tlog-upload=false`. Verification uses `--insecure-ignore-tlog`. There is no Rekor transparency. Provenance is a local record, not SLSA Build L3. Detail: `docs/release.md`.

Usage: `scripts/verify-release.sh DIST_DIR COMMIT [COSIGN_PUB [EXPECTED_COSIGN_SHA256]]`. The optional third argument is a public-key path relative to the current working directory, not a name looked up inside `DIST_DIR`. The optional fourth argument is the expected SHA-256 of that key file; the script fails if it differs. For a downloaded release, COMMIT is the source commit recorded in `provenance.json` (`predicate.buildDefinition.externalParameters.commit`), not the current working-tree HEAD. Do not substitute a different commit hash.

Expected values for v0.8.0:

- source commit: `3c269fe58a53c477f82079a534d619571920b2fb`; `provenance.json` records the short form `3c269fe`
- SHA-256 of `cosign.pub`: `15a75e9365d9f2b5b2341729641ea35829996abf633e31697b4649bcfaaa1dfa`

Expected values for v0.9.0:

- source commit: the commit of the tag `v0.9.0` in this repository; `provenance.json` records its short form, `git rev-parse --short 'v0.9.0^{commit}'` in a clone prints it
- SHA-256 of `cosign.pub`: the same as for v0.8.0, `15a75e9365d9f2b5b2341729641ea35829996abf633e31697b4649bcfaaa1dfa`

`cosign.pub` comes from the same download as the files it signs. Without the expected digest, the script shows only that the files match that key, not whose key it is. Take both values from this repository, not from the release page. The two share one GitHub account, so this does not protect against someone who controls that account.

```
# DIST_DIR holds the downloaded v0.8.0 files
scripts/verify-release.sh DIST_DIR 3c269fe DIST_DIR/cosign.pub \
  15a75e9365d9f2b5b2341729641ea35829996abf633e31697b4649bcfaaa1dfa

# DIST_DIR holds the downloaded v0.9.0 files; run in a clone of this repository
scripts/verify-release.sh DIST_DIR "$(git rev-parse --short 'v0.9.0^{commit}')" DIST_DIR/cosign.pub \
  15a75e9365d9f2b5b2341729641ea35829996abf633e31697b4649bcfaaa1dfa
```

With `COSIGN_PUB`, the script checks checksums, provenance, and cosign signatures of `*.tar.gz`, `checksums.txt`, and `provenance.json`. It uses `--insecure-ignore-tlog`. It does not schema-check `cbom.json`. After the script succeeds, confirm that `cbom.json` is present and that it is CycloneDX 1.7 from a JS/TS scan, not a Go inventory. The repository copy of the v0.8.0 one is `demo/own-cbom-2026-12-19/`; the v0.9.0 one was made with `make own-cbom` (see `docs/release.md`, "Own CBOM") from the tagged commit.

Local unsigned snapshot (not a release):

`make snapshot-local` writes unsigned archives, `checksums.txt`, and `provenance.json` into `dist-snapshot/`.

```
make snapshot-local
scripts/verify-release.sh dist-snapshot "$(git rev-parse --short HEAD)"
```

Without `COSIGN_PUB`, the script checks checksums and provenance only and reports that unsigned artifacts are not a release. A local unsigned snapshot is not a release.

`make release-snapshot` runs GoReleaser and writes archives into `dist/`. It does not write `provenance.json`. That output is not a signed release.

## Measurements

Frozen external JS/TS measurement (17.12.2026, 60 samples): precision 0.933, recall 0.833. The target of 0.95 / 0.90 was not met. Record: `docs/notes/olcum-dis-korpus.md`. These figures belong to the scanner at development-repository commit `452ce98`, not to the current code.

Later use of the same 60 samples: the current scanner with the same matcher gives precision 0.853, recall 0.873 (`docs/notes/olcum-taze-2026-12-21-b2.md`). The target of 0.95 / 0.90 is still not met. The whole precision drop comes from TLS findings: false positives rose from 15 to 38, and all 23 new ones are in `node:https` and `node:tls`. By a later manual review, 12 are naming differences (`TLS 1.2` and `TLSv1.2`, for example), 2 are differences in representation, and 9 are uses that are in the code but have no label. The matcher was left unchanged. Counting the 14 differences as correct would give precision 0.907, still below the target. One finding was also counted as a trap hit (0 in the frozen run); it lies one line from the trap, on a line that has its own TLS label.

The external corpus no longer counts as held-out: it has been measured more than once, and the scanner changed in between. A new independent corpus is needed for the next independent figure.

First measurement on a new real-world corpus (24.12.2026, 31 npm packages, 127 files; scanner at development-repository commit `90acac5`, corpus commit `b55f747`, name mapping SHA-256 `ab8ae1e8a9e6209b4c10261802838520c994102c30bca19b6f9af81513783238`): with `--include-generated` (the default setting skips `dist`, `build` and `out`, so its recall over all labels could be at most 0.636; it was not measured; the flag was chosen before the run, but one of the 31 packages, with 14 of the 236 labels, had been scanned with it before), labels with a resolved algorithm (162) have precision 0.981, recall 0.981; all labels (236) have precision 0.979, recall 0.966. The target of 0.95 / 0.90 was met in both totals; averaged per package, precision for resolved labels is 0.923 and misses it. Limits: the labels follow pqtrail's own conventions, all labellers are AI agents of one model family, and the independent check of 10 files was done by Gemini, not by a person. Record: `docs/notes/olcum-korpus-rw-ilk-2026-12-24.md` in the development repository; it is not in the public copy because it names packages of the corpus, which stays held out. The figures are not comparable with the frozen ones above.

Internal corpus 1.0 is not overall accuracy.

Held-out first measurement, if cited separately: precision 0.888, recall 0.769 (`docs/notes/olcum-heldout.md`). That figure is not the frozen external result.

Other measurement notes (Turkish): `docs/notes/olcum-f3.md`, `docs/notes/olcum-f6-redteam.md`.

## Limits

- Own CBOM (`demo/own-cbom-2026-12-19/`) is a JS/TS scan of this tree. It is not a Go inventory. Go standard-library calls are absent from that CBOM.
- Release signing uses a local cosign key and `--tlog-upload=false`. Verification uses `--insecure-ignore-tlog`. There is no Rekor transparency.
- Provenance is a local record, not SLSA Build L3.
- F7 closed on 2026-12-25 under its acceptance text as revised that day: the status of the pull request is recorded; a comparative benchmark was made on one corpus with a tool-independent matcher and is kept as an internal draft; it is published only after a question to the cdxgen maintainers. Merging the pull request is not a condition. The benchmark covers pqtrail and cdxgen only: CBOMkit does not scan JS/TS, and RivicQ's scanner was not measured. CBOMkit PR https://github.com/cbomkit/cbomkit/pull/467 is open: the maintainer asked to retarget it to `2.x` (done); on 2026-12-23 the maintainer requested changes; every point was reproduced (`docs/upstream/cbomkit-pr467-repro.md`) and fixed in `tr-02102-1@2026-01.2`, pushed to the pull request and answered on 2026-12-25; no new review yet. sonar-cryptography: no new issue; comment on existing #521 at https://github.com/cbomkit/sonar-cryptography/issues/521#issuecomment-7881427373. No sonar-cryptography maintainer reply.
- Dynamic uses (`eval`, computed module names) may be reported as `unresolved` or missed. See `docs/threat-model.md`.
- Witness cosignatures, and so the evidence time, are Ed25519 only. They are not post-quantum.
- Release signatures are ECDSA P-256 only. They are not post-quantum.
- The server accepts OIDC tokens signed with ES256 or RS256 only. Neither is post-quantum.
- Policy packs follow the source editions listed under Policy packs. The NIS CG roadmap pack rests on a secondary summary only. BSI's note on elliptic curves of 2026-12-18 is covered only by `bsi-ecc-hinweis`, and there only for 256-bit curves; `de-finance@2026-12` does not include it.
- `tr-02102-2@2026-01`, which `de-finance@2026-12` uses, follows its edition of January 2026. BSI's web page of 2026-12-18 says more: SecP256r1MLKEM768 and SecP384r1MLKEM1024 (RFC 10024) can be used in TLS 1.3 now in line with the TR, and X25519MLKEM768 can be used as well. That pack version still words the first two as a future recommendation and reports X25519MLKEM768 as `low`. `tr-02102-2@2026-01.1` in `de-finance@2027-01` follows the page.
- Changing the pack versions or the profile can change finding fingerprints. A risk acceptance made for an old finding may not match the new one and has to be approved again. `pqtrail rescan` refuses to compare scans that were evaluated with different policies.
- The v0.8.0 archives lack the scanner's `typescript` package, so `pqtrail scan` fails there with `Cannot find package 'typescript'`; `verify` works. `TRIAL.md` says how to add it. The v0.9.0 archives contain it (`make trial-check` scans with an unpacked one, without network); they are not signed or published yet.
- `nis-cg-roadmap@2025-06`, which only `de-finance@2026-12` uses, keeps two classification errors found in the review of CBOMkit pull request 467: a PQ asset whose primitive or OID contradicts its name, and a hybrid whose parts do not fit its role, get no finding there. It has no corrected version, because no unpublished profile uses it. The other packs of `de-finance@2027-01` are corrected.
- The v0.8.0 verifier cannot read evaluation format v0.4, which is written when a pack version applies the Mosca inequality to all assets (the `bafin-am-11-2026@2026-12-07.1` and `.2` versions, so every evaluation with `de-finance@2027-01`).
- BSI and BaFin have not reviewed these policies (BSI/BaFin bu politikaları incelemedi).
- One CBOMkit/OPA server can hold only one version of a pack: both versions export under the same name.
- `make check` is not fully offline: govulncheck fetches its vulnerability database.
- The web UI gets its trust root from the same origin as the page, the keys, and the WASM verifier. Whoever controls that origin controls the result. The UI verifies only with its built-in demo keys. Use the CLI with keys and a trust root obtained separately.
- The WASM verifier has no access to the log, so it does not check for a revocation, or for an earlier or second use of an approval, that is in the log but missing from the package. It says so in a warning. The CLI checks both.
- Each use of an approval has a random id since 25 December 2026, so a second use fails verification (`multiple consumptions`). The server of the log owner chooses the id: a dishonest one could repeat it, or not log the use at all. Older records have no id; they pass with the warning `legacy consumption without useID`. Packages with such an id are `pqtrail-bundle/v0.4`, which v0.8.0 rejects.
- The v0.8.0 verifier cannot read v0.3 packages that carry entry checkpoints (the proof of when an action was used). It rejects them. Use a verifier built from the current source.
- The approval flow has known open limitations. They are tracked in review notes that are not part of the public export.
- Early development; not for production.

## Docs

Internal notes under `docs/notes/` and several files under `docs/` remain in Turkish.

- Plan: `docs/PLAN.md`, `docs/plan/F7.md`, `docs/plan/F8.md`
- Architecture decisions: `docs/adr/`
- Release verification: `docs/release.md`
- Demo narrative: `docs/demo.md`
- Threat model: `docs/threat-model.md`
- Security policy: `SECURITY.md`
- Policy packs: `policy/`
- Frozen external JS/TS measurement: `docs/notes/olcum-dis-korpus.md`
- Held-out measurement: `docs/notes/olcum-heldout.md`
- F3 source-scanner measurement: `docs/notes/olcum-f3.md`
- F6 red-team measurement: `docs/notes/olcum-f6-redteam.md`
- Recorded demos: `demo/npm-2026-12-17/`, `demo/f4-uctan-uca-2026-12-18/`, `demo/f8-senaryo-2026-12-19/`
- Own CBOM: `demo/own-cbom-2026-12-19/`
- Local export procedure: `docs/public-export.md`
- Draft release notes for v0.9.0: `docs/release-notes-v0.9.0.md`

License: Apache-2.0.
