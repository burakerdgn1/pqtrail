# pqtrail v0.9.0 release notes

Released on 25 December 2026. The archives, `checksums.txt` and `provenance.json` are signed with the same local cosign key as v0.8.0 (SHA-256 of `cosign.pub`: `15a75e9365d9f2b5b2341729641ea35829996abf633e31697b4649bcfaaa1dfa`). The source commit is the one tagged `v0.9.0`; `provenance.json` records its short form. The README section "Verify a release" says how to check them. Early development; not for production.

These notes list what changed since v0.8.0 (20 December 2026). Details are in `docs/decisions.md` (Turkish), the ADRs under `docs/adr/` and the README.

## Breaking changes

- **The v0.8.0 verifier cannot read the new packages.** It rejects bundles of format `pqtrail-bundle/v0.4` (they record a use of an approval with a use id), bundles of format v0.3 that carry `entry_checkpoints`, and evaluations of format `pqtrail-evaluations/v0.4` (written when a pack version applies the Mosca inequality to all assets, as the `bafin-am-11-2026@2026-12-07.1` and `.2` versions in `de-finance@2027-01` do). It rejects them; it does not pass them. Verify with a build of this version.
- **`verify` returns 1 when any check fails.** This includes `decision-validity` failures such as a revoked or expired acceptance; v0.8.0 returned 0 for a bundle whose acceptance was revoked. Usage errors still return 2.
- **Witness requirements changed.** Every decision that is written to the log is shown to the witness: on the server the request, the approval, the consumption and the revocation, and on the command line `pqtrail revoke --log`. `revoke --log` needs `--witness` and `--witness-url` when the trust document lists witnesses. `migrate apply` measures freshness only from the cosignature it obtains at that moment; the new flag `--max-age` defaults to 5 minutes; in v0.8.0 `migrate apply` had no freshness limit. It compares the log with the checkpoint of every witness, and checks the approval's expiry against each witness's time.

## Changes

- **Bundle formats: `entry_checkpoints` in v0.3, and the new v0.4.** v0.3, which v0.8.0 already had, can now carry `entry_checkpoints`: a witnessed checkpoint that contains a consumption and so proves when the approval was used (ADR 0010). A bundle that records a use with a use id is `pqtrail-bundle/v0.4`; one without is v0.3, and a version that does not match the content is rejected. Bundles without decisions stay v0.2. See ADR 0005.
- **Use id (`useID`).** Each consumption of an approval states a random 128-bit id (`pqtrail-consumption/v0.2`), so a second use of one approval fails verification with `multiple consumptions`, also when its record is left out of the bundle (the command-line verifier searches the log). A retried request keeps the first id; the log then holds one record. Older consumptions without an id pass with the warning `legacy consumption without useID`. The log owner's server chooses the id: a dishonest server could repeat it or not log a use at all.
- **Witness freshness.** See the breaking change above. The server orders its witness requests in one queue, and a witness refuses a log shorter than one it has seen.
- **Exit codes.** `verify`: 0 when every check passed, 1 when one failed, 2 for a usage error.
- **New policy pack versions and the profile `de-finance@2027-01`.** Published pack versions do not change; a fix goes into a new version next to the old one, and a test pins the digests. New since v0.8.0:
  - `tr-02102-1@2026-01.1` (DSA end date read as the end of 2029) and `tr-02102-1@2026-01.2` (corrected asset classification: contradictory fields, hybrid names, stated sizes; from the review of CBOMkit pull request 467),
  - `tr-02102-2@2026-01.1` (hybrid TLS 1.3 groups after BSI's web page on TR-02102),
  - `bafin-am-11-2026@2026-12-07.1` and `@2026-12-07.2`, `pqc-leitlinie-de@2026-09-11` and `@2026-09-11.1`, `bsi-ecc-hinweis@2026-12-18` and `@2026-12-18.1` (the `.2`/`.1` versions carry the same classification fixes as `tr-02102-1@2026-01.2`).
  
  `de-finance@2027-01` uses the newest version of each pack it contains; `de-finance@2026-12` is unchanged, and `--profile de-finance` without a version still means 2026-12. Changing the pack versions can change finding fingerprints, so a risk acceptance may have to be approved again.
- **BSI sources.** Two new primary sources are under `docs/sources/` with SHA-256: BSI's web page on TR-02102 (last updated 2026-12-18; hybrid TLS 1.3 groups and a note on elliptic curves) and the German national guideline on the move to post-quantum cryptography (BMDS, BMI, BSI; 2026-09-11).
- **Matcher v2.** `tools/cbommatch` is a matcher that does not depend on any scanner. It scores a CycloneDX CBOM against labels with a versioned name mapping (v2, SHA-256 `ab8ae1e8a9e6209b4c10261802838520c994102c30bca19b6f9af81513783238`); `--compat v1` reproduces the earlier matcher. Its tests run in `make check`.
- **Trial kit.** `TRIAL.md` is a trial of about 30 minutes, `docs/trial-feedback.md` has the questions afterwards, and a GitHub issue form takes the answers. `make trial-check` runs the commands of `TRIAL.md` in a clean clone without network.
- **Archives.** Each archive contains the scanner and its runtime dependency `typescript` (Apache-2.0, with its license files), so a JS/TS scan runs from the unpacked archive with only Node installed. Which archives were run that way, and with which Node versions, is under "Known limitations". The v0.8.0 archives lacked `typescript` and could not scan. The archive build checks the installed `typescript` against the SHA-512 integrity value in `scanners/jsts/package-lock.json`. A new `THIRD_PARTY_LICENSES` file holds the license and notice files of the Go standard library and of every Go module in the binary; v0.8.0 archives had none.
- **Other.** `pqtrail hybrid` uses `tr-02102-2@2026-01.1` by default (`--policy` selects the old version). The importer recognizes cdxgen's SHA-1 OID and HMAC notation. The CBOMkit export gives each asset one identity and includes a README. `pqtrail server rebuild` stops with a clear error on a database that holds an entry under a second index.

## Measurements

Frozen external JS/TS measurement (17.12.2026, 60 samples): precision 0.933, recall 0.833. The target of 0.95 / 0.90 was not met. These figures belong to the scanner at development-repository commit `452ce98`, not to the current code. The current scanner on the same 60 samples, with the same matcher, gives precision 0.853, recall 0.873 (README, "Measurements"). The external corpus no longer counts as held-out.

First measurement on a new real-world corpus (24.12.2026, 31 npm packages, 127 files; scanner at development-repository commit `90acac5`): with `--include-generated`, labels with a resolved algorithm (162) have precision 0.981, recall 0.981; all labels (236) have precision 0.979, recall 0.966. The default setting skips `dist`, `build` and `out`, so its recall over all labels could be at most 0.636; it was not measured. The flag was chosen before the run, but one of the 31 packages, with 14 of the 236 labels, had been scanned with it before. Averaged per package, precision for resolved labels is 0.923 and misses the target. Limits: the labels follow pqtrail's own conventions, all labellers are AI agents of one model family, and the independent check of 10 files was done by Gemini, not by a person. The figures are not comparable with the frozen ones above. The record, `docs/notes/olcum-korpus-rw-ilk-2026-12-24.md`, is not in the public copy because it names packages of the corpus.

Internal corpus 1.0 is not overall accuracy. Neither figure says what to expect in another repository.

## Known limitations

Measured on 25 December 2026 with snapshot archives of the v0.9.0 code (version string `0.9.0-rc1`).

- **Node.** Tried with Node 22.20.0 (macOS, arm64) and Node 22.23.4 (the Linux container below) only. Node 16.6 as the lowest version is derived from the language features and APIs the scanner uses; it was not tried.
- **Archives run without network.** `keygen`, `scan corpus/migrate-app --profile de-finance@2027-01` and `verify --reevaluate` were run from the unpacked archive with a clean environment, and passed:
  - `darwin_arm64` on macOS arm64, under `sandbox-exec` without network (`make trial-check`);
  - `darwin_amd64` on the same Mac under Rosetta 2 emulation, under `sandbox-exec` without network; not on an Intel Mac;
  - `linux_arm64` in a Docker container without network (`--network none`, image `node:22-bookworm-slim`, Debian 12, Node 22.23.4, unprivileged user).
- **Archive checked only by contents and checksum.** `linux_amd64` was not run. Its file list is the same as that of the other three archives, and its SHA-256 matches `checksums.txt`.
- **Approval server, open low-severity findings:**
  - If the server's database fails or a request is cancelled while the server looks up the project of an approval request, an approval or a scan, the server answers 404 Not Found. A client then takes a temporary error for a missing object and does not retry.
  - A request retried with the same idempotency key after the server restarted gets 409 Conflict instead of 202 Accepted, because the server keeps idempotency keys only in memory. The pending use of the approval is still completed. This case is not tested.
  - When a request completes a pending use of an approval, the server does not check that it comes from the principal who started that use. Another principal who may consume the same approval can complete it with its own request.

## Limits

- Early development; not for production. BSI and BaFin have not reviewed these policies. A result without findings is not a statement of conformity.
- Of source code, only JS/TS is scanned; the own CBOM is not a Go inventory. Dynamic uses (`eval`, computed module names) may be reported as `unresolved` or missed.
- Release signatures are ECDSA P-256 with a local cosign key and `--tlog-upload=false`; verification uses `--insecure-ignore-tlog`. There is no Rekor transparency. Provenance is a local record, not SLSA Build L3.
- Witness cosignatures, and so the evidence time, are Ed25519 only. Release signatures and the server's OIDC tokens (ES256, RS256) are not post-quantum either.
- The NIS CG roadmap pack rests on a secondary summary only, and keeps two classification errors that the newer versions of the other packs fix (contradictory PQ assets and mismatched hybrids get no finding); only `de-finance@2026-12` uses it. BSI's note on elliptic curves is covered only by `bsi-ecc-hinweis`, and there only for 256-bit curves.
- The web UI verifies only with its built-in demo keys and gets its trust root from the same origin as the page. The WASM verifier has no access to the log, so it does not check for a revocation or a second use that is in the log but missing from the package; it says so in a warning.
- One CBOMkit/OPA server can hold only one version of a pack.
- `make check` is not fully offline: govulncheck fetches its vulnerability database.
- The approval server has three open low-severity findings; they are under "Known limitations".

The full list is in the README under "Limits".
