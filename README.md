# pqtrail

pqtrail discovers cryptography in JS/TS source, certificate and key files, allowlisted TLS endpoints, local OCI images, and imported CBOMs. It writes a CycloneDX 1.7 CBOM, evaluates that inventory with OPA/Rego policy packs (including BSI TR-02102-1), and signs each step as an in-toto statement with hybrid Ed25519 + ML-DSA-65 signatures in a local transparency log. An auditor can verify the result offline. It does not produce a complete Go cryptographic inventory, does not upload release signatures to Rekor, and is not a production system.

## Status

GitHub source is public (`github.com/burakerdgn1/pqtrail`). v0.8.0 signed artifacts are on the public release. Early development; not for production.

| Component | Status | Measurement / note |
|---|---|---|
| scanner | JS/TS scanner works; measurement target 0.95 / 0.90 was not met | Frozen external measurement (17.12.2026, 60 samples): precision 0.933, recall 0.833. Internal corpus 1.0 is not overall accuracy. Detail: `docs/notes/olcum-dis-korpus.md`, `docs/threat-model.md` |
| CBOM | CycloneDX 1.7 CBOM works | CycloneDX 1.7 schema validation: `internal/cbom/schema/bom-1.7.schema.json`. Own CBOM is a JS/TS scan, not a Go inventory. Record: `demo/own-cbom-2026-12-19/` |
| policy | Policy packs work | NIS CG roadmap policy still rests on a secondary source. Unverified points: each pack's `UNVERIFIED.md` under `policy/` |
| evidence | Hybrid signatures, local log, and offline verify work | Release signatures use a local cosign key with `--tlog-upload=false`. Verification uses `--insecure-ignore-tlog`. No Rekor transparency. Provenance is a local record, not SLSA Build L3. Detail: `docs/release.md`, `docs/adr/`, `docs/notes/f1-rapor.md` |
| server/UI | Server and UI work | Detail: `docs/notes/f4-rapor.md`, `docs/notes/f5-rapor.md` |
| limits | Early development; not for production. F7 discussion is open | CBOMkit PR https://github.com/cbomkit/cbomkit/pull/467. Maintainer asked to retarget the PR to `2.x`; that rebase is done. No benchmark write-up. F7 is not closed. GitHub source is public. v0.8.0 signed artifacts are on the public release |

## Quick start

Source build. Requires Go >= 1.27, Node, and OPA. The Makefile downloads nothing.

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
bin/pqtrail export cbomkit --policy tr-02102-1@2026-01 --out ./cbomkit-policy
```

`make demo` runs the same scan and verify path in a fresh temporary directory. A tampered bundle must fail verify. Demo keys stay outside the repository.

Server, UI, and migration: `pqtrail server …`, `web/app`, `pqtrail migrate`, `pqtrail rescan`, `pqtrail hybrid`. The witness must be operated by someone other than the log operator.

Policy packs live under `policy/`. Unverified points are in each pack's `UNVERIFIED.md`. Threat model: `docs/threat-model.md`. ADR list: `docs/adr/`.

`make check` is the full local CI. It stops if a required tool is missing and downloads nothing.

### Witness (time source)

The witness must be operated by someone other than the log operator. Otherwise the recorded time is a self-declaration.

```
bin/pqtrail witness keygen --dir w --name auditor.example/witness
bin/pqtrail witness serve --dir w --state w/state.json --init --log-keys <log public keys>   # --init only on first start
bin/pqtrail scan ... --witness-url http://127.0.0.1:7381 --witness w/witness.vkey
bin/pqtrail verify bundle.json --log L --keys K --witness w/witness.vkey [--max-age 24h]
```

## Verify v0.8.0

v0.8.0 signed artifacts are on the public GitHub release. GitHub source is public. Download these files from that release into one directory:

- platform archives (`*.tar.gz`)
- matching `.sig` files
- `checksums.txt`
- `provenance.json`
- `cbom.json`
- `cosign.pub`

A verifiable release needs a signed GitHub release, provenance, and the project's own CBOM together. If any of those is missing, do not call it a verifiable release.

Signatures use a local cosign key with `--tlog-upload=false`. Verification uses `--insecure-ignore-tlog`. There is no Rekor transparency. Provenance is a local record, not SLSA Build L3. Detail: `docs/release.md`.

Usage: `scripts/verify-release.sh DIST_DIR COMMIT [COSIGN_PUB]`. The optional third argument is a public-key path relative to the current working directory, not a name looked up inside `DIST_DIR`. For a downloaded v0.8.0 release, COMMIT is the source commit recorded in `provenance.json` (`predicate.buildDefinition.externalParameters.commit`), not the current working-tree HEAD. Do not substitute a different commit hash.

```
# DIST_DIR holds the downloaded v0.8.0 files
# COMMIT is the source commit recorded in provenance.json
scripts/verify-release.sh DIST_DIR COMMIT DIST_DIR/cosign.pub
```

With `COSIGN_PUB`, the script checks checksums, provenance, and cosign signatures of `*.tar.gz`, `checksums.txt`, and `provenance.json`. It uses `--insecure-ignore-tlog`. It does not schema-check `cbom.json`. After the script succeeds, confirm that `cbom.json` is present and that it is CycloneDX 1.7 from a JS/TS scan, not a Go inventory. The repository copy is `demo/own-cbom-2026-12-19/`.

Local unsigned snapshot (not a release):

`make snapshot-local` writes unsigned archives, `checksums.txt`, and `provenance.json` into `dist-snapshot/`.

```
make snapshot-local
scripts/verify-release.sh dist-snapshot "$(git rev-parse --short HEAD)"
```

Without `COSIGN_PUB`, the script checks checksums and provenance only and reports that unsigned artifacts are not a release. A local unsigned snapshot is not a release.

`make release-snapshot` runs GoReleaser and writes archives into `dist/`. It does not write `provenance.json`. That output is not a signed release.

## Measurements

Frozen external JS/TS measurement (17.12.2026, 60 samples): precision 0.933, recall 0.833. The target of 0.95 / 0.90 was not met. Record: `docs/notes/olcum-dis-korpus.md`.

Internal corpus 1.0 is not overall accuracy.

Held-out first measurement, if cited separately: precision 0.888, recall 0.769 (`docs/notes/olcum-heldout.md`). That figure is not the frozen external result.

Other measurement notes (Turkish): `docs/notes/olcum-f3.md`, `docs/notes/olcum-f6-redteam.md`.

## Limits

- Own CBOM (`demo/own-cbom-2026-12-19/`) is a JS/TS scan of this tree. It is not a Go inventory. Go standard-library calls are absent from that CBOM.
- Release signing uses a local cosign key and `--tlog-upload=false`. Verification uses `--insecure-ignore-tlog`. There is no Rekor transparency.
- Provenance is a local record, not SLSA Build L3.
- F7 discussion is open. CBOMkit PR: https://github.com/cbomkit/cbomkit/pull/467. The maintainer asked to retarget that PR to `2.x`; the policy commit was replayed onto `2.x`. sonar-cryptography: no new issue; comment on existing #521 at https://github.com/cbomkit/sonar-cryptography/issues/521#issuecomment-7881427373. No sonar-cryptography maintainer reply. No benchmark write-up. F7 is not closed.
- Dynamic uses (`eval`, computed module names) may be reported as `unresolved` or missed. See `docs/threat-model.md`.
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

License: Apache-2.0.
