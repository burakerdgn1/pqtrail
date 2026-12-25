# Release

GitHub source is public. The signed artifacts of v0.8.0 and v0.9.0 are on their public releases: archives, `.sig` files, `checksums.txt`, `provenance.json`, `cbom.json`, and `cosign.pub`. The signed GitHub release, provenance, and own CBOM stand together on the release page. If any is missing, do not call the release verifiable.

GoReleaser 2.20.6 and cosign v2.6.6 came from official GitHub releases; the SLSA verifier was not downloaded. Provenance is a local record; it is not SLSA Build L3. Signing uses a local cosign key with `--tlog-upload=false`. Verification uses `--insecure-ignore-tlog`. There is no Rekor transparency. The own CBOM is based on the JS/TS scanner; it is not a Go inventory. The frozen external measurement stays precision 0.933, recall 0.833. F7 closed on 2026-12-25 under its revised acceptance text; CBOMkit PR 467 is open (base `2.x`, changes requested on 2026-12-23, fixes pushed and answered on 2026-12-25); there is no sonar-cryptography maintainer reply; the benchmark is an unpublished internal draft. v0.9.0 was released on 2026-12-25 with the same local cosign key as v0.8.0 (notes: `docs/release-notes-v0.9.0.md`); its `cbom.json` comes from `make own-cbom` on the tagged commit. Early development; not for production.

## Binary

`pqtrail version` prints the version and commit. `make build` embeds them from `git rev-parse --short HEAD`.

## GoReleaser

Configuration: `.goreleaser.yaml`. Platforms: `linux`/`darwin`, `amd64`/`arm64`. `CGO_ENABLED=0`. This repository's GoReleaser config has `release.disable: true`. Publishing is a separate step outside this Makefile.

```
make release-snapshot
```

If goreleaser is missing, the target fails with `missing tool: goreleaser`; it does not skip. `make release-snapshot` runs `goreleaser release --snapshot --clean --skip=publish` and writes unsigned archives and `checksums.txt` to `dist/`. It needs the built scanner and `scanners/jsts/node_modules` (see "Archive contents"). It does not write `provenance.json`. The `dist/` snapshot is unsigned and is not a signed release.

Local snapshot when GoReleaser is absent:

```
make snapshot-local
```

`make snapshot-local` writes `dist-snapshot/`: four unsigned archives, `checksums.txt`, and `provenance.json`. The default version string is `0.9.0-rc1`; `PQTRAIL_VERSION` overrides it. The local snapshot from `make snapshot-local` is unsigned and is not a release.

## Archive contents

Each archive (`pqtrail_<os>_<arch>.tar.gz`, no top-level directory) holds:

- `pqtrail`, `README.md`, `LICENSE`, `SECURITY.md`;
- `THIRD_PARTY_LICENSES`: the license and notice files of the Go standard library and of every Go module compiled into `pqtrail` for the four release platforms, written by `go run ./cmd/releaseartifact licenses THIRD_PARTY_LICENSES` from the module cache. `TestThirdPartyLicensesFileIsCurrent` fails when the committed file differs from what `go.mod` gives, and `scripts/archive-check.sh` checks that every `dep` line of `go version -m` on the unpacked binary has its section;
- `policy/**` (the policy packs and profiles; `policy/embed.go` is not included);
- the built JS/TS scanner: `scanners/jsts/dist/*.js` and `scanners/jsts/package.json`, which carries `"type": "module"`;
- the scanner's only runtime dependency, `scanners/jsts/node_modules/typescript/**` (TypeScript 6.0.3, no dependencies of its own), with its `LICENSE.txt` (Apache-2.0) and `ThirdPartyNoticeText.txt`. No dev dependencies.

`pqtrail` finds `policy/` and `scanners/jsts/dist/cli.js` next to its own executable, so a scan from the unpacked archive needs only `node` on `PATH`. v0.8.0 archives lacked `typescript`; a JS/TS scan from them stops with `Cannot find package 'typescript'`.

The file list is `archives.files` in `.goreleaser.yaml`. `scripts/snapshot-local.sh` reads that list (forms `FILE`, `DIR/*`, `DIR/*.EXT`, `DIR/**/*`; anything else is refused), so both produce the same files. As in GoReleaser 2.20, `DIR/**/*` does not match files directly in `DIR`. The script refuses to build when `scanners/jsts/dist/cli.js` is missing or the installed `typescript` differs from the version pinned in `scanners/jsts/package.json`, and when `scripts/verify-typescript.sh` fails: it takes the tarball named in `scanners/jsts/package-lock.json` from the npm cache (`npm pack --offline`, no network), compares its SHA-512 with the lockfile `integrity` value and the unpacked files with `node_modules/typescript`; it does not check that `dist/` is up to date (`make build-scanner` first).

Node: tested with Node 22.20.0 and, from the unpacked linux_arm64 archive in a container without network, Node 22.23.4 only. The lowest version derived from the code, not tested, is 16.6.0: `Array.prototype.at` in the scanner output (ES2023 target, nothing down-levelled); TypeScript 6.0.3 declares `engines.node >=14.17`; the Node APIs the scanner calls are older (`@types/node` `@since` v10.12.0 at most). Without `scanners/jsts/package.json`, Node 22.20 still loads the scanner by module syntax detection, but not when a `package.json` with `"type": "commonjs"` encloses the unpacked directory, and older Node versions do not detect at all; the file therefore stays in the archive.

`scripts/archive-check.sh` builds the snapshot into a temporary directory, unpacks the archive for the host platform outside the repository and runs `keygen`, `scan corpus/migrate-app --profile de-finance@2027-01` and `verify --reevaluate` from it with only `PATH`, `HOME`, `LANG` and `TMPDIR` set, the working directory outside the repository, and on macOS under `sandbox-exec` without network. It checks the exit codes and output lines, that the CBOM has assets found by `pqtrail-scanner-jsts`, that all four archives hold the same files, the required files and the absence of other `node_modules`, then runs `scripts/verify-release.sh`. When `goreleaser` is installed it also builds a GoReleaser snapshot into the temporary directory and compares the file lists. It is not part of `make check`.

## Checksums

Each archive SHA-256 is in `checksums.txt`. Changing one byte fails verification.

Usage: `scripts/verify-release.sh DIST_DIR COMMIT [COSIGN_PUB [EXPECTED_COSIGN_SHA256]]`. The third argument is a public-key file path. The fourth is the expected SHA-256 of that file; the script fails if it differs. The values for v0.8.0 and v0.9.0 are in the README, "Verify a release". For a local tree, COMMIT is `git rev-parse --short HEAD`. Do not use a fixed old commit hash. Checksum and provenance verification of the local snapshot uses `dist-snapshot` and the short HEAD:

```
scripts/verify-release.sh dist-snapshot "$(git rev-parse --short HEAD)"
```

## cosign, local key

The signing identity is a local ECDSA P-256 key; it is not post-quantum. The private key stays outside the repository. Signing uses a local key; keyless Fulcio/Rekor is not used; there is no Rekor transparency. Local key path:

1. Install cosign. The private key stays outside the repository.
2. `cosign generate-key-pair` output stays outside the repository, for example `/path/outside/repo/cosign.key` and `/path/outside/repo/cosign.pub`. The password is given via `COSIGN_PASSWORD`; it is not written to a file.
3. `make sign-local DIST=dist-snapshot COSIGN_KEY=/path/outside/repo/cosign.key`
4. The signature is produced with the local key. Because `--tlog-upload=false`, it is not written to Rekor. Verification needs the public-key path outside the repository. For the local tree, bind COMMIT to the short HEAD:

```
scripts/verify-release.sh dist-snapshot "$(git rev-parse --short HEAD)" /path/outside/repo/cosign.pub
```

Verification uses `--insecure-ignore-tlog`; the signature is not looked up in a public log. A wrong key, a missing `.sig`, or another commit fails verification.

## SLSA provenance

`provenance.json` is in-toto Statement v1 and SLSA provenance v1. The subject is the archive SHA-256; `gitCommit` is the source commit. Builder id currently documented: `https://pqtrail.dev/local-builder/local-snapshot`. This is a local record, not hosted SLSA Build Level 3. `make snapshot-local` writes this file into `dist-snapshot/`. `make release-snapshot` does not write it into `dist/`.

## Own CBOM

```
make build
bin/pqtrail keygen --keys /tmp/pqtrail-own-keys
PQTRAIL_KEYS=/tmp/pqtrail-own-keys PQTRAIL_LOG=/tmp/pqtrail-own-log make own-cbom
```

Record: `demo/own-cbom-2026-12-19/`. Schema: CycloneDX 1.7. The JS/TS scanner does not see Go sources. The own CBOM is based on the JS/TS scanner; it is not a Go inventory. The frozen external measurement stays precision 0.933, recall 0.833.

If provenance or the CBOM is missing, do not call the release verifiable.
