# Release

GitHub source is public. v0.8.0 signed artifacts are on the public release: archives, `.sig` files, `checksums.txt`, `provenance.json`, `cbom.json`, and `cosign.pub`. The signed GitHub release, provenance, and own CBOM stand together on the release page. If any is missing, do not call the release verifiable.

GoReleaser 2.20.6 and cosign v2.6.6 came from official GitHub releases; the SLSA verifier was not downloaded. Provenance is a local record; it is not SLSA Build L3. Signing uses a local cosign key with `--tlog-upload=false`. Verification uses `--insecure-ignore-tlog`. There is no Rekor transparency. The own CBOM is based on the JS/TS scanner; it is not a Go inventory. The frozen external measurement stays precision 0.933, recall 0.833. The F7 discussion is open; the CBOMkit maintainer asked to retarget PR 467 to `2.x` and that rebase is done; there is no sonar-cryptography maintainer reply; there is no benchmark write-up; F7 is not closed. Early development; not for production.

## Binary

`pqtrail version` prints the version and commit. `make build` embeds them from `git rev-parse --short HEAD`.

## GoReleaser

Configuration: `.goreleaser.yaml`. Platforms: `linux`/`darwin`, `amd64`/`arm64`. `CGO_ENABLED=0`. This repository's GoReleaser config has `release.disable: true`. Publishing is a separate step outside this Makefile.

```
make release-snapshot
```

If goreleaser is missing, the target fails with `missing tool: goreleaser`; it does not skip. `make release-snapshot` runs `goreleaser release --snapshot --clean --skip=publish` and writes unsigned archives and `checksums.txt` to `dist/`. It does not write `provenance.json`. The `dist/` snapshot is unsigned and is not a signed release.

Local snapshot when GoReleaser is absent:

```
make snapshot-local
```

`make snapshot-local` writes `dist-snapshot/`: four unsigned archives, `checksums.txt`, and `provenance.json`. The local snapshot from `make snapshot-local` is unsigned and is not a release.

## Checksums

Each archive SHA-256 is in `checksums.txt`. Changing one byte fails verification.

Usage: `scripts/verify-release.sh DIST_DIR COMMIT [COSIGN_PUB]`. The third argument is a public-key file path. For a local tree, COMMIT is `git rev-parse --short HEAD`. Do not use a fixed old commit hash. Checksum and provenance verification of the local snapshot uses `dist-snapshot` and the short HEAD:

```
scripts/verify-release.sh dist-snapshot "$(git rev-parse --short HEAD)"
```

## cosign, local key

The signing identity is a local key. The private key stays outside the repository. Signing uses a local key; keyless Fulcio/Rekor is not used; there is no Rekor transparency. Local key path:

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
