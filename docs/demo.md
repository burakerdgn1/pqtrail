# Demo scenario

One narrative. Commands run from the repository root after `make build`. `make demo` runs sections 1 and 3 in a fresh temporary directory and checks that a tampered bundle fails verify.

## 1. Scan

```
bin/pqtrail keygen --keys /tmp/pqtrail-demo-keys
bin/pqtrail scan corpus/migrate-app --profile de-finance@2026-12 \
  --log /tmp/pqtrail-demo-log --out /tmp/pqtrail-demo-out --keys /tmp/pqtrail-demo-keys
```

Expected scan outputs: `cbom.json`, `evaluation.json`, `bundle.json`. MD5 and RSA uses are visible. Scanner limit: frozen external precision 0.933, recall 0.833.

## 2. Signing and log

The scan bundle is hybrid-signed and written to the local log. A witness is optional; if the witness is not independently operated, time is self-declared.

## 3. Verification

```
bin/pqtrail verify /tmp/pqtrail-demo-out/bundle.json --log /tmp/pqtrail-demo-log \
  --keys /tmp/pqtrail-demo-keys --reevaluate
```

One flipped byte makes `verify` fail.

## 4. Optional F4 / F6

- F4 acceptance pack: `demo/f4-uctan-uca-2026-12-18/`, WASM page `demo/wasm-verify/`.
- F6 sample app: approved patch on `corpus/migrate-app` and `pqtrail rescan`. If the hybrid TLS endpoint lacks `X25519MLKEM768`, the finding stays open; do not write "quantum safe".

## 5. Release artifact

v0.8.0 signed artifacts are on the public GitHub release. GitHub source is public. Local snapshot:

```
make snapshot-local
scripts/verify-release.sh dist-snapshot "$(git rev-parse --short HEAD)"
```

v0.8.0 is already signed on the public release. The local snapshot from `make snapshot-local` remains unsigned and is not a release. Own CBOM: `demo/own-cbom-2026-12-19/`. The own CBOM is based on the JS/TS scanner; it is not a Go inventory. Schema CycloneDX 1.7.

Recorded run: `demo/f8-senaryo-2026-12-19/`. If a video is recorded, the same steps apply; this repository does not upload video.

Early development; not for production. The F7 discussion is open; the CBOMkit maintainer asked to retarget PR 467 to `2.x` and that rebase is done; there is no sonar-cryptography maintainer reply; there is no benchmark write-up; F7 is not closed.
