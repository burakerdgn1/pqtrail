# Demo video script

This is a recording script. The repository does not upload video. Record from the repository root after `make build`. Do not show private keys, `pqtrail-keys/`, or `~/.pqtrail-security/`.

Early development; not for production. Frozen external JS/TS measurement: precision 0.933, recall 0.833. The own CBOM is a JS/TS scan, not a Go inventory.

## Shot list

1. Title card: pqtrail, public source `github.com/burakerdgn1/pqtrail`, v0.8.0 signed release.
2. `bin/pqtrail version`
3. Run `make demo`, or scan `corpus/migrate-app` with profile `de-finance@2026-12` as in `docs/demo.md`.
4. Show `cbom.json` and the Markdown report. Point at one MD5 or RSA finding and its source citation.
5. `pqtrail verify --reevaluate` succeeds.
6. Flip one byte in the bundle. `verify` fails.
7. Optional: open the UI `/verify` page if the local server is running. The seal lights only when all seven checks pass.
8. Release check: download the v0.8.0 archives, `.sig` files, `checksums.txt`, `provenance.json`, `cbom.json`, and `cosign.pub`. Run `scripts/verify-release.sh` with the commit from `provenance.json`.
9. Close on limits: no Go inventory, local cosign key, no Rekor, provenance is a local record, F7 is not closed.

## Commands

Use the commands in `docs/demo.md`. Keep demo keys and logs under `/tmp`. After recording, do not commit those directories.

## What not to say

- Do not call the frozen measurement a pass of the 0.95 / 0.90 target.
- Do not call the unsigned snapshot a release.
- Do not say BSI reviewed the CBOMkit policy.
- Do not say the hybrid TLS group was observed if the demo endpoint does not negotiate `X25519MLKEM768`.
