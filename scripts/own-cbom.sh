#!/bin/bash
# Scan a copy of this repository and write pqtrail's own CycloneDX CBOM.
# The copy keeps policy and scanner outside the scan target (threat model S1).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
out=${1:-"$root/dist-snapshot/own-cbom"}
keys=${PQTRAIL_KEYS:-}
log=${PQTRAIL_LOG:-}

if [ ! -x "$root/bin/pqtrail" ]; then
  echo "own-cbom: run make build first" >&2
  exit 1
fi
if [ -z "$keys" ] || [ -z "$log" ]; then
  echo "usage: PQTRAIL_KEYS=DIR PQTRAIL_LOG=DIR scripts/own-cbom.sh [OUT]" >&2
  exit 2
fi
if [ ! -f "$root/scanners/jsts/dist/cli.js" ]; then
  echo "own-cbom: run make build-scanner first" >&2
  exit 1
fi

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/pqtrail" "$out" "$log"
tar -C "$root" \
  --exclude .git \
  --exclude node_modules \
  --exclude _to_delete \
  --exclude pqtrail-keys \
  --exclude bin \
  --exclude dist-snapshot \
  --exclude dist \
  --exclude scanners/jsts/dist \
  -cf - . | tar -C "$stage/pqtrail" -xf -

PQTRAIL_POLICY_ROOT="$root/policy" PQTRAIL_SCANNER_JSTS="$root/scanners/jsts/dist/cli.js" \
  "$root/bin/pqtrail" scan "$stage/pqtrail" --profile de-finance@2026-12 \
  --log "$log" --out "$out" --keys "$keys" --date 2026-12-19 \
  --policy-root "$root/policy"

echo "own-cbom: wrote $out/cbom.json"
