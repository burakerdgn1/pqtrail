#!/bin/bash
# Sign release archives with a local cosign key. Does not download cosign.
# Private keys stay outside the repository.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: scripts/sign-local.sh DIST_DIR COSIGN_KEY" >&2
  exit 2
fi

dist=$1
key=$2
if [ ! -d "$dist" ]; then
  echo "sign-local: not a directory: $dist" >&2
  exit 1
fi
if [ ! -f "$key" ]; then
  echo "sign-local: key file missing" >&2
  exit 1
fi
root=$(cd "$(dirname "$0")/.." && pwd)
key_abs=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$key")
case "$key_abs" in
  "$root"|"$root"/*)
    echo "sign-local: refuse a key path inside the repository working tree" >&2
    exit 1
    ;;
esac

if ! command -v cosign >/dev/null; then
  echo "missing tool: cosign (see docs/notes/insan-gerekli.md)" >&2
  exit 1
fi
if [ -z "${COSIGN_PASSWORD:-}" ]; then
  echo "sign-local: set COSIGN_PASSWORD for the local key" >&2
  exit 1
fi

shopt -s nullglob
files=("$dist"/*.tar.gz "$dist"/checksums.txt "$dist"/provenance.json)
if [ "${#files[@]}" -eq 0 ]; then
  echo "sign-local: no archives in $dist" >&2
  exit 1
fi

for f in "${files[@]}"; do
  [ -f "$f" ] || continue
  # Local key: do not upload to the public Rekor log.
  cosign sign-blob --yes --tlog-upload=false --key "$key" --output-signature "$f.sig" "$f"
done

echo "sign-local: signed files in $dist"
