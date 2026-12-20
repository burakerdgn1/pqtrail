#!/bin/bash
# Offline verification of checksums, provenance and optional cosign signatures.
set -euo pipefail

if [ "$#" -lt 2 ]; then
  echo "usage: scripts/verify-release.sh DIST_DIR COMMIT [COSIGN_PUB]" >&2
  exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd)
dist=$1
commit=$2
pub=${3:-}

GOTOOLCHAIN=local GOFLAGS=-mod=readonly go run -C "$root" ./cmd/releaseartifact \
  verify-checksums "$dist" "$dist/checksums.txt"
GOTOOLCHAIN=local GOFLAGS=-mod=readonly go run -C "$root" ./cmd/releaseartifact \
  verify-provenance "$dist/provenance.json" "$commit" "$dist"

if [ -n "$pub" ]; then
  if ! command -v cosign >/dev/null; then
    echo "missing tool: cosign (see docs/notes/insan-gerekli.md)" >&2
    exit 1
  fi
  shopt -s nullglob
  for f in "$dist"/*.tar.gz "$dist"/checksums.txt "$dist"/provenance.json; do
    [ -f "$f" ] || continue
    if [ ! -f "$f.sig" ]; then
      echo "verify-release: missing signature $f.sig" >&2
      exit 1
    fi
    # Local-key signatures are not uploaded to Rekor.
    cosign verify-blob --key "$pub" --signature "$f.sig" --insecure-ignore-tlog "$f"
  done
else
  echo "verify-release: checksums and provenance OK; no cosign public key given, signature not checked"
  echo "verify-release: unsigned artifacts are not a release"
fi
