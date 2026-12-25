#!/bin/bash
# Offline verification of checksums, provenance and optional cosign signatures.
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 4 ]; then
  echo "usage: scripts/verify-release.sh DIST_DIR COMMIT [COSIGN_PUB [EXPECTED_COSIGN_SHA256]]" >&2
  exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd)
# go run -C and cosign start in different directories; both need the same path.
dist=$(cd "$1" && pwd)
commit=$2
pub=${3:-}
expected=${4:-}

# The public key travels with the files it signs. A digest obtained elsewhere
# is what ties it to the publisher, so it is checked before anything else.
# An empty value, such as an unset variable, is an error and not "no check".
if [ "$#" -eq 4 ]; then
  if [ -z "$pub" ]; then
    echo "verify-release: EXPECTED_COSIGN_SHA256 needs COSIGN_PUB" >&2
    exit 2
  fi
  expected=$(printf '%s' "$expected" | tr 'A-F' 'a-f')
  if ! [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    echo "verify-release: EXPECTED_COSIGN_SHA256 must be 64 hex digits" >&2
    exit 2
  fi
  if command -v sha256sum >/dev/null; then
    actual=$(sha256sum < "$pub")
  else
    actual=$(shasum -a 256 < "$pub")
  fi
  actual=${actual%% *}
  if [ "$actual" != "$expected" ]; then
    echo "verify-release: SHA-256 of $pub is $actual; it does not match the expected $expected" >&2
    exit 1
  fi
fi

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
