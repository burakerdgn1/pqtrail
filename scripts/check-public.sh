#!/bin/bash
# Scan a public tree for old project names, _to_delete, personal paths and key files.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/check-public.sh DIR" >&2
  exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd)
dir=$1
if [ ! -d "$dir" ]; then
  echo "check-public: not a directory: $dir" >&2
  exit 1
fi

if [ -e "$dir/_to_delete" ]; then
  echo "check-public: _to_delete is present" >&2
  exit 1
fi

GOTOOLCHAIN=local GOFLAGS=-mod=readonly go run -C "$root" ./cmd/releasecheck "$dir"
