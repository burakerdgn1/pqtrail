#!/bin/bash
# Local multi-platform snapshot. This is not a GoReleaser release and is unsigned.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
out=${1:-"$root/dist-snapshot"}
mkdir -p "$out"

commit=$(git rev-parse --short HEAD)
version=${PQTRAIL_VERSION:-0.8.0-dev}
ldflags="-s -w -X main.version=${version} -X main.commit=${commit}"

build_one() {
  local goos=$1 goarch=$2
  local name="pqtrail_${goos}_${goarch}"
  local stage
  stage=$(mktemp -d)
  CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch GOTOOLCHAIN=local GOFLAGS=-mod=readonly \
    go build -trimpath -ldflags "$ldflags" -o "$stage/pqtrail" ./cmd/pqtrail
  tar -C "$stage" -czf "$out/${name}.tar.gz" pqtrail
  rm -rf "$stage"
}

build_one linux amd64
build_one linux arm64
build_one darwin amd64
build_one darwin arm64

GOTOOLCHAIN=local GOFLAGS=-mod=readonly go run ./cmd/releaseartifact checksums "$out" \
  pqtrail_linux_amd64.tar.gz pqtrail_linux_arm64.tar.gz \
  pqtrail_darwin_amd64.tar.gz pqtrail_darwin_arm64.tar.gz

GOTOOLCHAIN=local GOFLAGS=-mod=readonly go run ./cmd/releaseartifact provenance \
  "$out/provenance.json" "$commit" local-snapshot \
  "$out/pqtrail_linux_amd64.tar.gz" "$out/pqtrail_linux_arm64.tar.gz" \
  "$out/pqtrail_darwin_amd64.tar.gz" "$out/pqtrail_darwin_arm64.tar.gz"

echo "snapshot-local: wrote unsigned archives to $out"
echo "snapshot-local: this is not a signed release"
