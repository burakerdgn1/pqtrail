#!/bin/bash
# Local multi-platform snapshot. This is not a GoReleaser release and is unsigned.
#
# Each archive holds the pqtrail binary and the files listed under
# archives.files in .goreleaser.yaml, read from there so that both produce the
# same file set: README.md, LICENSE, THIRD_PARTY_LICENSES, SECURITY.md,
# policy/, the built JS/TS scanner and its runtime dependency typescript, which
# scripts/verify-typescript.sh checks against package-lock.json first. Running
# a scan from the unpacked archive then needs only Node. scripts/archive-check.sh tries that.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
out=${1:-"$root/dist-snapshot"}
mkdir -p "$out"

commit=$(git rev-parse --short HEAD)
version=${PQTRAIL_VERSION:-0.9.0-rc1}
ldflags="-s -w -X main.version=${version} -X main.commit=${commit}"

die() {
  echo "snapshot-local: $*" >&2
  exit 1
}

# The scanner must be built, and typescript installed at the pinned version.
jsts=scanners/jsts
[ -f "$jsts/dist/cli.js" ] || die "$jsts/dist/cli.js missing (make build-scanner)"
want_ts=$(sed -n 's/^ *"typescript": *"\([^"]*\)".*/\1/p' "$jsts/package.json")
[ -n "$want_ts" ] || die "no typescript dependency in $jsts/package.json"
[ -f "$jsts/node_modules/typescript/package.json" ] ||
  die "$jsts/node_modules/typescript missing (npm ci --ignore-scripts --prefix $jsts)"
have_ts=$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' "$jsts/node_modules/typescript/package.json" | head -1)
[ "$have_ts" = "$want_ts" ] || die "typescript ${have_ts:-of unknown version} installed, $jsts/package.json pins $want_ts"
bash scripts/verify-typescript.sh || die "the installed typescript is not the one package-lock.json names"

# archives.files of .goreleaser.yaml, one plain path or glob per line.
patterns=$(awk '
  /^archives:/ { in_a = 1; next }
  in_a && /^[^ #]/ { in_a = 0; in_f = 0 }
  in_a && /^ +files:/ { files++; in_f = 1; next }
  in_f && (/^ *#/ || /^ *$/) { next }
  in_f && /^ +- / { sub(/^ +- +/, ""); print; next }
  in_f { in_f = 0 }
  END { if (files != 1) exit 1 }
' .goreleaser.yaml) || die "need exactly one archives.files list in .goreleaser.yaml"
[ -n "$patterns" ] || die "archives.files in .goreleaser.yaml is empty"

plain_dir() {
  case $1 in
    "" | *[*?\[\]{}]*) die "unsupported pattern in .goreleaser.yaml archives.files: $2" ;;
  esac
  [ -d "$1" ] || die "no directory $1 for pattern $2"
  [ -z "$(find "$1" -type l)" ] || die "symbolic links under $1 (pattern $2)"
}

# Supported forms: FILE, DIR/*, DIR/*.EXT, DIR/**/*. As in GoReleaser 2.20,
# DIR/**/* matches the files in subdirectories of DIR but not those directly in
# DIR (scripts/archive-check.sh found this by comparing the two).
expand() {
  local p=$1 dir name
  case $p in
    *[\"\'\ :]*) die "unsupported pattern in .goreleaser.yaml archives.files: $p" ;;
    */\*\*/\*)
      dir=${p%/\*\*/\*}
      plain_dir "$dir" "$p"
      find "$dir" -mindepth 2 -type f
      ;;
    */\* | */\*.*)
      dir=${p%/*}
      name=${p##*/}
      case ${name#\*} in *[*?\[\]{}/]*) die "unsupported pattern in .goreleaser.yaml archives.files: $p" ;; esac
      plain_dir "$dir" "$p"
      find "$dir" -maxdepth 1 -type f -name "$name"
      ;;
    *[*?\[\]{}]*) die "unsupported pattern in .goreleaser.yaml archives.files: $p" ;;
    *) if [ -f "$p" ] && [ ! -L "$p" ]; then echo "$p"; fi ;;
  esac
}

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
list=$stage/files.txt
: >"$list"
while IFS= read -r p; do
  matched=$(expand "$p") || exit 1
  [ -n "$matched" ] || die "pattern $p in .goreleaser.yaml archives.files matches no file"
  printf '%s\n' "$matched" >>"$list"
done <<<"$patterns"
LC_ALL=C sort -u -o "$list" "$list"
grep -qx pqtrail "$list" && die "a file named pqtrail would replace the binary"

# Owner and macOS metadata stay out of the archives.
export COPYFILE_DISABLE=1
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
  tarflags=(--owner=0 --group=0 --numeric-owner)
else
  tarflags=(--uid 0 --gid 0 --uname root --gname root)
  if [ "$(uname -s)" = Darwin ]; then tarflags+=(--no-mac-metadata --no-xattrs); fi
fi

tree=$stage/tree
mkdir "$tree"
tar -C "$root" -cf - -T "$list" | tar -C "$tree" -xf -
{ echo pqtrail; cat "$list"; } >"$stage/archive.txt"

build_one() {
  local goos=$1 goarch=$2
  local name="pqtrail_${goos}_${goarch}"
  CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch GOTOOLCHAIN=local GOFLAGS=-mod=readonly \
    go build -trimpath -ldflags "$ldflags" -o "$tree/pqtrail" ./cmd/pqtrail
  tar "${tarflags[@]}" -C "$tree" -czf "$out/${name}.tar.gz" -T "$stage/archive.txt"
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

echo "snapshot-local: $(wc -l <"$stage/archive.txt" | tr -d ' ') files per archive (version $version, commit $commit)"
echo "snapshot-local: wrote unsigned archives to $out"
echo "snapshot-local: this is not a signed release"
