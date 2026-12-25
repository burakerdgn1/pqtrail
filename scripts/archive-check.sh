#!/bin/bash
# Builds the local snapshot archives, unpacks the one for this machine outside
# the repository and runs keygen, scan and verify --reevaluate from it, as a
# user with only Node would: clean environment, working directory outside the
# repository, and on macOS a sandbox that denies every network connection.
# Then it checks what the archives contain, verifies checksums and provenance,
# and, when goreleaser is installed, compares the file lists with a GoReleaser
# snapshot. Not part of `make check`: it builds eight binaries.
#
# Expects a built scanner (make build-scanner) and scanners/jsts/node_modules
# (npm ci --ignore-scripts). Leaves its work directory behind on failure.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/pqtrail-archive-check.XXXXXX")
work=$(cd "$work" && pwd -P)
case "$work/" in
  "$root"/*) echo "archive-check: work directory $work is inside the repository" >&2; exit 1 ;;
esac
dist=$work/dist
unpack=$work/unpack
run=$work/run
mkdir -p "$dist" "$unpack" "$run" "$run/tmp"

fail() {
  echo "archive-check: FAILED: $*" >&2
  echo "archive-check: work directory kept: $work" >&2
  exit 1
}

# 1. Archives.
bash "$root/scripts/snapshot-local.sh" "$dist" >"$work/snapshot.log" 2>&1 ||
  { tail -20 "$work/snapshot.log" >&2; fail "scripts/snapshot-local.sh"; }

goos=$(go env GOOS)
goarch=$(go env GOARCH)
archive=$dist/pqtrail_${goos}_${goarch}.tar.gz
[ -f "$archive" ] || fail "no archive for this machine: $archive"
commit=$(git -C "$root" rev-parse --short HEAD)

# 2. Unpack outside the repository.
tar -xzf "$archive" -C "$unpack"
bin=$unpack/pqtrail
[ -x "$bin" ] || fail "no executable pqtrail at the top of $(basename "$archive")"

# 3. Run it with a clean environment, without network.
clean_env=(env -i "PATH=$PATH" "HOME=$HOME" "LANG=${LANG:-C}" "TMPDIR=$run/tmp")
sandbox=()
if [ "$(uname -s)" = Darwin ]; then
  command -v sandbox-exec >/dev/null || fail "sandbox-exec missing on macOS"
  sandbox=(sandbox-exec -p '(version 1)(allow default)(deny network*)')
else
  echo "archive-check: no sandbox-exec here; the run is not cut off from the network"
fi

step() {
  local name=$1
  shift
  echo "archive-check: $name"
  if ! (cd "$run" && "${clean_env[@]}" "${sandbox[@]}" "$@") >"$work/$name.out" 2>&1; then
    tail -20 "$work/$name.out" >&2
    fail "$name exited non-zero"
  fi
}

expect() {
  local name=$1 text=$2
  grep -qF -- "$text" "$work/$name.out" || { tail -20 "$work/$name.out" >&2; fail "$name: output lacks '$text'"; }
}

step version "$bin" version
expect version "$commit"

step keygen "$bin" keygen --keys K
expect keygen "keys written to K"

step scan "$bin" scan "$root/corpus/migrate-app" --profile de-finance@2027-01 --log L --out O --keys K
expect scan "scanned migrate-app"
grep -Eq '^  crypto assets: [1-9][0-9]*$' "$work/scan.out" || fail "scan: no 'crypto assets: N' line with N > 0"

# The CBOM must come from the JS/TS scanner: its tool entry, and assets found in .js files.
PYTHONDONTWRITEBYTECODE=1 python3 -I - "$run/O/cbom.json" <<'EOF' || fail "scan: the CBOM does not show JS/TS scanner results"
import json, sys
bom = json.load(open(sys.argv[1], encoding="utf-8"))
tools = [c.get("name") for c in bom.get("metadata", {}).get("tools", {}).get("components", [])]
if "pqtrail-scanner-jsts" not in tools:
    sys.exit(f"tools are {tools}, not pqtrail-scanner-jsts")
js = [c for c in bom.get("components", []) if c.get("type") == "cryptographic-asset"
      and any(o.get("location", "").endswith(".js") for o in c.get("evidence", {}).get("occurrences", []))]
if not js:
    sys.exit("no cryptographic asset with an occurrence in a .js file")
print(f"archive-check: CBOM has {len(js)} assets found by pqtrail-scanner-jsts")
EOF

step verify "$bin" verify O/bundle.json --log L --keys K --reevaluate
for line in "OK signatures:" "OK log:" "OK reevaluate:" "OK report:"; do
  expect verify "$line"
done

# 4. Contents. Every archive holds the same files; only the binary differs.
for f in "$dist"/pqtrail_*.tar.gz; do
  tar -tzf "$f" | grep -v '/$' | LC_ALL=C sort >"$f.list"
done
for f in "$dist"/pqtrail_*.tar.gz.list; do
  cmp -s "$f" "$archive.list" || fail "$(basename "${f%.list}") holds other files than $(basename "$archive")"
done
for want in pqtrail README.md LICENSE THIRD_PARTY_LICENSES SECURITY.md \
  policy/profiles/de-finance@2027-01/profile.json \
  scanners/jsts/package.json scanners/jsts/dist/cli.js \
  scanners/jsts/node_modules/typescript/package.json \
  scanners/jsts/node_modules/typescript/lib/typescript.js \
  scanners/jsts/node_modules/typescript/LICENSE.txt \
  scanners/jsts/node_modules/typescript/ThirdPartyNoticeText.txt; do
  grep -qxF -- "$want" "$archive.list" || fail "archive lacks $want"
done
if grep -E '^scanners/jsts/node_modules/' "$archive.list" | grep -vqE '^scanners/jsts/node_modules/typescript/'; then
  fail "archive holds node_modules other than typescript"
fi
if grep -qE '^scanners/jsts/(src|test)/|(^|/)\.DS_Store$|(^|/)\._' "$archive.list"; then
  fail "archive holds scanner sources, tests or macOS metadata"
fi
grep -q '"type": "module"' "$unpack/scanners/jsts/package.json" || fail "scanners/jsts/package.json lacks \"type\": \"module\""
# Every Go module in the binary has its section in THIRD_PARTY_LICENSES.
go version -m "$unpack/pqtrail" | awk '$1 == "dep" { print $2 " " $3 }' >"$work/deps"
[ -s "$work/deps" ] || fail "no module list in the binary"
while read -r mod ver; do
  grep -qxF -- "$mod $ver" "$unpack/THIRD_PARTY_LICENSES" || fail "THIRD_PARTY_LICENSES has no section for $mod $ver"
done <"$work/deps"
echo "archive-check: THIRD_PARTY_LICENSES covers the $(wc -l <"$work/deps" | tr -d ' ') modules in the binary"
echo "archive-check: $(wc -l <"$archive.list" | tr -d ' ') files in each archive"

# 5. Checksums and provenance (no cosign).
bash "$root/scripts/verify-release.sh" "$dist" "$commit" >"$work/verify-release.out" 2>&1 ||
  { tail -20 "$work/verify-release.out" >&2; fail "scripts/verify-release.sh"; }

# 6. The same file set from GoReleaser, when it is installed.
if command -v goreleaser >/dev/null; then
  grdist=$work/goreleaser-dist
  cp "$root/.goreleaser.yaml" "$work/goreleaser.yaml"
  printf '\ndist: %s\n' "$grdist" >>"$work/goreleaser.yaml"
  (cd "$root" && goreleaser release --snapshot --clean --skip=publish --config "$work/goreleaser.yaml") \
    >"$work/goreleaser.out" 2>&1 || { tail -20 "$work/goreleaser.out" >&2; fail "goreleaser snapshot"; }
  for f in "$dist"/pqtrail_*.tar.gz; do
    g=$grdist/$(basename "$f")
    [ -f "$g" ] || fail "goreleaser wrote no $(basename "$f")"
    tar -tzf "$g" | grep -v '/$' | LC_ALL=C sort >"$g.list"
    diff "$f.list" "$g.list" >"$work/diff.out" || { head -20 "$work/diff.out" >&2; fail "$(basename "$f"): snapshot-local and goreleaser differ"; }
  done
  echo "archive-check: goreleaser archives hold the same files"
else
  echo "archive-check: goreleaser not installed; file lists not compared with a GoReleaser snapshot"
fi

for f in "$dist"/pqtrail_*.tar.gz; do
  echo "archive-check: $(basename "$f") $(wc -c <"$f" | tr -d ' ') bytes"
done
echo "archive-check: OK (node $(node --version), $goos/$goarch)"
rm -rf "$work"
