#!/bin/bash
# Checks the installed scanners/jsts/node_modules/typescript against
# scanners/jsts/package-lock.json: takes the tarball that the lockfile names
# from the npm cache (npm pack --offline, no network), compares its SHA-512
# with the lockfile's integrity value and the unpacked files with the
# installed ones. Fails when the cache lacks the tarball; then run
# `npm ci --ignore-scripts --prefix scanners/jsts` first.
# PQTRAIL_JSTS_DIR replaces scanners/jsts (for the tests).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
jsts=${PQTRAIL_JSTS_DIR:-"$root/scanners/jsts"}
die() {
  echo "verify-typescript: $*" >&2
  exit 1
}

read -r resolved integrity < <(node -e '
  const lock = require(process.argv[1]);
  const p = (lock.packages || {})["node_modules/typescript"];
  if (!p || !p.resolved || !p.integrity) process.exit(1);
  console.log(p.resolved + " " + p.integrity);
' "$jsts/package-lock.json") || die "no resolved URL and integrity for typescript in package-lock.json"
case $resolved in
  https://registry.npmjs.org/typescript/-/typescript-*.tgz) ;;
  *) die "typescript resolves to $resolved, not to registry.npmjs.org" ;;
esac
case $integrity in
  sha512-*) ;;
  *) die "typescript integrity is not sha512: $integrity" ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/pqtrail-verify-typescript.XXXXXX")
(cd "$work" && npm pack "$resolved" --offline --ignore-scripts --silent --pack-destination "$work" >/dev/null 2>&1) ||
  die "the npm cache has no $resolved (npm ci --ignore-scripts --prefix scanners/jsts)"
tgz=$(find "$work" -maxdepth 1 -name 'typescript-*.tgz')
[ -n "$tgz" ] || die "npm pack wrote no tarball"
have="sha512-$(node -e '
  const h = require("crypto").createHash("sha512");
  h.update(require("fs").readFileSync(process.argv[1]));
  console.log(h.digest("base64"));
' "$tgz")"
[ "$have" = "$integrity" ] || die "tarball SHA-512 $have, package-lock.json has $integrity"

mkdir "$work/unpacked"
tar -xzf "$tgz" -C "$work/unpacked"
diff -r "$work/unpacked/package" "$jsts/node_modules/typescript" >/dev/null ||
  die "$jsts/node_modules/typescript differs from the tarball that package-lock.json names"
echo "verify-typescript: OK ($resolved, $integrity)"
