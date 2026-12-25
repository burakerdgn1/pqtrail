#!/bin/bash
# Export a clean public tree from the tracked files of this repository.
# Does not create a git remote, does not push, and does not copy history.
#
#   scripts/export-public.sh DEST          DEST must be empty or missing
#   scripts/export-public.sh --sync DEST   DEST is a clean git work tree; its
#       tracked files become the export. A tracked file that the export does not
#       have is moved to _to_delete/public-sync-<time>/ of this repository, not
#       deleted (PUBLIC_SYNC_MOVED_TO names another directory). Nothing is
#       committed in DEST.
set -euo pipefail

usage() {
  echo "usage: scripts/export-public.sh [--sync] DEST" >&2
  exit 2
}

sync=0
if [ "${1:-}" = "--sync" ]; then
  sync=1
  shift
fi
[ "$#" -eq 1 ] || usage

src=$(pwd)
dest=$1
src_abs=$(cd "$src" && pwd)

inside() {
  case "$1" in
    "$src_abs"|"$src_abs"/*) return 0 ;;
  esac
  return 1
}

if [ "$sync" -eq 1 ]; then
  if [ ! -d "$dest/.git" ]; then
    echo "export-public: --sync needs a git work tree: $dest" >&2
    exit 1
  fi
  dest_abs=$(cd "$dest" && pwd)
  if inside "$dest_abs"; then
    echo "export-public: destination must be outside the source tree" >&2
    exit 1
  fi
  if [ -n "$(git -C "$dest_abs" status --porcelain)" ]; then
    echo "export-public: --sync needs a clean work tree: $dest_abs" >&2
    exit 1
  fi
  stage=$(mktemp -d)
  trap 'rm -rf "$stage"' EXIT
  bash "$src_abs/scripts/export-public.sh" "$stage/tree"
  moved_to=${PUBLIC_SYNC_MOVED_TO:-"$src_abs/_to_delete/public-sync-$(date -u +%Y%m%dT%H%M%SZ)"}
  case "$(mkdir -p "$moved_to" && cd "$moved_to" && pwd)" in
    "$dest_abs"|"$dest_abs"/*)
      echo "export-public: PUBLIC_SYNC_MOVED_TO must be outside the destination" >&2
      exit 1
      ;;
  esac
  moved=0
  while IFS= read -r -d '' path; do
    if [ ! -e "$stage/tree/$path" ]; then
      mkdir -p "$moved_to/$(dirname "$path")"
      mv "$dest_abs/$path" "$moved_to/$path"
      moved=$((moved + 1))
    fi
  done < <(git -C "$dest_abs" ls-files -z)
  (cd "$stage/tree" && find . -type f -print0) | while IFS= read -r -d '' path; do
    path=${path#./}
    mkdir -p "$dest_abs/$(dirname "$path")"
    cp -p "$stage/tree/$path" "$dest_abs/$path"
  done
  echo "export-public: synced $dest_abs; $moved tracked files the export does not have were moved to ${moved_to#"$src_abs"/}"
  bash "$src_abs/scripts/check-public.sh" "$dest_abs"
  exit 0
fi

if [ -e "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null || true)" ]; then
  echo "export-public: destination is not empty: $dest" >&2
  exit 1
fi
mkdir -p "$dest"
dest_abs=$(cd "$dest" && pwd)
if inside "$dest_abs"; then
  echo "export-public: destination must be outside the source tree" >&2
  exit 1
fi

# Paths that stay internal: the work log, reviews and audits with open findings,
# unpublished measurement drafts, and notes that name files, lines or packages of
# the held-out corpus (R8).
excluded=(
  '_to_delete' '_to_delete/*'
  'docs/notes/defter.md'
  'docs/notes/ilerleme' 'docs/notes/ilerleme/*'
  'docs/notes/review-*'
  'docs/notes/denetim-*'
  'docs/notes/olcum-benchmark-*'
  'docs/notes/olcum-cdxgen-*'
  'docs/notes/olcum-insan-gerekli-*'
  'docs/notes/olcum-korpus-rw-manifest.md'
  'docs/notes/olcum-korpus-rw-ilk-*'
  'pqtrail-keys' 'pqtrail-keys/*' 'keys' 'keys/*'
  '*.key' '*.priv'
)

exclude() {
  local p=$1 pattern
  for pattern in "${excluded[@]}"; do
    # shellcheck disable=SC2053 # the pattern is a glob on purpose
    if [[ $p == $pattern ]]; then
      return 0
    fi
  done
  return 1
}

copied=0
while IFS= read -r -d '' path; do
  if exclude "$path"; then
    continue
  fi
  mkdir -p "$dest_abs/$(dirname "$path")"
  cp -p "$src_abs/$path" "$dest_abs/$path"
  copied=$((copied + 1))
done < <(git -C "$src_abs" ls-files -z)

if [ "$copied" -eq 0 ]; then
  echo "export-public: no files copied" >&2
  exit 1
fi

# The downloads record keeps every download (R2), also the packages of the
# held-out corpus. Its public copy leaves that one section out.
corpus_section='## 24.12.2026 — Gerçek dünya JS/TS korpusu'
downloads="$dest_abs/docs/notes/indirmeler.md"
if [ -f "$downloads" ]; then
  if ! grep -qxF -- "$corpus_section (A2 B1-b)" "$downloads"; then
    echo "export-public: the corpus section of docs/notes/indirmeler.md was not found" >&2
    exit 1
  fi
  awk -v head="$corpus_section" '
    index($0, head) == 1 { print $0; print ""; print "Bu bölüm public kopyada yoktur: held-out korpusun paket listesini taşır (R8)."; print ""; skip = 1; next }
    skip && /^## / { skip = 0 }
    !skip { print }
  ' "$downloads" > "$downloads.tmp"
  touch -r "$downloads" "$downloads.tmp"
  mv "$downloads.tmp" "$downloads"
fi

# The local directory of the held-out corpus is named in a few notes and in
# AGENTS.md; the public copy says what it is instead. The name is split so that
# this script, which is exported too, does not carry it.
rw_dir="pqtrail-corpus-""rw"
while IFS= read -r -d '' file; do
  sed -e "s#\`~/Code/$rw_dir/\`#the held-out corpus repository#g" \
      -e "s#\`~/Code/$rw_dir\`#the held-out corpus repository#g" \
      -e "s#~/Code/$rw_dir/#the held-out corpus repository#g" \
      -e "s#~/Code/$rw_dir#the held-out corpus repository#g" "$file" > "$file.tmp"
  touch -r "$file" "$file.tmp"
  mv "$file.tmp" "$file"
done < <(grep -rlF --null -- "$rw_dir" "$dest_abs" || true)

# Every exclusion is checked on the result, not only on the way in.
left=0
while IFS= read -r -d '' path; do
  path=${path#"$dest_abs"/}
  if exclude "$path"; then
    echo "export-public: excluded path in the export: $path" >&2
    left=1
  fi
done < <(find "$dest_abs" -print0)
if grep -rqF -- "$rw_dir" "$dest_abs"; then
  echo "export-public: the export still names the held-out corpus directory" >&2
  left=1
fi
if [ -f "$downloads" ] && grep -qF -- 'korpusta:' "$downloads"; then
  echo "export-public: docs/notes/indirmeler.md still lists corpus packages" >&2
  left=1
fi
[ "$left" -eq 0 ] || exit 1

# The export says what it is. The tests of this script, run in the public
# copy, find the internal notes missing there by design and check the copy
# itself instead.
printf '%s\n' \
  'This tree was written by scripts/export-public.sh from the development' \
  'repository. Internal notes listed in that script are left out.' >"$dest_abs/.public-export"

echo "export-public: copied $copied files to $dest_abs"
bash "$src_abs/scripts/check-public.sh" "$dest_abs"
