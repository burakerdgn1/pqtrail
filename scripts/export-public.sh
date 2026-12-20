#!/bin/bash
# Export a clean public tree from the tracked files of this repository.
# Does not create a git remote, does not push, and does not copy history.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/export-public.sh DEST" >&2
  exit 2
fi

src=$(pwd)
dest=$1
if [ -e "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null || true)" ]; then
  echo "export-public: destination is not empty: $dest" >&2
  exit 1
fi

src_abs=$(cd "$src" && pwd)
mkdir -p "$dest"
dest_abs=$(cd "$dest" && pwd)
case "$dest_abs" in
  "$src_abs"|"$src_abs"/*)
    echo "export-public: destination must be outside the source tree" >&2
    exit 1
    ;;
esac

exclude() {
  local p=$1
  case "$p" in
    _to_delete|_to_delete/*) return 0 ;;
    docs/notes/defter.md) return 0 ;;
    docs/notes/ilerleme|docs/notes/ilerleme/*) return 0 ;;
    docs/notes/review-*) return 0 ;;
    pqtrail-keys|pqtrail-keys/*|keys|keys/*) return 0 ;;
    *.key|*.priv) return 0 ;;
  esac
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

echo "export-public: copied $copied files to $dest_abs"
bash "$src_abs/scripts/check-public.sh" "$dest_abs"
