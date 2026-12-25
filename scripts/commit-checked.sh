#!/usr/bin/env bash
# Runs `make check` on the working tree and commits only if it is green.
#
#   scripts/commit-checked.sh -m MESSAGE
#       commits what is staged (also the way to finish `git merge --no-commit`)
#   scripts/commit-checked.sh -m MESSAGE PATH... [--next -m MESSAGE PATH...]...
#       several commits after one green run
#
# The run counts only for the tree it ran on. So the last commit must hold
# exactly the working tree: the script refuses if a change would be left out, if
# a file changes during the run, or if HEAD moves. Untracked files under
# _to_delete/ are the one exception. Nothing is stashed. The tree is compared
# before and after the run: a file that is changed and changed back while the
# check runs is not noticed, so leave the working directory alone.
#
# GOVULN_OFFLINE_OK=1 leaves out govulncheck, which needs the network, and marks
# every commit of the run with "[govulncheck skipped: offline]".
set -euo pipefail

usage() {
  echo "usage: scripts/commit-checked.sh -m MESSAGE [PATH...] [--next -m MESSAGE PATH...]..." >&2
  exit 2
}
refuse() {
  echo "commit-checked: refused: $*" >&2
  exit 1
}

# Flags inherited from the caller can turn a red run into exit code 0: -n runs
# nothing, -i ignores errors. GIT_* could point at another repository or index.
unset MAKEFLAGS MFLAGS GNUMAKEFLAGS MAKEFILES MAKEOVERRIDES MAKELEVEL
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
unset BASH_ENV ENV SHARDS

root=$(git rev-parse --show-toplevel)
cd "$root"

# Commit i has messages[i] and the paths from starts[i] up to starts[i+1].
messages=()
starts=()
paths=()
count=0
need_message=1
while [ $# -gt 0 ]; do
  case "$1" in
    -m)
      [ "$need_message" = 1 ] && [ $# -ge 2 ] && [ -n "$2" ] || usage
      messages[count]=$2
      starts[count]=${#paths[@]}
      count=$((count + 1))
      need_message=0
      shift 2
      ;;
    --next)
      [ "$need_message" = 0 ] || usage
      need_message=1
      shift
      ;;
    -*) usage ;;
    *)
      [ "$need_message" = 0 ] || usage
      paths[${#paths[@]}]=$1
      shift
      ;;
  esac
done
[ "$count" -gt 0 ] && [ "$need_message" = 0 ] || usage
starts[count]=${#paths[@]}
if [ "${#paths[@]}" -gt 0 ] || [ "$count" -gt 1 ]; then
  by_path=1
  for ((i = 0; i < count; i++)); do
    [ "${starts[i + 1]}" -gt "${starts[i]}" ] || usage
  done
else
  by_path=0
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
index=$(git rev-parse --git-path index)

# The tree of everything in the working directory, on a copy of the index.
# The steps are joined because set -e does not hold inside $(...). cp -p keeps
# the time by which git sees that an entry may be stale.
working_tree() {
  cp -p "$index" "$tmp/working" &&
    GIT_INDEX_FILE="$tmp/working" git add -u &&
    GIT_INDEX_FILE="$tmp/working" git add -A -- . ':(exclude)_to_delete' &&
    GIT_INDEX_FILE="$tmp/working" git write-tree
}

# Refuses files that the check reads and git does not report. The outputs of the
# build and the installed packages are no reason to refuse.
generated='^(bin|out|dist|dist-snapshot|pqtrail-log|pqtrail-keys|\.claude)/$'
generated+='|^scanners/jsts/dist/$|^web/app/(dist|public)/|^demo/wasm-verify/(pqtrail\.wasm|wasm_exec\.js)$'
generated+='|^(scanners/jsts|web/app)/node_modules/?$|^[^/]+\.test$|(^|/)\.DS_Store$|(^|/)coverage\.out$'
no_hidden_files() {
  local list
  list=$(git ls-files -v) || refuse "git cannot list the files"
  list=$(grep '^[a-zS]' <<<"$list" || true)
  [ -z "$list" ] || refuse "git does not look at changes of these files (assume-unchanged or skip-worktree): $list"
  list=$(git ls-files -o -i --exclude-standard --directory -- . ':(exclude)_to_delete') || refuse "git cannot list the ignored files"
  list=$(grep -vE "$generated" <<<"$list" || true)
  [ -z "$list" ] || refuse "these files are ignored by git, but the check can see them: $list"
}
no_hidden_files

head=$(git rev-parse HEAD)
want=$(working_tree) || refuse "the working tree cannot be read"
if [ "$by_path" = 1 ]; then
  [ ! -e "$(git rev-parse --git-path MERGE_HEAD)" ] || refuse "a merge is one commit of the staged tree; give no paths"
  # Rehearse the commits on a second index.
  GIT_INDEX_FILE="$tmp/planned" git read-tree HEAD
  before=$(git rev-parse 'HEAD^{tree}')
  for ((i = 0; i < count; i++)); do
    GIT_INDEX_FILE="$tmp/planned" git add -A -- "${paths[@]:starts[i]:starts[i + 1]-starts[i]}"
    got=$(GIT_INDEX_FILE="$tmp/planned" git write-tree)
    [ "$got" != "$before" ] || refuse "commit $((i + 1)) would be empty"
    before=$got
  done
else
  got=$(git write-tree)
  if [ "$got" = "$(git rev-parse 'HEAD^{tree}')" ] && [ ! -e "$(git rev-parse --git-path MERGE_HEAD)" ]; then
    refuse "nothing is staged"
  fi
fi
if [ "$got" != "$want" ]; then
  git diff --stat "$got" "$want" >&2
  refuse "the changes above are in the working tree but in no commit; the check would run on another tree"
fi

mark=""
status=0
SECONDS=0
if [ "${GOVULN_OFFLINE_OK:-}" = 1 ]; then
  mark=" [govulncheck skipped: offline]"
  echo "commit-checked: govulncheck is skipped (GOVULN_OFFLINE_OK=1)"
  command make check GOVULNCHECK=/usr/bin/true || status=$?
else
  command make check || status=$?
fi
if [ "$status" -ne 0 ]; then
  refuse "make check failed with exit code $status after ${SECONDS}s; nothing was committed"
fi
echo "commit-checked: make check is green after ${SECONDS}s"

[ "$(git rev-parse HEAD)" = "$head" ] || refuse "HEAD moved during the check"
now=$(working_tree) || refuse "the working tree cannot be read after the check"
[ "$now" = "$want" ] || refuse "the working tree changed during the check"
no_hidden_files

if [ "$by_path" = 1 ]; then
  git read-tree HEAD
fi
for ((i = 0; i < count; i++)); do
  if [ "$by_path" = 1 ]; then
    git add -A -- "${paths[@]:starts[i]:starts[i + 1]-starts[i]}"
  fi
  message=${messages[i]}
  subject=${message%%$'\n'*}
  git commit -q -m "$subject$mark${message#"$subject"}"
  git log -1 --format='commit-checked: %h %s'
done
[ "$(git rev-parse 'HEAD^{tree}')" = "$want" ] || {
  echo "commit-checked: the last commit is not the checked tree; run make check again" >&2
  exit 1
}
