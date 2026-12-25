#!/usr/bin/env bash
# go test -race for every package. cmd/pqtrail takes longer than all the others
# together and mostly waits, so its tests run in SHARDS processes at once. The
# parts come from the package's own list: every test is in exactly one of them.
set -euo pipefail

SHARDS=${SHARDS:-3}
[[ $SHARDS =~ ^[1-9][0-9]?$ ]] || { echo "go-test: SHARDS must be a number from 1 to 99" >&2; exit 1; }
slow=pqtrail/cmd/pqtrail

packages=$(go list ./...)
grep -qx "$slow" <<<"$packages" || { echo "go-test: no package $slow" >&2; exit 1; }
listed=$(go test -race -list . "$slow")
tests=$(grep -E '^(Test|Fuzz|Example)' <<<"$listed")

logs=$(mktemp -d)
finished=""
# bash 3.2 can end with 0 when set -u stops a script that has an EXIT trap.
trap 'rm -rf "$logs"; [ -n "$finished" ] || exit 1' EXIT
pids=()
covered=0
for ((i = 0; i < SHARDS; i++)); do
  part=$(awk -v n="$SHARDS" -v i="$i" 'NR % n == i' <<<"$tests" | paste -sd '|' -)
  [ -n "$part" ] || continue
  covered=$((covered + $(tr '|' '\n' <<<"$part" | wc -l)))
  go test -race -run "^($part)\$" "$slow" >"$logs/$i" 2>&1 &
  pids[${#pids[@]}]=$!
done

total=$(wc -l <<<"$tests" | tr -d ' ')
[ "$covered" -eq "$total" ] || { echo "go-test: the parts hold $covered of $total tests" >&2; exit 1; }

status=0
# shellcheck disable=SC2046 # one argument per package
go test -race $(grep -vx "$slow" <<<"$packages") || status=1
for pid in "${pids[@]}"; do
  wait "$pid" || status=1
done
echo "$slow: $total tests in ${#pids[@]} parts"
cat "$logs"/*
finished=1
exit "$status"
