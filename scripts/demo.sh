#!/bin/bash
# Local demo: keygen, scan, verify, then one flipped byte must fail verify.
# Writes only under a fresh temporary directory. Does not download anything.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
bin="$root/bin/pqtrail"

if [ ! -x "$bin" ]; then
  echo "demo: run make build first" >&2
  exit 1
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/pqtrail-demo.XXXXXX")
keys="$work/keys"
log="$work/log"
out="$work/out"
mkdir -p "$keys" "$log" "$out"

echo "demo: work directory $work"
"$bin" keygen --keys "$keys"
"$bin" scan "$root/corpus/migrate-app" --profile de-finance@2026-12 \
  --log "$log" --out "$out" --keys "$keys"
"$bin" verify "$out/bundle.json" --log "$log" --keys "$keys" --reevaluate

tampered="$work/bundle-tampered.json"
cp "$out/bundle.json" "$tampered"
# Flip one byte in the signed bundle. verify must fail.
python3 - "$tampered" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
data = bytearray(p.read_bytes())
if not data:
    raise SystemExit("demo: empty bundle")
data[-2] = data[-2] ^ 0x01
p.write_bytes(data)
PY

if "$bin" verify "$tampered" --log "$log" --keys "$keys" --reevaluate; then
  echo "demo: tampered bundle still verified" >&2
  exit 1
fi

echo "demo: verify passed; tampered bundle failed as expected"
echo "demo: outputs in $work"
