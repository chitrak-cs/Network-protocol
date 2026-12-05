#!/usr/bin/env bash
# ============================================================================
# run_all_demos.sh - smoke test: runs every demo once and checks it exits 0
#
#   scripts/run_all_demos.sh [path/to/netproto]
#
# Each demo runs with its default (short) parameters and a 60 s time limit.
# Output goes to build/demo-logs/<demo>.log so a failure can be inspected.
# ============================================================================
set -u
BIN=${1:-build/netproto}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
LOGDIR="$ROOT/build/demo-logs"
mkdir -p "$LOGDIR"
cd "$ROOT"

if [ ! -x "$BIN" ]; then
  echo "netproto binary not found at $BIN (build first: cmake -S . -B build && cmake --build build -j)" >&2
  exit 2
fi

pass=0; fail=0; failed=()
for demo in $("$BIN" names); do
  start=$(date +%s.%N)
  if timeout 60 "$BIN" "$demo" --no-color --seed 1 >"$LOGDIR/$demo.log" 2>&1; then
    status="ok"; pass=$((pass + 1))
  else
    status="FAIL"; fail=$((fail + 1)); failed+=("$demo")
  fi
  secs=$(echo "$(date +%s.%N) - $start" | bc)
  printf "  %-4s %-16s %6.2fs\n" "$status" "$demo" "$secs"
done

echo "$pass demos passed, $fail failed"
if [ "$fail" -gt 0 ]; then
  echo "failed: ${failed[*]} (logs in $LOGDIR)"
  exit 1
fi
