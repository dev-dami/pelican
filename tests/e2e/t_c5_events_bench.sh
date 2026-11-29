#!/usr/bin/env bash
# c5: events + actions in-memory dispatch benchmark, ReleaseFast.
# Builds the unit-test binary filtered to "c5 bench" and checks the targets:
# p99 dispatch < 100 µs and >= 100k events per CPU-second. Wall-clock ev/s is
# printed too; it depends on host load. Skips (exit 0) when zig is missing.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if ! command -v zig >/dev/null 2>&1; then
  echo "skip: zig not on PATH"
  exit 0
fi
scratch="$(mktemp -d /tmp/pelican-c5.XXXXXX)"
trap 'rm -rf "$scratch"' EXIT
(cd "$repo" && zig test -OReleaseFast src/main.zig --test-filter "c5 bench" \
  --test-no-exec -femit-bin="$scratch/bench" --cache-dir "$repo/.zig-cache")
out="$("$scratch/bench" 2>&1)" || { echo "$out"; exit 1; }
line="$(printf '%s\n' "$out" | grep 'c5 bench (ReleaseFast)')" || { echo "$out"; exit 1; }
echo "$line"
p99="$(sed -E 's/.*p99=([0-9]+)ns.*/\1/' <<<"$line")"
cpu="$(sed -E 's/.* ([0-9]+) ev\/s per cpu-second.*/\1/' <<<"$line")"
[[ "$p99" -lt 100000 ]] || { echo "p99 ${p99}ns over 100000ns"; exit 1; }
[[ "$cpu" -ge 100000 ]] || { echo "throughput ${cpu} ev/cpu-s under 100000"; exit 1; }
