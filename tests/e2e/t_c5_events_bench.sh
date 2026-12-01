#!/usr/bin/env bash
# c5: events + actions dispatch benchmarks, ReleaseFast.
# Builds the unit-test binary filtered to "c5 " and checks two things:
# 1. CPU-second microbench (one thread, direct dispatch): p99 < 100 µs and
#    >= 100k events per CPU-second. Wall-clock ev/s is printed too.
# 2. Loop-driven check (producer threads -> bus -> epoll loop -> router):
#    exact delivery and plan counts, wall-clock ev/s >= a modest floor.
# Skips (exit 0) when zig is missing.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if ! command -v zig >/dev/null 2>&1; then
  echo "skip: zig not on PATH"
  exit 0
fi
scratch="$(mktemp -d /tmp/pelican-c5.XXXXXX)"
trap 'rm -rf "$scratch"' EXIT
# main.zig imports the build_options module (-Dcommit); supply a stub.
printf 'pub const commit: []const u8 = "bench";\npub const test_hooks: bool = false;\n' >"$scratch/build_options.zig"
(cd "$repo" && zig test -OReleaseFast --dep build_options -Mroot=src/main.zig -Mbuild_options="$scratch/build_options.zig" --test-filter "c5 " \
  --test-no-exec -femit-bin="$scratch/bench" --cache-dir "$repo/.zig-cache")
out="$("$scratch/bench" 2>&1)" || { echo "$out"; exit 1; }
line="$(printf '%s\n' "$out" | grep 'c5 bench (ReleaseFast')" || { echo "$out"; exit 1; }
loopl="$(printf '%s\n' "$out" | grep 'c5 loop (ReleaseFast)')" || { echo "$out"; exit 1; }
echo "$line"
echo "$loopl"
p99="$(sed -E 's/.*p99=([0-9]+)ns.*/\1/' <<<"$line")"
cpu="$(sed -E 's/.* ([0-9]+) ev\/s per cpu-second.*/\1/' <<<"$line")"
[[ "$p99" -lt 100000 ]] || { echo "p99 ${p99}ns over 100000ns"; exit 1; }
[[ "$cpu" -ge 100000 ]] || { echo "throughput ${cpu} ev/cpu-s under 100000"; exit 1; }
read -r got want <<<"$(sed -E 's/.*delivered=([0-9]+)\/([0-9]+).*/\1 \2/' <<<"$loopl")"
read -r pgot pwant <<<"$(sed -E 's/.*plans=([0-9]+)\/([0-9]+).*/\1 \2/' <<<"$loopl")"
wall="$(sed -E 's/.*wall=([0-9]+) ev\/s.*/\1/' <<<"$loopl")"
[[ "$got" -eq "$want" ]] || { echo "loop delivered $got of $want"; exit 1; }
[[ "$pgot" -eq "$pwant" ]] || { echo "loop plans $pgot of $pwant"; exit 1; }
[[ "$wall" -ge 20000 ]] || { echo "loop wall ${wall} ev/s under 20000"; exit 1; }
