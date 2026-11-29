#!/usr/bin/env bash
# c8 governor: the governor is pure decision logic with no CLI yet, so this
# runs its 1,000-instance simulation bench standalone (ReleaseFast) and checks
# it reports throughput with zero invariant violations, then checks that bad
# arguments are rejected with exit 2. Skips (exit 0) when zig is absent.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
bench="$repo/src/governor/bench.zig"
if ! command -v zig >/dev/null 2>&1; then
  echo "skip: zig not on PATH"
  exit 0
fi
cache="$(mktemp -d /tmp/pelican-c8-zig.XXXXXX)"
trap 'rm -rf "$cache"' EXIT
zrun() { zig run -OReleaseFast --cache-dir "$cache/local" --global-cache-dir "${ZIG_GLOBAL_CACHE_DIR:-$cache/global}" "$bench" -- "$@"; }

out="$(zrun 300 1000)"
echo "$out"
grep -Eq '^governor bench: 1000 instances, 300 ticks' <<<"$out" || { echo "missing header"; exit 1; }
grep -Eq '[0-9]+ decisions/sec' <<<"$out" || { echo "missing decisions/sec"; exit 1; }
# The sim models the kernel (throttling above memory.high, OOM kill above
# memory.max or the parent limit, file cache left after eviction) and tracks
# request waits: zero OOMs, zero starvation, zero budget overruns.
grep -q 'invariant violations: budget 0, bounds 0, max_active 0, flaps 0, ooms 0, starved 0' <<<"$out" || { echo "invariant violated"; exit 1; }
grep -Eq 'max wait [0-9]+ ticks' <<<"$out" || { echo "missing max wait"; exit 1; }
grep -q 'peak active 64' <<<"$out" || { echo "expected max_active (64) to be reached"; exit 1; }

set +e
zrun nope >/dev/null 2>&1; rc=$?
set -e
[[ $rc -eq 2 ]] || { echo "bad args: want exit 2, got $rc"; exit 1; }
