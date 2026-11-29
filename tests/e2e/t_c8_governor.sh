#!/usr/bin/env bash
# c8 governor: the governor is pure decision logic with no CLI yet, so this
# runs its simulation bench standalone (ReleaseFast) over named scenarios and
# checks the safety counters, then checks bad arguments exit 2.
# Scenarios (src/governor/sim.zig): the sim models charged file cache,
# seeded memory.high overshoot, concurrent wake bursts, scripted
# unreclaimable anon growth (instance OOM at its memory.max), and the parent
# limit (reclaim, then OOM-kill one whole instance).
# Skips (exit 0) when zig is absent.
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
field() { grep -oE "$1 [0-9]+" <<<"$2" | head -n1 | awk '{print $NF}'; }
fail() { echo "FAIL: $*"; exit 1; }

# Starvation thresholds. Normal runs (overcommit/strict, head_timeout 40 s):
# above the absolute deadline 2 x head_timeout + 8 x resume_backoff
# (80 + 240 = 320 ticks; time gated by PSI or in backoff does not count
# toward the head timeout), below the 600 ticks simulated. Starving runs
# (300 ticks): 100, which the no-timeout workload must reach.
NORMAL_STARVE=330
STARVE=100
clean='invariant violations: budget 0, bounds 0, max_active 0, flaps 0, strict_max 0, unaccounted_ooms 0'

# 1. Default settings: throughput and a clean run.
out="$(zrun 300 1000)"
echo "$out"
grep -Eq '^governor bench: 1000 instances, 300 ticks' <<<"$out" || fail "missing header"
grep -Eq '[0-9]+ decisions/sec' <<<"$out" || fail "missing decisions/sec"
grep -q "$clean" <<<"$out" || fail "default: invariant violated"
grep -q 'peak active 64' <<<"$out" || fail "expected max_active (64) to be reached"

# 2. Overcommit (default mode) with leaky execs and bursts: OOM kills happen,
#    each kills exactly one instance, and the governor accounts every one.
out="$(zrun 600 1000 overcommit "$NORMAL_STARVE")"
echo "$out"
grep -q "$clean" <<<"$out" || fail "overcommit: invariant violated"
grep -q 'multi-instance 0' <<<"$out" || fail "overcommit: an OOM event killed more than one instance"
child="$(field 'child' "$out")"; parent="$(field 'parent' "$out")"; acc="$(field 'accounted' "$out")"
(( child + parent > 0 )) || fail "overcommit: scripted reclaim failures produced no OOM kill"
(( acc == child + parent )) || fail "overcommit: $((child + parent)) OOM kills, $acc accounted"
[[ "$(field 'starved' "$out")" == 0 ]] || fail "overcommit: starvation threshold reached in a normal run"
cyc="$(field 'max' "$(grep 'evict-resume' <<<"$out")")"
(( cyc <= 10 )) || fail "overcommit: $cyc evict->resume cycles for one instance (cap 10)"

# 3. Strict mode, same workload: zero parent OOMs, sum(memory.max) never over
#    pool - parent_reserve.
out="$(zrun 600 1000 strict "$NORMAL_STARVE")"
echo "$out"
grep -q "$clean" <<<"$out" || fail "strict: invariant violated"
[[ "$(field 'parent' "$out")" == 0 ]] || fail "strict: parent OOM"
(( $(field 'accounted' "$out") == $(field 'child' "$out") )) || fail "strict: unaccounted OOM"
[[ "$(field 'starved' "$out")" == 0 ]] || fail "strict: starvation threshold reached in a normal run"
cyc="$(field 'max' "$(grep 'evict-resume' <<<"$out")")"
(( cyc <= 10 )) || fail "strict: $cyc evict->resume cycles for one instance (cap 10)"

# 4. Starving workload (execs never finish, preemption off): without a head
#    timeout the threshold is reached; with one it never is (rejected with
#    starved_timeout instead, so the queue never stalls).
out="$(zrun 300 300 starve "$STARVE")"
echo "$out"
grep -q "$clean" <<<"$out" || fail "starve: invariant violated"
(( $(field 'starved' "$out") > 0 )) || fail "starve: threshold $STARVE not reached in the starving scenario"
out="$(zrun 300 300 starve_timeout "$STARVE")"
echo "$out"
grep -q "$clean" <<<"$out" || fail "starve_timeout: invariant violated"
[[ "$(field 'starved' "$out")" == 0 ]] || fail "starve_timeout: starved despite head_timeout"
(( $(field 'starved_timeout' "$out") > 0 )) || fail "starve_timeout: expected starved_timeout rejections"

# 5. VPS shape: 8 GiB pool, 20 slots, 2,000 hibernated agents, 5-10% wake
#    bursts every 5 min, config defaults (backfill 60s, head timeout 180s,
#    preemption off, 30s backoff, 3 calm ticks), async teardown, parent read
#    every other tick. One hour: starved_timeout < 5%, p99 resume <= 240 s.
out="$(zrun 3600 2000 vps 300)"
echo "$out"
grep -q "$clean" <<<"$out" || fail "vps: invariant violated"
pm="$(grep -oE 'starved_timeout [0-9]+ permille' <<<"$out" | awk '{print $2}')"
p99="$(grep -oE 'p99 [0-9]+' <<<"$out" | awk '{print $2}')"
[[ -n "$pm" && -n "$p99" ]] || fail "vps: missing latency line"
(( pm < 50 )) || fail "vps: starved_timeout ${pm} permille (bound 50)"
(( p99 <= 240 )) || fail "vps: p99 resume latency ${p99}s (bound 240)"

set +e
zrun nope >/dev/null 2>&1; rc=$?
zrun 10 10 bogus >/dev/null 2>&1; rc2=$?
set -e
[[ $rc -eq 2 ]] || fail "bad args: want exit 2, got $rc"
[[ $rc2 -eq 2 ]] || fail "bad scenario: want exit 2, got $rc2"
echo "c8 governor e2e: ok"
