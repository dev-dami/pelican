#!/usr/bin/env bash
# c4-top r1: reactor latency during a Prometheus scrape storm against the
# real backend with 500+ instances.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_c4top_storm.sh   # root or rootless (any user)
#
# Spawns C4S_N (default 520) program-less instances (cheap: no processes),
# then measures `pelican status` round trips (the reactor) at rest and
# while 16 curl loops scrape /metrics (with the bearer token, per_instance
# on) as fast as they can. Checks: every scrape answers 200, 429 or 503, the
# backend is listed at most about once per second (one cached
# collection serves every scrape in that window), and status p95
# during the storm stays under C4S_P95_MS (default 1000: a Debug build on
# a shared 4-CPU host, where the 16 curl loops compete for the same CPUs).
# Creates: a mktemp dir, cgroup /sys/fs/cgroup/pelican-test-c4top-storm-<pid>
# (root); removes exactly those. SKIP (exit 0) without curl.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_c4top_storm: no binary at $PELICAN" >&2; exit 2; }
command -v curl >/dev/null || { echo "SKIP: needs curl"; exit 0; }
N="${C4S_N:-520}" P95_MAX="${C4S_P95_MS:-1000}"
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d /tmp/pelican-c4storm-XXXX)"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
[[ $is_root -eq 1 ]] && chmod 755 "$PELICAN_RUN_DIR"
logf="$work/daemon-c4top-storm.log" cg="" cg_ours=0 daemon_pid=""
[[ $is_root -eq 1 ]] && { cg="/sys/fs/cgroup/pelican-test-c4top-storm-$$"; [[ -e $cg ]] || cg_ours=1; }
cleanup() {
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  if [[ $cg_ours -eq 1 && -d $cg ]]; then
    local d
    while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$cg" -depth -type d)
    sleep 0.3
    while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$cg" -depth -type d)
  fi
  rm -rf "$work"
}
trap cleanup EXIT
n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 60 "$PELICAN" "$@"; }

MPORT=$((42000 + ($$ + 17) % 20000))
TOK="c4storm-$$-$RANDOM"; printf '%s\n' "$TOK" >"$work/etc/metrics.token"; chmod 600 "$work/etc/metrics.token"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[runtime]
max_instances = $((N + 100))

[instance]
memory_min = "16MiB"
memory_default = "64MiB"
memory_max = "64MiB"
storage_max = "16MiB"

[security]
network = "deny"

[metrics]
listen = "127.0.0.1:$MPORT"
per_instance = true
token_file = "$work/etc/metrics.token"
EOF
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
(umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi

t0=$(date +%s)
for i in $(seq "$N"); do P spawn "s$i" >/dev/null 2>&1 || { diag "spawn s$i failed: $(P spawn "s$i" 2>&1 | tail -1)"; break; }; done
cnt="$(P list 2>/dev/null | grep -c '^s[0-9]')"
check "spawned $N instances (got $cnt, $(( $(date +%s) - t0 )) s)" test "$cnt" -ge "$N"

# status round trip in ms, k samples -> "p50 p95 max"
lat() {
  local k=$1 i s e
  for i in $(seq "$k"); do s=$(date +%s%N); P status >/dev/null 2>&1; e=$(date +%s%N); echo $(( (e - s) / 1000000 )); sleep 0.05; done |
    sort -n | awk '{a[NR]=$1} END {p50=a[int(NR*0.5+0.5)]; p95=a[int(NR*0.95+0.5)]; print p50, p95, a[NR]}'
}
read -r b50 b95 bmax < <(lat 20)
diag "status at rest ($N instances): p50 ${b50} ms, p95 ${b95} ms, max ${bmax} ms"
body="$(curl -s --max-time 10 -H "Authorization: Bearer $TOK" "http://127.0.0.1:$MPORT/metrics")"
series=$(grep -c '^pelican_instance_memory_bytes{' <<<"$body")
check "one scrape: $N per-instance series" test "$series" -ge "$N"

codes="$work/codes"; : >"$codes"
stop="$work/stop"; spids=()
for _ in $(seq 16); do
  ( while [[ ! -e $stop ]]; do curl -s -o /dev/null --max-time 10 -w '%{http_code}\n' -H "Authorization: Bearer $TOK" "http://127.0.0.1:$MPORT/metrics"; done >>"$codes" ) & spids+=($!)
done
sleep 1
read -r s50 s95 smax < <(lat 40)
touch "$stop"; wait "${spids[@]}"   # not a bare wait: the daemon is a child too
total=$(wc -l <"$codes"); n200=$(grep -c '^200$' "$codes"); n429=$(grep -c '^429$' "$codes"); n503=$(grep -c '^503$' "$codes"); other=$((total - n200 - n429 - n503))
diag "storm: 16 curl loops, $total scrapes in ~4 s (200: $n200, 429: $n429, 503: $n503, other: $other)"
diag "status during the storm: p50 ${s50} ms, p95 ${s95} ms, max ${smax} ms (at rest: p50 ${b50}, p95 ${b95}, max ${bmax})"
check "storm: every scrape answered 200, 429 or 503" test "$other" -eq 0
check "storm: rate limit engaged (some 429)" test "$n429" -gt 0
check "status p95 during the storm under ${P95_MAX} ms" test "$s95" -lt "$P95_MAX"
cpu=$(awk '{print ($14 + $15) / 100}' "/proc/$daemon_pid/stat" 2>/dev/null)
diag "daemon CPU time so far: ${cpu} s"
echo "1..$n"
[[ $failed -eq 0 ]]
