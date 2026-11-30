#!/usr/bin/env bash
# jf-chaos: recovery after the faults the chaos judge found, against a real
# root daemon in a test cgroup root (skips when not root).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_c8_chaos.sh [step...]
#
# Steps (TAP-style; exit 1 if any fail; no args = all):
#   ghost   repeated governor evictions (idle) of 40 MB instances never wedge
#           admission: the evicted bytes are credited by the next base
#           reading, so resume/spawn keep working (was "queued by the
#           governor (memory)" until a restart).
#   oom     12 x 90 MB under host.memory 640 MiB: a parent OOM burst; the
#           daemon survives and admission works afterwards.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_c8_chaos: no binary at $PELICAN" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "skip: t_c8_chaos needs root (cgroup memory limits)"; exit 0; }
[[ -w /sys/fs/cgroup ]] || { echo "skip: no writable cgroup v2"; exit 0; }

steps=("$@"); [[ ${#steps[@]} -eq 0 ]] && steps=(ghost oom)

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }

work="" cg="" cg_ours=0 daemon_pid="" mark="c8chaos-$$-$RANDOM" mnt=""

kill_cgroup_tree() {
  local d
  [[ -d "$1" ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null || true; done < <(find "$1" -depth -type d 2>/dev/null)
  sleep 0.2
  while IFS= read -r d; do
    for _ in $(seq 30); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done
    for _ in $(seq 20); do rmdir "$d" 2>/dev/null && break; sleep 0.1; done
  done < <(find "$1" -depth -type d 2>/dev/null)
}

dstop() {
  if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null
  fi
  daemon_pid=""
}

dkill9() {
  [[ -n "$daemon_pid" ]] && kill -KILL "$daemon_pid" 2>/dev/null
  wait "$daemon_pid" 2>/dev/null
  daemon_pid=""
}

teardown() {
  dstop
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  pkill -KILL -f "$mark" 2>/dev/null || true
  if [[ -n "$work" ]]; then
    local m
    while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
    rm -rf "$work"
  fi
  work="" cg="" cg_ours=0
}
trap teardown EXIT
trap 'exit 143' TERM INT

P() { timeout 30 "$PELICAN" "$@"; }

# setup NAME TOML: fresh work dir, config, test cgroup root (not started).
setup() {
  teardown
  work="$(mktemp -d /tmp/pelican-c8chaos-XXXX)"
  export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
  unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
  mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
  chmod 700 "$PELICAN_RUN_DIR"
  printf '%s\n' "$2" >"$PELICAN_CONFIG_DIR/pelican.toml"
  cg="/sys/fs/cgroup/pelican-test-c8chaos-$1-$$"
  [[ -e "$cg" ]] && { echo "Bail out! $cg exists"; exit 1; }
  cg_ours=1
}

dstart() {
  "$PELICAN" daemon --foreground --cgroup-root "$cg" >>"$work/daemon.log" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 150); do
    P status >/dev/null 2>&1 && return 0
    kill -0 "$daemon_pid" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}

state() { P list 2>/dev/null | awk -v n="$1" '$1==n{print $2}'; }

# wait_state NAME STATE SECONDS
wait_state() {
  local i
  for ((i = 0; i < $3 * 5; i++)); do [[ "$(state "$1")" == "$2" ]] && return 0; sleep 0.2; done
  return 1
}

image() { P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx minimal || P image create minimal >/dev/null 2>&1; }

# 40 MB held in a shell variable while the shell waits on sleep (no CPU, so
# the instance goes idle; the fill peaks near 3x, under the 256 MiB cap).
HOLD="x=\$(head -c 40000000 /dev/zero | tr '\\0' a); sleep 100000; echo \${#x} $mark"

base_toml='[host]
memory = "640MiB"
[runtime]
max_active_instances = 16
[instance]
memory_default = "128MiB"
memory_max = "256MiB"'

step_ghost() {
  setup ghost "$base_toml
[hibernation]
idle_timeout = \"1s\""
  image
  if ! dstart; then notok "ghost: daemon up"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  local k c bad=""
  for k in 1 2 3 4; do P spawn g$k --image minimal -- sh -c "$HOLD" >/dev/null 2>&1 || bad="$bad spawn-g$k"; done
  # 4 cycles x 4 instances x ~40 MB = ~640 MB of governor evictions, more
  # than the high watermark (544 MiB): with the evicted bytes never
  # credited, admission wedges in the last cycle.
  for c in 1 2 3 4; do
    for k in 1 2 3 4; do wait_state g$k evicted 30 || bad="$bad c$c-g$k-not-evicted($(state g$k))"; done
    for k in 1 2 3 4; do
      out="$(P resume g$k 2>&1)" || bad="$bad c$c-resume-g$k:[$out]"
    done
  done
  if [[ -z "$bad" ]]; then ok "ghost: 16 idle evictions of 40 MB instances, every resume admitted"
  else notok "ghost: admission after repeated evictions"; diag "$bad"; diag "$(grep -i governor "$work/daemon.log" | tail -n 10)"; fi
  out="$(P spawn g5 --image minimal -- sleep 1000 2>&1)"
  if [[ "$out" == *active* ]]; then ok "ghost: a fresh spawn is admitted after the cycles"; else notok "ghost: fresh spawn"; diag "$out"; fi
}

step_oom() {
  setup oom "$base_toml"
  image
  if ! dstart; then notok "oom: daemon up"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  local k out="" alive=1 got=0
  local HOG="x=\$(head -c 90000000 /dev/zero | tr '\\0' a); while :; do echo \${#x} >/dev/null; sleep 2; done; : $mark"
  for k in $(seq 1 12); do P spawn m$k --image minimal -- sh -c "$HOG" >/dev/null 2>&1; sleep 0.5; done
  sleep 8
  kill -0 "$daemon_pid" 2>/dev/null || alive=0
  if [[ $alive -eq 1 ]]; then ok "oom: daemon survived the OOM burst"; else notok "oom: daemon died in the OOM burst"; diag "$(grep -v 'exited (signal\|reason oom' "$work/daemon.log" | tail -n 15)"; return; fi
  for _ in $(seq 10); do
    P list >/dev/null 2>&1 || { out="list failed: $(P list 2>&1 | tail -n 2)"; break; }
    for k in $(seq 1 12); do
      [[ "$(state m$k)" == active ]] && continue
      out="$(P resume m$k 2>&1)"; [[ "$out" == *"m$k active"* ]] && { got=1; break 2; }
    done
    sleep 2
  done
  if [[ $got -eq 1 ]]; then ok "oom: a resume is admitted after the burst"; else notok "oom: no resume admitted after the burst"; diag "$out"; diag "$(P status 2>&1)"; diag "$(P list 2>&1)"; diag "$(tail -n 15 "$work/daemon.log")"; fi
  # Hibernate everything: active drops and a spawn must be admitted.
  for k in $(seq 1 12); do [[ "$(state m$k)" == active ]] && P hibernate m$k >/dev/null 2>&1; done
  out="$(P spawn z1 --image minimal -- sleep 1000 2>&1)"
  if [[ "$out" == *active* ]]; then ok "oom: spawn admitted once the burst is hibernated"; else notok "oom: spawn after the burst"; diag "$out"; fi
}

for s in "${steps[@]}"; do
  case "$s" in
    ghost|oom) "step_$s" ;;
    *) echo "t_c8_chaos: unknown step $s" >&2; exit 2 ;;
  esac
done
teardown
echo "# t_c8_chaos: $n checks, $failed failed"
[[ $failed -eq 0 ]]
