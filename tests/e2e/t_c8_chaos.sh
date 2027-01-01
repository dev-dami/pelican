#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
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
#   disk    data dir on a 32 MiB tmpfs, filled: hibernate leaves the real
#           state (not active), errors say "no space left on device", and
#           after freeing space the journal recovers without a restart;
#           event seqs never repeat (also across a kill -9).
#   restart kill -9 with an instance never started (`created`): it comes
#           back hibernated and resume runs its program; an empty unmarked
#           i-<id> (daemon killed mid-create) is reclaimed at resume and at
#           startup; a clean stop leaves no empty runtime cgroup.
#   adopt   kill -9 of a root daemon (outside systemd) with a running
#           instance: restart re-adopts it (same pids, active, no identity
#           mismatch from reading /proc/<pid>/status as empty).
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_c8_chaos: no binary at $PELICAN" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "skip: t_c8_chaos needs root (cgroup memory limits)"; exit 0; }
[[ -w /sys/fs/cgroup ]] || { echo "skip: no writable cgroup v2"; exit 0; }

steps=("$@"); [[ ${#steps[@]} -eq 0 ]] && steps=(ghost oom disk restart adopt full)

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
  kill_mark "$mark" "$sb_own"
  if [[ -n "$work" ]]; then
    local m
    while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
    rm -rf "$work"
  fi
  work="" cg="" cg_ours=0
}
# Root: instance root maps onto security.sandbox_user (the daemon has no env
# override). run.sh provides a temp user; standalone runs make their own.
sb_own=""
if [[ $(id -u) -eq 0 && -z "${PELICAN_TEST_SANDBOX_USER:-}" ]]; then
  sb_own="ptc8sb$$"; sb_own="${sb_own:0:31}"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb_own" || { echo "Bail out! useradd $sb_own failed"; exit 1; }
  export PELICAN_TEST_SANDBOX_USER="$sb_own"
fi
sbconf() { [[ -n "${PELICAN_TEST_SANDBOX_USER:-}" ]] && printf '[security]\nsandbox_user = "%s"\n' "$PELICAN_TEST_SANDBOX_USER" >>"$PELICAN_CONFIG_DIR/pelican.toml"; return 0; }
finish() { teardown; if [[ -n "$sb_own" ]]; then kill_uid "$sb_own"; sleep 0.2; userdel "$sb_own" 2>/dev/null || echo "t_c8_chaos: could not delete user $sb_own" >&2; fi; }
trap finish EXIT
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
  sbconf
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
  # The hog re-thrashes on every relaunch, so the governor may hold resumes
  # while PSI is high (`pressure`): that is the gate working. What must not
  # happen is the old wedge: nothing running, yet admission queued
  # `memory` for good. Hibernate everything, then a small spawn must be
  # admitted once pressure settles (bounded wait), never queued `memory`.
  for k in $(seq 1 12); do [[ "$(state m$k)" == evicted ]] || P hibernate m$k >/dev/null 2>&1; done
  local mem_q=0 end=$((SECONDS + 75))
  while (( SECONDS < end )); do
    out="$(P spawn z1 --image minimal -- sh -c "sleep 100000; : $mark" 2>&1)"
    [[ "$out" == *"(memory)"* ]] && mem_q=1
    [[ "$(state z1)" == active ]] && { got=1; break; }
    [[ -n "$(state z1)" ]] && P destroy z1 >/dev/null 2>&1
    sleep 2
  done
  if [[ $got -eq 1 ]]; then ok "oom: a spawn is admitted after the burst is hibernated"; else notok "oom: no spawn admitted after the burst"; diag "$out"; diag "$(P status 2>&1)"; diag "$(P list 2>&1)"; diag "$(tail -n 15 "$work/daemon.log")"; fi
  if [[ $mem_q -eq 0 ]]; then ok "oom: never queued (memory) with nothing running"; else notok "oom: queued (memory) with nothing running"; fi
  out="$(P resume m1 2>&1)"
  diag "resume m1 after the burst: $out"
}

fill_disk() { dd if=/dev/zero of="$PELICAN_DATA_DIR/fill" bs=1M 2>/dev/null; sync; }

step_disk() {
  setup disk "$base_toml"
  mount -t tmpfs -o size=32m,mode=0700 pelican-c8chaos "$PELICAN_DATA_DIR" || { notok "disk: mount a 32 MiB tmpfs"; return; }
  mnt="$PELICAN_DATA_DIR"
  image
  if ! dstart; then notok "disk: daemon up"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  local out st
  P spawn d1 --image minimal -- sh -c "sleep 100000; : $mark" >/dev/null 2>&1
  P spawn d2 --image minimal -- sh -c "sleep 100000; : $mark" >/dev/null 2>&1
  P checkpoint d2 >/dev/null 2>&1
  fill_disk
  out="$(P hibernate d1 2>&1)"; st="$(state d1)"
  diag "hibernate on a full disk: $out"
  if [[ "$st" != active ]]; then ok "disk: a hibernate on a full disk leaves d1 $st, not active"; else notok "disk: d1 still active after a failed hibernate"; diag "$out"; fi
  if [[ "$out" == *evicted* || "$out" == *"no space left on device"* ]] && [[ "$out" != *WriteFailed* ]]; then ok "disk: hibernate says evicted or no space left on device"; else notok "disk: hibernate error text"; diag "$out"; fi
  out="$(P checkpoint d2 2>&1)"
  if [[ "$out" == *"no space left on device"* ]]; then ok "disk: checkpoint says no space left on device"; else notok "disk: checkpoint error text"; diag "$out"; fi
  # Small records land in the segment's last page until it is used up:
  # emit until the journal reports blocked.
  local seq_full="" js="" big; big="$(head -c 3000 /dev/zero | tr '\0' x)"
  for _ in $(seq 40); do
    seq_full="$(P emit c8.full "{\"pad\":\"$big\"}" 2>&1 | grep -oE 'seq=[0-9]+' | cut -d= -f2)"
    js="$(P status 2>&1 | grep '^journal')"; [[ "$js" == *blocked* ]] && break
  done
  if [[ "$js" == *"blocked"*"no space left on device"* ]]; then ok "disk: status says journal blocked: no space left on device"; else notok "disk: journal status while full"; diag "$js"; fi
  rm -f "$PELICAN_DATA_DIR/fill"; sync
  # No restart: the next change retries the held journal batch.
  out="$(P checkpoint d2 2>&1)"
  if [[ "$out" == *checkpointed* ]]; then ok "disk: checkpoint works again once space is freed"; else notok "disk: checkpoint after freeing space"; diag "$out"; fi
  if P status 2>&1 | grep -q '^journal: ok'; then ok "disk: journal ok again without a restart"; else notok "disk: journal still not ok"; diag "$(P status 2>&1 | grep journal)"; fi
  out="$(P resume d1 2>&1)"
  if [[ "$out" == *"d1 active"* ]]; then ok "disk: d1 resumes"; else notok "disk: resume d1"; diag "$out"; fi
  local seq_free; seq_free="$(P emit c8.free 2>&1 | grep -oE 'seq=[0-9]+' | cut -d= -f2)"
  dkill9; dstart
  local seq_after; seq_after="$(P emit c8.after 2>&1 | grep -oE 'seq=[0-9]+' | cut -d= -f2)"
  if [[ -n "$seq_full" && -n "$seq_free" && -n "$seq_after" ]] && (( seq_free > seq_full && seq_after > seq_free )); then
    ok "disk: event seqs keep rising across disk full and a restart ($seq_full < $seq_free < $seq_after)"
  else notok "disk: event seq reused"; diag "full=$seq_full free=$seq_free after=$seq_after"; fi
  dstop
  umount "$mnt" && mnt=""
}

step_restart() {
  setup restart ""
  printf '%s\n' '[host]' 'memory = "640MiB"' '[runtime]' 'max_active_instances = 1' '[instance]' 'memory_default = "128MiB"' 'memory_max = "256MiB"' >"$PELICAN_CONFIG_DIR/pelican.toml"
  sbconf
  image
  if ! dstart; then notok "restart: daemon up"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  local out
  P spawn r1 --image minimal -- sh -c "sleep 100000; : $mark" >/dev/null 2>&1
  out="$(P spawn r2 --image minimal -- sh -c "echo ran > ran; sleep 100000; : $mark" 2>&1)"
  diag "r2 spawn: $out (state $(state r2))"
  # Daemon dies while r2 was never started (`created`).
  dkill9; dstart
  out="$(state r2)"
  if [[ "$out" == evicted ]]; then ok "restart: a never-started instance comes back hibernated"; else notok "restart: r2 state after restart is '$out'"; diag "$(tail -n 8 "$work/daemon.log")"; fi
  P hibernate r1 >/dev/null 2>&1
  out="$(P resume r2 2>&1)"
  local ran=""; for _ in $(seq 25); do ran="$(P read r2 ran 2>/dev/null)"; [[ "$ran" == ran ]] && break; sleep 0.2; done
  if [[ "$out" == *"r2 active"* && "$ran" == ran ]]; then ok "restart: resume launches its saved program"; else notok "restart: resume r2"; diag "$out / ran=$ran"; fi
  # An empty i-<id> nobody marked (daemon killed between mkdir and marking)
  # under our base, for an id the store knows: reclaimed at resume ...
  P hibernate r2 >/dev/null 2>&1
  mkdir "$cg/i-r1"
  out="$(P resume r1 2>&1)"
  if [[ "$out" == *"r1 active"* ]]; then ok "restart: resume reclaims an empty unmarked i-r1"; else notok "restart: resume with an empty unmarked i-r1"; diag "$out"; diag "$(tail -n 5 "$work/daemon.log")"; fi
  # ... and at startup.
  P hibernate r1 >/dev/null 2>&1
  dstop
  mkdir "$cg/i-r2"
  dstart
  if [[ ! -d "$cg/i-r2" ]] && grep -q 'removed empty .*i-r2' "$work/daemon.log"; then ok "restart: startup reclaims an empty unmarked i-r2"; else notok "restart: startup left i-r2"; diag "$(grep -i 'cgroup' "$work/daemon.log" | tail -n 5)"; fi
  # Something that is not empty is never touched.
  out="$(P resume r2 2>&1)"
  if [[ "$out" == *"r2 active"* ]]; then ok "restart: r2 resumes after the startup reclaim"; else notok "restart: resume r2 after startup reclaim"; diag "$out"; fi
  dstop
  # runtime/ is kept on a clean stop (it carries the single-writer lock); it must be empty.
  if [[ ! -d "$cg/runtime" || -z "$(tr -d '[:space:]' <"$cg/runtime/cgroup.procs" 2>/dev/null)" ]]; then ok "restart: runtime cgroup empty after a clean stop"; else notok "restart: processes left in runtime cgroup after a clean stop"; fi
}

step_full() {
  setup full "$base_toml"
  mount -t tmpfs -o size=40m,mode=0700 pelican-c8chaos "$PELICAN_DATA_DIR" || { notok "full: mount a 40 MiB tmpfs"; return; }
  mnt="$PELICAN_DATA_DIR"
  image
  if ! dstart; then notok "full: daemon up"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  local out st
  P spawn f1 --image minimal -- sh -c "sleep 100000; : $mark" >/dev/null 2>&1
  wait_state f1 active 10
  fill_disk
  dstop
  if dstart; then ok "full: daemon starts on a full data dir after a clean stop"; else notok "full: daemon start on a full disk"; diag "$(tail -n 20 "$work/daemon.log")"; umount -l "$mnt"; mnt=""; return; fi
  out="$(P status 2>&1)"
  if [[ $? -eq 0 ]]; then ok "full: status answers"; else notok "full: status"; diag "$out"; fi
  diag "$(grep -E '^(journal|store|disk)' <<<"$out")"
  st="$(state f1)"
  if [[ -n "$st" && "$st" != active ]] || [[ "$st" == active && -s "$cg/i-f1/cgroup.procs" ]]; then ok "full: list shows f1 as $st, matching what runs"; else notok "full: f1 state '$st'"; diag "$(P list 2>&1)"; fi
  out="$(P spawn f2 --image minimal -- sh -c "sleep 100000; : $mark" 2>&1)"
  if [[ "$out" == *"no space left on device"* ]]; then ok "full: spawn says no space left on device"; else notok "full: spawn on a full disk"; diag "$out"; fi
  rm -f "$PELICAN_DATA_DIR/fill"; sync
  out="$(P spawn f3 --image minimal -- sh -c "sleep 100000; : $mark" 2>&1)"
  if [[ "$out" == *"f3 active"* ]] || wait_state f3 active 10; then ok "full: spawn works once space is freed"; else notok "full: spawn after freeing space"; diag "$out"; diag "$(tail -n 8 "$work/daemon.log")"; fi
  dstop
  umount "$mnt" && mnt=""
}

step_adopt() {
  setup adopt "$base_toml"
  image
  if ! dstart; then notok "adopt: daemon up"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  local out pids_before pids_after p alive=1
  out="$(P spawn a1 --image minimal -- sh -c "sleep 100000; : $mark" 2>&1)"
  if ! wait_state a1 active 10; then notok "adopt: a1 active"; diag "$out"; return; fi
  pids_before="$(cat "$cg"/i-a1/cgroup.procs 2>/dev/null | sort | tr '\n' ' ')"
  dkill9; dstart || { notok "adopt: daemon restarts"; diag "$(tail -n 20 "$work/daemon.log")"; return; }
  pids_after="$(cat "$cg"/i-a1/cgroup.procs 2>/dev/null | sort | tr '\n' ' ')"
  for p in $pids_before; do kill -0 "$p" 2>/dev/null || alive=0; done
  if [[ -n "$pids_before" && $alive -eq 1 && "$pids_before" == "$pids_after" ]]; then ok "adopt: a1's processes survive a daemon kill -9 and restart"; else notok "adopt: a1's processes after restart"; diag "before=[$pids_before] after=[$pids_after]"; diag "$(grep 'restart:' "$work/daemon.log" | tail -n 5)"; fi
  if [[ "$(state a1)" == active ]]; then ok "adopt: list shows a1 active after re-adopt"; else notok "adopt: a1 state after restart is '$(state a1)'"; fi
  if ! grep -qE 'does not run as host uid|IdentityMismatch|IdentityUnverifiable' "$work/daemon.log"; then ok "adopt: no identity mismatch on re-adopt"; else notok "adopt: identity check refused a1"; diag "$(grep 'restart:' "$work/daemon.log" | tail -n 5)"; fi
  dstop
}

for s in "${steps[@]}"; do
  case "$s" in
    ghost|oom|disk|restart|adopt|full) "step_$s" ;;
    *) echo "t_c8_chaos: unknown step $s" >&2; exit 2 ;;
  esac
done
teardown
echo "# t_c8_chaos: $n checks, $failed failed"
[[ $failed -eq 0 ]]
