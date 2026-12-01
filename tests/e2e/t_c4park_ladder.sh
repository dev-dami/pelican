#!/usr/bin/env bash
# c4-park: the park ladder against a real daemon (ADR 0001 decisions 3-4).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_c4park_ladder.sh             # as root (full rung)
#   PELICAN=/path/to/pelican bash tests/e2e/t_c4park_ladder.sh --rootless  # root re-runs it as temp user ptc4p<pid>
#
# A 192 MiB (201 MB) process in an instance goes idle -> parked (frozen,
# instance.parked stage parked) -> reclaimed (stage reclaimed, resident
# drops). Wake with prefetch (resume) and wake without ([governor] prefetch =
# false + reload) are each timed from the wake request until the process has
# read all of its memory back; prefetch must be faster, and the memory must
# be intact after both. An agent turn running longer than park_after is
# never parked. A storage freeze on a parked instance is not released by a
# wake (separate owners), and a storage release leaves it parked.
# Rootless: freeze needs a delegated cgroup; without one the park tests
# SKIP (the daemon reports no cgroup).
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-c4park-<pid>*
# (root), /var/lib/pelican-test-c4park-XXXX (fake agent CLI: /run and /tmp are
# noexec or o+w here; root only), users
# ptc4psb<pid> / ptc4p<pid>; removes exactly those.
# SKIP (exit 0) without zig (helper build) or, for the reclaim part, swap.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_c4park: no binary at $PELICAN" >&2; exit 2; }
HOG_SRC="${C4P_HOG_SRC:-$repo/tests/e2e/c4park_memhog.zig}"

if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_c4park: --rootless is run as root" >&2; exit 2; }
  command -v setpriv >/dev/null || { echo "1..0 # SKIP no setpriv"; exit 0; }
  command -v zig >/dev/null || { echo "1..0 # SKIP no zig"; exit 0; }
  rl_user="ptc4p$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_work="" rl_home=""
  rl_cg="/sys/fs/cgroup/pelican-test-c4park-rl-$$" rl_cg_created=0
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      local d
      while IFS= read -r d; do echo 0 >"$d/cgroup.freeze" 2>/dev/null; echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$rl_cg" -depth -type d)
      sleep 0.3
      while IFS= read -r d; do for _ in $(seq 30); do [[ -s $d/cgroup.procs ]] || break; sleep 0.1; done; rmdir "$d" 2>/dev/null; done < <(find "$rl_cg" -depth -type d)
      [[ -d $rl_cg ]] && echo "t_c4park: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then pkill -KILL -u "$rl_user" 2>/dev/null; sleep 0.2; userdel "$rl_user" 2>/dev/null || echo "t_c4park: could not delete $rl_user" >&2; fi
    [[ -n $rl_work ]] && rm -rf "$rl_work"
    [[ -n $rl_home ]] && rm -rf "$rl_home"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  rl_home="$(mktemp -d /tmp/pelican-c4park-home-XXXX)"; rl_work="$(mktemp -d /tmp/pelican-c4park-rl-XXXX)"
  mkdir -p "$rl_work/bin"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"
  (cd "$rl_work" && cp "$HOG_SRC" hog.zig && zig build-exe -j1 -target x86_64-linux-musl -OReleaseSmall hog.zig >/dev/null 2>&1) || { echo "Bail out! helper build"; exit 1; }
  chmod 755 "$rl_work" "$rl_work/bin" "$rl_work/bin/pelican" "$rl_work/bin/t.sh" "$rl_work/hog"
  chown "$rl_user:" "$rl_home"; chmod 700 "$rl_home"
  # Delegate a test cgroup (what systemd Delegate=yes does): the user owns
  # the dir and its cgroup.procs/subtree_control/threads, capped at 256M.
  if [[ -w /sys/fs/cgroup && ! -e $rl_cg ]] && mkdir "$rl_cg"; then
    rl_cg_created=1
    echo 256M >"$rl_cg/memory.max"
    chown "$rl_user:" "$rl_cg" "$rl_cg/cgroup.procs" "$rl_cg/cgroup.subtree_control" "$rl_cg/cgroup.threads"
    mkdir "$rl_cg/sh" && chown "$rl_user:" "$rl_cg/sh" "$rl_cg/sh/cgroup.procs"
  fi
  # shellcheck disable=SC2016
  bash -c '[[ -n "$1" ]] && echo $$ >"$1/sh/cgroup.procs"; shift; exec "$@"' _ "$([[ $rl_cg_created -eq 1 ]] && echo "$rl_cg")" \
  setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_home" C4P_HOG="$rl_work/hog" C4P_CG="$([[ $rl_cg_created -eq 1 ]] && echo "$rl_cg")" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d /tmp/pelican-c4park-XXXX)"; chmod 755 "$work"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
cg_base="/sys/fs/cgroup/pelican-test-c4park-$$" cg_owned=1
# Rootless: the wrapper delegated C4P_CG (this shell sits in C4P_CG/sh); the
# daemon runs in C4P_CG/d, a sibling, so clients stay outside its tree. The
# wrapper owns and removes C4P_CG.
if [[ $is_root -eq 0 ]]; then
  cg_owned=0; cg_base=""
  if [[ -n "${C4P_CG:-}" && -w "$C4P_CG/cgroup.procs" ]]; then
    mkdir -p "$C4P_CG/d" && echo "+memory +pids +cpu" >"$C4P_CG/cgroup.subtree_control" 2>/dev/null && cg_base="$C4P_CG/d"
  fi
fi
fake_dir="" daemon_pid="" sb="" sb_created=0
n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
skip()  { n=$((n + 1)); echo "ok $n # SKIP $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 60 "$PELICAN" "$@"; }

stop_daemon() {
  [[ -n "$daemon_pid" ]] || return 0
  if kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null || true
  fi
  wait "$daemon_pid" 2>/dev/null
  daemon_pid=""
}
kill_cgroup_tree() {
  local d
  [[ -d "$1" ]] || return 0
  while IFS= read -r d; do echo 0 >"$d/cgroup.freeze" 2>/dev/null; echo 1 >"$d/cgroup.kill" 2>/dev/null || true; done < <(find "$1" -depth -type d 2>/dev/null)
  sleep 0.2
  while IFS= read -r d; do
    for _ in $(seq 20); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done
    rmdir "$d" 2>/dev/null || true
  done < <(find "$1" -depth -type d 2>/dev/null)
}
cleanup() {
  stop_daemon
  # C4P_KEEP_LOG=<file>: keep the daemon log (debugging).
  [[ -n ${C4P_KEEP_LOG:-} && -n ${logf:-} && -f $logf ]] && cp "$logf" "$C4P_KEEP_LOG"
  [[ $cg_owned -eq 1 && -d "$cg_base" ]] && kill_cgroup_tree "$cg_base"
  local m
  while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  [[ -n "$fake_dir" ]] && rm -rf "$fake_dir"
  if [[ $sb_created -eq 1 ]]; then pkill -KILL -u "$sb" 2>/dev/null; sleep 0.2; userdel "$sb" 2>/dev/null || echo "t_c4park: could not delete $sb" >&2; fi
}
trap cleanup EXIT

# ---- helper binary ----
HOG="${C4P_HOG:-}"
if [[ -z "$HOG" ]]; then
  command -v zig >/dev/null || { echo "1..0 # SKIP no zig (helper build)"; exit 0; }
  (cd "$work" && cp "$HOG_SRC" hog.zig && zig build-exe -j1 -target x86_64-linux-musl -OReleaseSmall hog.zig >build.log 2>&1) || { echo "Bail out! helper build: $(tail -5 "$work/build.log")"; exit 1; }
  HOG="$work/hog"
fi

if [[ $is_root -eq 1 ]]; then
  sb="ptc4psb$$"; sb="${sb:0:31}"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
  sb_created=1
  # Fake agent CLI where every dir on its path is root-owned, not o+w.
  fake_dir="$(mktemp -d /var/lib/pelican-test-c4park-XXXX)" && chmod 755 "$fake_dir" && cp "$HOG" "$fake_dir/claude" && chmod 755 "$fake_dir/claude"
fi
swap_free_kb="$(awk '/^SwapFree:/ {print $2}' /proc/meminfo)"
echo "# t_c4park: uid=$(id -u) work=$work swapfree=${swap_free_kb}kB binary=$PELICAN"

export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR" "$PELICAN_DATA_DIR"
PREFETCH=true
write_config() {
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[host]
memory = "256MiB"

[runtime]
max_active_instances = 6

[instance]
memory_min = "32MiB"
memory_default = "240MiB"
memory_max = "240MiB"
memory_elastic = false
swap_max = "512MiB"

[scheduler]
memory_high_watermark = 0.97
memory_low_watermark = 0.9

[hibernation]
idle_timeout = "10m"

[governor]
park_after = "2s"
reclaim_after = "4s"
prefetch = $PREFETCH
no_park = ["keep-*"]

[agents]
claude = "${fake_dir:+$fake_dir/claude}"
turn_timeout = "30s"
EOF
  # A turn needs a credential file even for the fake CLI (it never calls out).
  if [[ -n $fake_dir ]]; then
    printf 'sk-ant-fake-%s-c4park\n' "$$" >"$PELICAN_CONFIG_DIR/claude.key"; chmod 600 "$PELICAN_CONFIG_DIR/claude.key"
    printf '\n[agents.creds]\nclaude_api_key_file = "%s"\n' "$PELICAN_CONFIG_DIR/claude.key" >>"$PELICAN_CONFIG_DIR/pelican.toml"
  fi
  [[ $is_root -eq 1 ]] && printf '\n[security]\nsandbox_user = "%s"\n' "$sb" >>"$PELICAN_CONFIG_DIR/pelican.toml"
  return 0
}
write_config
dargs=(daemon --foreground)
[[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg_base")
logf="$work/daemon-c4park.log"
if [[ $is_root -eq 0 && -n "$cg_base" ]]; then
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs" && shift && exec "$@"' _ "$cg_base" "$PELICAN" "${dargs[@]}" >"$logf" 2>&1 </dev/null &
else
  "$PELICAN" "${dargs[@]}" >"$logf" 2>&1 </dev/null &
fi
daemon_pid=$!
up=0
for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
[[ $up -eq 1 ]] && ok "daemon up" || { notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; }

grp() { find "$cg_base" -maxdepth 2 -type d -name "i-$1" 2>/dev/null | head -1; }
cgread() { local g; g="$(grp "$1")"; [[ -n $g ]] && cat "$g/$2" 2>/dev/null || echo none; }
state_of() { P status "$1" 2>/dev/null | awk '/^state:/ {print $2}'; }
wait_state() { # $1 instance, $2 state, $3 seconds
  local i
  for i in $(seq $(($3 * 10))); do [[ "$(state_of "$1")" == "$2" ]] && return 0; sleep 0.1; done
  return 1
}
now_ms() { date +%s%3N; }

if grep -q "cgroup: own cgroup is not delegated" "$logf"; then
  skip "rootless without cgroup delegation: no instance cgroup, nothing to freeze (park needs Delegate=yes)"
  echo "1..$n"; exit $((failed > 0))
fi
P image create minimal >/dev/null 2>&1 || P image list 2>/dev/null | grep -q minimal || diag "image create minimal failed"

out="$(P spawn p1 --image minimal -- /bin/sh -c 'cd /workspace 2>/dev/null; while [ ! -x ./hog ]; do sleep 0.2; done; exec ./hog 192 .' 2>&1)" || { notok "spawn p1"; diag "$out"; }
ws="$PELICAN_DATA_DIR/instances/p1/workspace"
for _ in $(seq 50); do [[ -d "$ws" ]] && break; sleep 0.1; done
cp "$HOG" "$ws/hog.tmp" && chmod 755 "$ws/hog.tmp" && mv "$ws/hog.tmp" "$ws/hog"
[[ $is_root -eq 1 ]] && chown -R "$sb:" "$ws" 2>/dev/null
for _ in $(seq 150); do [[ -f "$ws/ready" ]] && break; sleep 0.1; done
if [[ -f "$ws/ready" ]]; then ok "192 MiB process filled its memory"; else notok "process ready"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi

if [[ -z "$(grp p1)" ]]; then
  skip "no instance cgroup (rootless without delegation): nothing to freeze"
  echo "1..$n"; exit $((failed > 0))
fi
res0="$(cgread p1 memory.current)"
diag "resident before park: $((res0 >> 20)) MiB"

# ---- parked: frozen only ----
if wait_state p1 parked 15; then ok "idle 2s: state parked"; else notok "parked"; diag "$(P status p1 2>&1)"; diag "$(grep park "$logf" | tail -5)"; fi
[[ "$(cgread p1 cgroup.freeze)" == 1 ]] && ok "cgroup.freeze = 1 while parked" || notok "frozen (cgroup.freeze=$(cgread p1 cgroup.freeze))"

reclaim_cycle() { # waits for reclaimed
  wait_state p1 reclaimed 20 || return 1
  return 0
}
K=0
wake_cycle() { # sets WK (go index); the instance.woken event lands in $work/woken.$WK
  K=$((K + 1)); WK=$K
  P await instance.woken --timeout 30s >"$work/woken.$K" 2>&1 & local ap=$!
  sleep 0.3
  : >"$ws/go.$K"
  P resume p1 >"$work/resume.$K" 2>&1
  wait "$ap"
  for _ in $(seq 1200); do [[ -f "$ws/done.$K" ]] && break; sleep 0.025; done
  grep -q '^ok' "$ws/done.$K" 2>/dev/null
}
# Wake cost without CLI or poll latency: wake_ms (request -> thawed, from
# the event) + the program's own time to touch all of its memory again.
wake_cost() { # $1 event file, $2 go index
  local w t
  w="$(grep -o '"wake_ms":[0-9]*' "$1" | head -1 | cut -d: -f2)"
  t="$(awk '/^ok/ {print $2}' "$ws/done.$2" 2>/dev/null)"
  [[ -n $w && -n $t ]] && echo $((w + t))
}
median() { printf '%s\n' "$@" | sort -n | awk '{a[NR]=$1} END {print a[int((NR + 1) / 2)]}'; }
# Prefetch (process_madvise on another process) needs CAP_SYS_NICE in the
# daemon, not uid 0: read its effective capabilities.
cap_eff="$(awk '/^CapEff:/ {print $2}' "/proc/$daemon_pid/status" 2>/dev/null)"
has_nice=0; [[ -n $cap_eff ]] && (( (16#$cap_eff >> 23) & 1 )) && has_nice=1
diag "daemon CapEff=$cap_eff CAP_SYS_NICE=$has_nice"

if [[ "${swap_free_kb:-0}" -lt 400000 ]]; then
  skip "host swap free < 400 MB: reclaim and prefetch not tested"
else
  # ---- reclaimed ----
  if reclaim_cycle; then
    res1="$(cgread p1 memory.current)"; sw1="$(cgread p1 memory.swap.current)"
    diag "reclaimed: resident $((res1 >> 20)) MiB, swap $((sw1 >> 20)) MiB"
    if [[ $res1 -lt $((res0 / 4)) ]]; then ok "reclaimed: resident dropped ($((res0 >> 20)) -> $((res1 >> 20)) MiB)"; else notok "resident dropped ($res0 -> $res1)"; fi
    st="$(P status p1 2>&1)"; grep -q '^state: *reclaimed' <<<"$st" && ok "status shows reclaimed" || { notok "status reclaimed"; diag "$st"; }
  else notok "reclaimed"; diag "$(grep park "$logf" | tail -5)"; fi
  P list 2>&1 | grep -q 'p1 .*reclaimed' && ok "list shows reclaimed" || { notok "list reclaimed"; diag "$(P list 2>&1)"; }
  # Reclaim runs in chunks fitted to a per-pass time budget (20 ms of
  # memory.reclaim writes at the measured rate): the longest pass the daemon
  # measured stays near the budget (the old single 256 MiB write took ~1 s).
  lp="$(grep -o 'longest pass [0-9]* ms' "$logf" | awk '{print $3}' | sort -n | tail -1)"
  # One kernel write can run past the 20 ms budget (observed up to ~150 ms
  # for a few MiB here), so the bound asserted is budget + one write.
  if [[ -n $lp && $lp -le 250 ]]; then ok "reclaim never stalls the loop: longest pass $lp ms (<= 250)"; else notok "reclaim pass bound (longest pass: ${lp:-none} ms)"; diag "$(grep 'reclaimed' "$logf" | tail -3)"; fi

  # ---- wake with prefetch (first run: payload checks) ----
  wake_cycle; rc=$?; k1=$WK; ev1="$work/woken.$k1"
  [[ $rc -eq 0 ]] && ok "woken with prefetch: memory intact ($(cat "$ws/done.$k1"))" || { notok "state intact after prefetch wake"; diag "$(cat "$ws/done.$k1" 2>&1)"; }
  if [[ $has_nice -eq 0 ]]; then
    grep -q 'prefetch refused' "$logf" && ok "no CAP_SYS_NICE: prefetch refused by the kernel, said in the log" || { notok "prefetch refusal logged"; diag "$(grep park "$logf" | tail -5)"; }
  fi
  if grep -q "\"prefetch\":$([[ $has_nice -eq 1 ]] && echo true || echo false)" "$ev1" && grep -q '"wake_ms":' "$ev1" && grep -q '"reclaimed":true' "$ev1"; then
    ok "instance.woken carries wake_ms, reclaimed, prefetch (= advice succeeded)"
  else notok "instance.woken payload"; diag "$(cat "$ev1")"; fi
  diag "resume said: $(cat "$work/resume.$k1")"
  [[ "$(cgread p1 cgroup.freeze)" == 0 ]] && ok "thawed after wake" || notok "thawed (cgroup.freeze=$(cgread p1 cgroup.freeze))"
  hi="$(cgread p1 memory.high)"
  if [[ $hi == max || $hi -ge $((res0 * 9 / 10)) ]]; then ok "memory.high back at the live share after wake ($hi)"; else notok "memory.high after wake ($hi < resident before park $res0)"; fi

  # ---- prefetch vs plain wake: alternate, same reclaim state, medians ----
  if [[ $has_nice -eq 0 ]]; then
    skip "prefetch vs plain wake timing: the daemon has no CAP_SYS_NICE (no prefetch)"
  else
    costs_p=() costs_n=() intact=1 runs=0
    for mode in false true false true false; do
      PREFETCH=$mode; write_config; P config reload >/dev/null 2>&1
      reclaim_cycle || { diag "not reclaimed for run $runs ($mode)"; continue; }
      r="$(cgread p1 memory.current)"
      [[ $r -lt $((res0 / 4)) ]] || { diag "run skipped: resident $((r >> 20)) MiB, not fully reclaimed"; continue; }
      wake_cycle || intact=0
      c="$(wake_cost "$work/woken.$WK" "$WK")"
      [[ -n $c ]] || { diag "no cost for run $WK"; continue; }
      runs=$((runs + 1))
      if [[ $mode == true ]]; then costs_p+=("$c"); else costs_n+=("$c"); fi
    done
    costs_p+=("$(wake_cost "$ev1" "$k1")")
    [[ $intact -eq 1 ]] && ok "memory intact after every timed wake" || notok "memory intact after timed wakes"
    diag "wake cost (wake_ms + touch_ms): prefetch ${costs_p[*]}; plain ${costs_n[*]}"
    if [[ ${#costs_p[@]} -ge 2 && ${#costs_n[@]} -ge 2 ]]; then
      mp="$(median "${costs_p[@]}")" mn="$(median "${costs_n[@]}")"
      if [[ $mp -lt $mn ]]; then ok "prefetch wake median $mp ms < plain wake median $mn ms"; else notok "prefetch wake median $mp ms < plain wake median $mn ms"; fi
    else notok "not enough timed wakes (prefetch ${#costs_p[@]}, plain ${#costs_n[@]})"; fi
    PREFETCH=true; write_config; P config reload >/dev/null 2>&1
  fi
fi

# ---- exec into a group frozen by someone else is refused ----
exec_frozen_check() { # $1 instance (not parked)
  local g; g="$(grp "$1")"
  [[ -n $g ]] || { skip "no group for $1"; return; }
  echo 1 >"$g/cgroup.freeze"
  for _ in $(seq 20); do grep -q '^frozen 1' "$g/cgroup.events" && break; sleep 0.05; done
  local before; before="$(wc -l <"$g/cgroup.procs")"
  local out; out="$(P exec "$1" -- /bin/true 2>&1)"; local rc=$?
  local after; after="$(wc -l <"$g/cgroup.procs")"
  echo 0 >"$g/cgroup.freeze"
  if [[ $rc -ne 0 && $out == *"could not be woken"* && $after -eq $before ]]; then ok "exec into a group frozen by someone else refused, nothing launched"; else notok "exec into a foreign-frozen group (rc=$rc procs $before -> $after)"; diag "$out"; fi
}

# ---- separate owners: storage freeze vs park freeze ----
# Park p1 again (a live, idle program), then simulate the storage owner via
# the daemon's own path: a storage_max below its usage freezes it for storage.
if wait_state p1 parked 15 || wait_state p1 reclaimed 1; then
  dd if=/dev/zero of="$ws/fill" bs=1M count=24 status=none 2>/dev/null
  sed -i 's/^swap_max = .*/swap_max = "512MiB"\nstorage_max = "16MiB"/' "$PELICAN_CONFIG_DIR/pelican.toml"
  P await instance.storage_exceeded --timeout 30s >"$work/ex.out" 2>&1 & ap=$!
  sleep 0.3; P config reload >/dev/null 2>&1; wait "$ap"; arc=$?
  [[ $arc -eq 0 ]] && ok "storage over its limit while parked" || { notok "storage_exceeded while parked"; diag "$(cat "$work/ex.out")"; }
  out="$(P resume p1 2>&1)"
  sleep 0.5
  if [[ "$(cgread p1 cgroup.freeze)" == 1 ]]; then ok "wake does not thaw a storage freeze (separate owners)"; else notok "storage freeze kept after wake (cgroup.freeze=$(cgread p1 cgroup.freeze))"; diag "$out"; fi
  if [[ $out == *"still frozen by storage limit"* && $out != *woken* ]]; then ok "resume says 'still frozen by storage limit', not woken"; else notok "resume message with a storage co-owner"; diag "$out"; fi
  rm -f "$ws/fill"
  P await instance.storage_ok --timeout 30s >"$work/okst.out" 2>&1 & ap=$!
  sleep 0.3; P config reload >/dev/null 2>&1; wait "$ap"
  # The thaw is in the log: the same tick may park it again (still idle
  # past park_after), so cgroup.freeze alone can read 1 again at once.
  for _ in $(seq 30); do grep -q 'storage: p1: thawed' "$logf" && break; sleep 0.1; done
  grep -q 'storage: p1: thawed' "$logf" && ok "storage release thaws once park no longer holds it" || { notok "thawed after storage release"; diag "$(grep -E 'storage|park' "$logf" | tail -6)"; }
  # Parked again, then storage freezes and releases: park still holds it.
  if wait_state p1 parked 15 || wait_state p1 reclaimed 1; then
    dd if=/dev/zero of="$ws/fill" bs=1M count=24 status=none 2>/dev/null
    P await instance.storage_exceeded --timeout 30s >/dev/null 2>&1 & ap=$!; sleep 0.3; P config reload >/dev/null 2>&1; wait "$ap"
    rm -f "$ws/fill"
    P await instance.storage_ok --timeout 30s >/dev/null 2>&1 & ap=$!; sleep 0.3; P config reload >/dev/null 2>&1; wait "$ap"
    sleep 0.5
    s="$(state_of p1)"
    if [[ "$(cgread p1 cgroup.freeze)" == 1 && ( $s == parked || $s == reclaimed ) ]]; then ok "storage release leaves a parked instance frozen (park still owns it)"; else notok "parked kept after storage release (freeze=$(cgread p1 cgroup.freeze) state=$s)"; fi
  else notok "parked again for the owner test"; fi
  sed -i '/^storage_max = /d' "$PELICAN_CONFIG_DIR/pelican.toml"; P config reload >/dev/null 2>&1
else notok "parked again for the owner test"; fi

# ---- opt-out ----
P spawn keep-1 --image minimal -- /bin/sh -c 'while :; do sleep 60; done' >/dev/null 2>&1
sleep 4
s="$(state_of keep-1)"
[[ $s != parked && $s != reclaimed && "$(cgread keep-1 cgroup.freeze)" == 0 ]] && ok "no_park opt-out: keep-1 stays live ($s)" || notok "opt-out (state=$s)"
exec_frozen_check keep-1

# ---- turns are never parked mid-turn ----
if [[ $is_root -eq 1 ]]; then
  P image create host >/dev/null 2>&1 || true
  if P spawn a1 --agent claude >"$work/a1.spawn" 2>&1; then
    P turn a1 "c4park-turn" >"$work/a1.turn" 2>&1 & tp=$!
    bad=0 seen=0
    for _ in $(seq 50); do
      kill -0 "$tp" 2>/dev/null || break
      grep -q "^populated 1" <<<"$(cgread a1 cgroup.events)" && seen=1   # dx-env: the turn runs in a leaf t-<session>-<seq>
      s="$(state_of a1)"; f="$(cgread a1 cgroup.freeze)"
      [[ $s == parked || $s == reclaimed || $f == 1 ]] && bad=1
      sleep 0.1
    done
    wait "$tp"; trc=$?
    if [[ $trc -ne 0 ]]; then notok "turn failed (rc=$trc)"; diag "$(head -c 400 "$work/a1.turn")"
    elif [[ $seen -eq 1 && $bad -eq 0 ]]; then ok "a 6 s turn (> park_after) is never parked (turn rc=$trc)"
    elif [[ $seen -eq 0 ]]; then notok "the fake agent turn never showed a process"; diag "$(head -c 200 "$work/a1.turn")"
    else notok "turn parked mid-turn"; fi
    ! grep -q 'park: a1: parked' "$logf" && ok "no park of the agent instance in the log" || notok "agent instance parked"
    # A turn entering a group that is already frozen (here by someone else)
    # is refused; nothing is started in it.
    g="$(grp a1)"
    if [[ -n $g ]]; then
      echo 1 >"$g/cgroup.freeze"
      out="$(P turn a1 "c4park-frozen" 2>&1)"; trc=$?
      procs="$(wc -l <"$g/cgroup.procs")"
      echo 0 >"$g/cgroup.freeze"
      if [[ $trc -ne 0 && $out == *"could not be woken"* && $procs -eq 0 ]]; then ok "a turn into a frozen group is refused, nothing launched"; else notok "turn into a frozen group (rc=$trc procs=$procs)"; diag "$out"; fi
    else skip "no a1 group between turns"; fi
  else skip "spawn --agent failed: $(head -c 200 "$work/a1.spawn")"; fi
else
  skip "turn check runs as root (fake agent CLI must sit on a root-owned path)"
fi

# ---- a parked program that dies is parked no more ----
if wait_state p1 parked 15 || wait_state p1 reclaimed 1; then
  g="$(grp p1)"
  while read -r pid; do kill -KILL "$pid" 2>/dev/null; done <"$g/cgroup.procs"
  gone=0
  for _ in $(seq 50); do
    s="$(state_of p1)"
    [[ $s != parked && $s != reclaimed && "$(cgread p1 cgroup.freeze)" != 1 ]] && { gone=1; break; }
    sleep 0.1
  done
  if [[ $gone -eq 1 ]] && grep -q 'park: p1: program gone' "$logf"; then ok "killed while parked: not parked, group thawed ($s)"; else notok "parked program killed (state=$s freeze=$(cgread p1 cgroup.freeze))"; diag "$(grep -E 'p1' "$logf" | tail -4)"; fi
else notok "parked again for the exit test"; fi

# ---- events in the journal / log ----
# Governor decisions with their inputs (PSI, watermark): the evidence when a
# park or wake step lost its instance to a pressure eviction.
diag "$(grep -E 'governor: (evict|memory psi)' "$logf" | head -12)"
grep -q 'park: p1: parked' "$logf" && grep -q 'park: p1: woken' "$logf" && ok "daemon log records park and wake" || notok "daemon log park/wake lines"

out="$(P destroy p1 2>&1)"; [[ $? -eq 0 ]] && ok "destroy the instance" || { notok "destroy p1"; diag "$out"; }
P destroy keep-1 >/dev/null 2>&1; P destroy a1 >/dev/null 2>&1
echo "1..$n"
exit $((failed > 0))
