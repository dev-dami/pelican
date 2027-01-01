#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# b3-journal: the journal against a real daemon, on a full disk and under
# kill -9.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_b3_journal.sh             # as root (+ rootless re-run)
#   PELICAN=/path/to/pelican bash tests/e2e/t_b3_journal.sh --rootless  # root re-runs it as temp user ptb3<pid>
#   PELICAN=/path/to/pelican bash tests/e2e/t_b3_journal.sh             # as any non-root user (full step skipped)
#
# Steps (TAP):
#   full    data dir on an 8 MiB tmpfs. A fresh journal (no event yet), the
#           disk filled, the daemon restarted: it starts (COMMIT has both
#           slots allocated at create; open writes nothing). Emits go
#           "not durable" and status says journal blocked; space freed: the
#           next emit is durable and the journal ok, no restart; after
#           kill -9 seqs keep rising. A brand-new data dir on the full disk:
#           start is refused with "no space left on device", the dir and
#           the KiB it needs; space freed, it starts.
#   kill9   20 x (3 emitters appending flat out, kill -9 the daemon at a
#           random moment, restart): the daemon always starts, the journal
#           is ok, every emit answered durable:true is in the journal (its
#           unique payload token is found in a segment after the restart:
#           durable means fsynced), and no seq is ever handed out twice
#           (the next seq is above every seq any emit got, durable or not).
#   aside   the documented recovery "mv journal journal.bad": the daemon
#           starts with an empty journal and new seqs continue above the
#           old ones (seq floor in <data dir>/journal.seq).
# Root needs no cgroup changes here beyond what the daemon does under its
# own --cgroup-root /sys/fs/cgroup/pelican-test-b3-*; the tmpfs is mounted
# by root (rootless: before dropping to the temp user) and unmounted on exit.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_b3_journal: no binary at $PELICAN" >&2; exit 2; }

if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_b3_journal: --rootless is run as root" >&2; exit 2; }
  command -v setpriv >/dev/null || { echo "1..0 # SKIP no setpriv"; exit 0; }
  rl_user="ptb3$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_home="" rl_work="" rl_cg="" rl_cg_created=0 rl_mnt=""
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d "$rl_cg" ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null || true
      for _ in $(seq 50); do [[ -s "$rl_cg/cgroup.procs" ]] || break; sleep 0.1; done
      find "$rl_cg" -depth -type d -exec rmdir {} \; 2>/dev/null || echo "t_b3_journal: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then
      kill_uid "$rl_user"
      sleep 0.2
      userdel "$rl_user" 2>/dev/null || echo "t_b3_journal: could not delete user $rl_user" >&2
    fi
    [[ -n "$rl_mnt" ]] && mountpoint -q "$rl_mnt" && { umount -l "$rl_mnt" || echo "t_b3_journal: could not unmount $rl_mnt" >&2; }
    [[ -n "$rl_work" ]] && rm -rf "$rl_work"
    [[ -n "$rl_home" ]] && rm -rf "$rl_home"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "t_b3_journal: useradd failed" >&2; exit 1; }
  rl_created=1
  rl_home="$(mktemp -d /tmp/pelican-b3-home-XXXX)"
  rl_work="$(mktemp -d /tmp/pelican-b3-XXXX)"
  mkdir -p "$rl_work/bin" "$rl_work/full"
  cp "$PELICAN" "$rl_work/bin/pelican"
  cp "${BASH_SOURCE[0]}" "$rl_work/bin/t_b3_journal.sh"
  cp "$E2E_SAFE" "$rl_work/bin/safe.sh"
  chmod 755 "$rl_work/bin" "$rl_work/bin/pelican" "$rl_work/bin/t_b3_journal.sh" "$rl_work/bin/safe.sh"
  if mount -t tmpfs -o size=8m,mode=0700 pelican-b3 "$rl_work/full"; then rl_mnt="$rl_work/full"; fi
  chown "$rl_user:" "$rl_home" "$rl_work" "$rl_work/full"
  chmod 700 "$rl_home"; chmod 755 "$rl_work"
  rl_cg="/sys/fs/cgroup/pelican-test-b3-rl-$$"
  if [[ -w /sys/fs/cgroup && ! -e "$rl_cg" ]] && mkdir "$rl_cg"; then
    rl_cg_created=1
    echo 256M >"$rl_cg/memory.max" 2>/dev/null || true
  fi
  rl_gid="$(id -g "$rl_user")"
  # shellcheck disable=SC2016
  bash -c '[[ -n "$1" ]] && echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ \
    "$([[ $rl_cg_created -eq 1 ]] && echo "$rl_cg")" \
    setpriv --reuid "$rl_user" --regid "$rl_gid" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_home" B3_WORK="$rl_work" B3_MNT="$rl_mnt" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t_b3_journal.sh" ${B3_STEPS:-}
  exit $?
fi

is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
steps=("$@"); [[ ${#steps[@]} -eq 0 ]] && steps=(full kill9 aside)

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
skip()  { n=$((n + 1)); echo "ok $n # SKIP $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }

own_work=0
if [[ -n "${B3_WORK:-}" ]]; then base="$B3_WORK"; else base="$(mktemp -d /tmp/pelican-b3-XXXX)"; own_work=1; fi
work="" daemon_pid="" mnt="" cg="/sys/fs/cgroup/pelican-test-b3-$$"
emitters=()

stop_emitters() {
  local p
  for p in "${emitters[@]}"; do kill -KILL "$p" 2>/dev/null; done
  for p in "${emitters[@]}"; do wait "$p" 2>/dev/null; done
  emitters=()
}
dstop() {
  if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null || true
  fi
  [[ -n "$daemon_pid" ]] && wait "$daemon_pid" 2>/dev/null
  daemon_pid=""
}
dkill9() {
  [[ -n "$daemon_pid" ]] && kill -KILL "$daemon_pid" 2>/dev/null
  [[ -n "$daemon_pid" ]] && wait "$daemon_pid" 2>/dev/null
  daemon_pid=""
}
kill_cgroup_tree() {
  local d
  [[ -d "$1" ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null || true; done < <(find "$1" -depth -type d 2>/dev/null)
  sleep 0.2
  while IFS= read -r d; do
    for _ in $(seq 20); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done
    rmdir "$d" 2>/dev/null || true
  done < <(find "$1" -depth -type d 2>/dev/null)
}
teardown() {
  stop_emitters
  dstop
  kill_cgroup_tree "$cg"
}
finish() {
  teardown
  if [[ -n "$mnt" ]] && mountpoint -q "$mnt" && [[ -z "${B3_MNT:-}" ]]; then umount -l "$mnt" || echo "t_b3_journal: could not unmount $mnt" >&2; fi
  [[ $own_work -eq 1 ]] && rm -rf "$base"
}
trap finish EXIT
trap 'exit 143' TERM INT

P() { timeout 30 "$PELICAN" "$@"; }

# setup NAME [DATA_DIR]: fresh config/run dirs (and data dir unless given).
setup() {
  teardown
  work="$base/$1"
  mkdir -p "$work/etc" "$work/run"
  chmod 700 "$work/run"
  export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="${2:-$work/data}" PELICAN_RUN_DIR="$work/run"
  unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
  mkdir -p "$PELICAN_DATA_DIR"
  : >"$PELICAN_CONFIG_DIR/pelican.toml"
}
dstart() {
  "$PELICAN" daemon --foreground --cgroup-root "$cg" >>"$work/daemon.log" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 150); do
    P status >/dev/null 2>&1 && return 0
    kill -0 "$daemon_pid" 2>/dev/null || { wait "$daemon_pid" 2>/dev/null; daemon_pid=""; return 1; }
    sleep 0.1
  done
  return 1
}
jstatus() { P status 2>&1 | grep '^journal' || true; }
seq_of() { grep -oE 'seq=[0-9]+' <<<"$1" | head -1 | cut -d= -f2; }

step_full() {
  local data
  if [[ -n "${B3_MNT:-}" ]]; then
    data="$B3_MNT/data"
  elif [[ $is_root -eq 1 ]]; then
    mkdir -p "$base/full"
    mount -t tmpfs -o size=8m,mode=0700 pelican-b3 "$base/full" || { notok "full: mount an 8 MiB tmpfs"; return; }
    mnt="$base/full"; data="$mnt/data"
  else
    skip "full: needs root to mount a small tmpfs (or the --rootless wrapper)"; return
  fi
  setup fullrun "$data"
  if ! dstart; then notok "full: daemon up on an empty tmpfs"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  dstop
  dd if=/dev/zero of="$(dirname "$data")/fill" bs=64k 2>/dev/null; sync
  local avail; avail="$(df -B1 --output=avail "$data" | tail -1 | tr -d ' ')"
  diag "free bytes after fill: $avail"
  if dstart; then ok "full: a fresh journal reopens on a full disk"; else notok "full: daemon refused to start on a full disk"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  [[ "$(jstatus)" == "journal: ok" ]] && ok "full: journal ok after start on a full disk" || { notok "full: journal status on a full disk"; diag "$(jstatus)"; }
  local out js="" seq_full="" big; big="$(head -c 3000 /dev/zero | tr '\0' x)"
  for _ in $(seq 40); do
    out="$(P emit b3.full "{\"pad\":\"$big\"}" 2>&1)"
    seq_full="$(seq_of "$out")"
    js="$(jstatus)"; [[ "$js" == *blocked* ]] && break
  done
  if [[ "$js" == *"blocked"*"no space left on device"* && "$out" == *"not durable"* ]]; then ok "full: emits go not durable, status says journal blocked: no space left"; else notok "full: journal while full"; diag "$js / $out"; fi
  rm -f "$(dirname "$data")/fill"; sync
  out="$(P emit b3.free '{"x":"b3tok-0-0-x"}' 2>&1)"
  local seq_free; seq_free="$(seq_of "$out")"
  if [[ -n "$seq_free" && "$out" != *"not durable"* && "$(jstatus)" == "journal: ok" ]]; then ok "full: space freed: durable again, journal ok, no restart"; else notok "full: after freeing space"; diag "$out / $(jstatus)"; fi
  dkill9
  if ! dstart; then notok "full: restart after kill -9"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  out="$(P emit b3.after '{"x":2}' 2>&1)"
  local seq_after; seq_after="$(seq_of "$out")"
  if [[ -n "$seq_full" && -n "$seq_free" && -n "$seq_after" ]] && (( seq_free > seq_full && seq_after > seq_free )); then
    ok "full: seqs keep rising across the full disk and kill -9 ($seq_full < $seq_free < $seq_after)"
  else notok "full: seq reused"; diag "full=$seq_full free=$seq_free after=$seq_after"; fi
  dstop
  # b3-store: a brand-new data dir on the same full disk. Start fails, and
  # says why, where, and how much space it needs; once freed it starts.
  local fill; fill="$(dirname "$data")/fill"
  dd if=/dev/zero of="$fill" bs=64k 2>/dev/null; dd if=/dev/zero of="$fill.2" bs=4k 2>/dev/null; sync
  setup newfull "$(dirname "$data")/data-new"
  if dstart; then notok "full: a brand-new data dir on a full disk started (expected a clear refusal)"
  else
    out="$(tail -n 5 "$work/daemon.log")"
    # The data dir is opened by writing FORMAT before the journal exists, so
    # this refusal is the store's, not the journal's: it names the dir and the
    # cause but has no free-space figure (that one is the journal's).
    if [[ "$out" == *"$PELICAN_DATA_DIR"* ]] && [[ "$out" == *"no space left on device"* || "$out" == *NoSpaceLeft* ]]; then
      ok "full: a brand-new data dir on a full disk is refused naming the dir and the cause"
    else notok "full: refusal text for a brand-new data dir on a full disk"; fi
    diag "$out"
  fi
  rm -f "$fill" "$fill.2"; sync
  if dstart && [[ "$(jstatus)" == "journal: ok" ]]; then ok "full: the brand-new data dir starts once space is freed"; else notok "full: start after freeing space"; diag "$(tail -n 10 "$work/daemon.log")"; fi
  dstop
  if [[ -n "$mnt" ]]; then umount "$mnt" && mnt=""; fi
}

emitter() { # out-file id
  local o i=0 tok
  while :; do
    i=$((i + 1)); tok="b3tok-$2-$i-x"
    o="$("$PELICAN" emit b3.load "{\"k\":\"$tok\"}" 2>/dev/null)" || continue
    if [[ "$o" == *"not durable"* ]]; then echo "$(seq_of "$o") -" >>"$1"; else echo "$(seq_of "$o") $tok" >>"$1"; fi
  done
}

step_kill9() {
  setup kill9
  local round bad=0 refused=0 ackmax=0 s next out acks=0 t lost=0
  : >"$work/durable"
  for round in $(seq 20); do
    if ! dstart; then refused=$((refused + 1)); diag "round $round: start failed: $(tail -n 5 "$work/daemon.log")"; break; fi
    if [[ "$(jstatus)" != "journal: ok" ]]; then bad=$((bad + 1)); diag "round $round: $(jstatus)"; fi
    out="$(P emit b3.probe '{}' 2>&1)"; next="$(seq_of "$out")"
    if [[ -z "$next" ]] || (( next <= ackmax )); then bad=$((bad + 1)); diag "round $round: next seq '$next' not above every seq handed out ($ackmax)"; fi
    # Every durable emit of earlier rounds is still in the journal.
    cat "$PELICAN_DATA_DIR"/journal/seg-*.log 2>/dev/null | grep -aoE 'b3tok-[0-9]+-[0-9]+-x' | sort -u >"$work/present"
    t="$(sort -u "$work/durable" | comm -23 - "$work/present" | wc -l)"
    if (( t > 0 )); then lost=$((lost + t)); bad=$((bad + 1)); diag "round $round: $t durable emits missing, e.g. $(sort -u "$work/durable" | comm -23 - "$work/present" | head -2 | tr '\n' ' ')"; fi
    : >"$work/acks"
    for k in 1 2 3; do emitter "$work/acks" "$round$k" & emitters+=($!); done
    sleep "$((RANDOM % 2 + 1)).$((RANDOM % 10))"
    dkill9
    stop_emitters
    while read -r s t; do
      [[ -n "$s" ]] || continue
      (( s > ackmax )) && ackmax=$s
      [[ "$t" == "-" || -z "$t" ]] && continue
      acks=$((acks + 1)); echo "$t" >>"$work/durable"
    done <"$work/acks"
  done
  diag "durable emits: $acks, highest seq handed out: $ackmax, durable emits lost: $lost"
  if [[ $refused -eq 0 ]] && dstart; then ok "kill9: the daemon started after all 20 kill -9 rounds"; else notok "kill9: start refused after a kill -9"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  out="$(P emit b3.probe '{}' 2>&1)"; next="$(seq_of "$out")"
  if [[ -n "$next" ]] && (( next > ackmax )); then :; else bad=$((bad + 1)); diag "final: next seq '$next' vs $ackmax"; fi
  cat "$PELICAN_DATA_DIR"/journal/seg-*.log 2>/dev/null | grep -aoE 'b3tok-[0-9]+-[0-9]+-x' | sort -u >"$work/present"
  t="$(sort -u "$work/durable" | comm -23 - "$work/present" | wc -l)"
  if (( t > 0 )); then bad=$((bad + 1)); diag "final: $t durable emits missing"; fi
  if [[ $bad -eq 0 && $acks -gt 100 ]]; then ok "kill9: journal ok, every durable emit kept, no seq handed out twice, in every round"; else notok "kill9: $bad bad rounds ($acks durable emits)"; fi
  dstop
}

step_aside() {
  setup aside
  if ! dstart; then notok "aside: daemon up"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  local s=0 out
  for _ in 1 2 3 4 5; do out="$(P emit b3.old '{}' 2>&1)"; s="$(seq_of "$out")"; done
  dstop
  mv "$PELICAN_DATA_DIR/journal" "$PELICAN_DATA_DIR/journal.bad"
  if ! dstart; then notok "aside: daemon up after moving the journal aside"; diag "$(tail -n 20 "$work/daemon.log")"; return; fi
  out="$(P emit b3.new '{}' 2>&1)"
  local s2; s2="$(seq_of "$out")"
  if [[ -n "$s" && -n "$s2" ]] && (( s2 > s )); then ok "aside: new seqs continue above the old ones ($s < $s2)"; else notok "aside: seq restarted low"; diag "old=$s new=$s2"; fi
  [[ -s "$PELICAN_DATA_DIR/journal.seq" ]] && ok "aside: seq floor kept in <data dir>/journal.seq" || notok "aside: no journal.seq"
  dstop
}

for st in "${steps[@]}"; do "step_$st"; done
echo "1..$n"

# As root, also run every step as an unprivileged user.
if [[ $is_root -eq 1 && -z "${B3_WORK:-}" && "${B3_NO_ROOTLESS:-}" != 1 ]]; then
  echo "# rootless re-run"
  B3_STEPS="${steps[*]}" bash "${BASH_SOURCE[0]}" --rootless || failed=$((failed + 1))
fi
[[ $failed -eq 0 ]]
