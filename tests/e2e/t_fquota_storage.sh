#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# f-quota: instance.storage_max and host.storage enforced against a real daemon.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_fquota_storage.sh             # as root (full rung; + hard path)
#   PELICAN=/path/to/pelican bash tests/e2e/t_fquota_storage.sh --rootless  # root re-runs it as temp user ptfq<pid>
#   PELICAN=/path/to/pelican bash tests/e2e/t_fquota_storage.sh             # as any non-root user (light rung)
#
# Soft path (data dir on the host fs, no prjquota): an instance writes past a
# 20MiB storage_max -> instance.storage_exceeded, frozen (root: cgroup.freeze),
# exec/growing write refused; truncating a file -> instance.storage_ok, usable;
# over again, then a reload raising the limit -> usable; RLIMIT_FSIZE follows
# the limit; host.storage refuses a spawn once the measured total reaches it.
# Hard path (root only): a 160MiB loop-mounted ext4 with prjquota as the data
# dir -> status says hard, writes past the limit fail with EDQUOT, reload
# raises the project limit. TAP skip when the loop fs cannot be made.
#
# CLI relied on: pelican daemon --foreground [--cgroup-root DIR]; status [NAME];
# spawn NAME -- cmd; exec NAME -- cmd; write NAME PATH < data; await TOPIC
# --timeout Ns; config reload; destroy NAME; image create minimal.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_fquota: no binary at $PELICAN" >&2; exit 2; }

if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_fquota: --rootless is run as root" >&2; exit 2; }
  command -v setpriv >/dev/null || { echo "1..0 # SKIP no setpriv"; exit 0; }
  rl_user="ptfq$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_home="" rl_work="" rl_cg="" rl_cg_created=0
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d "$rl_cg" ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null || true
      for _ in $(seq 50); do [[ -s "$rl_cg/cgroup.procs" ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_fquota: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then
      kill_uid "$rl_user"
      sleep 0.2
      userdel "$rl_user" 2>/dev/null || echo "t_fquota: could not delete user $rl_user" >&2
    fi
    [[ -n "$rl_work" ]] && rm -rf "$rl_work"
    [[ -n "$rl_home" ]] && rm -rf "$rl_home"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "t_fquota: useradd failed" >&2; exit 1; }
  rl_created=1
  rl_home="$(mktemp -d /tmp/pelican-fquota-home-XXXX)"
  rl_work="$(mktemp -d /tmp/pelican-fquota-XXXX)"
  mkdir -p "$rl_work/bin"
  cp "$PELICAN" "$rl_work/bin/pelican"
  cp "${BASH_SOURCE[0]}" "$rl_work/bin/t_fquota_storage.sh"
  chmod 755 "$rl_work/bin" "$rl_work/bin/pelican" "$rl_work/bin/t_fquota_storage.sh"
  chown "$rl_user:" "$rl_home" "$rl_work"
  chmod 700 "$rl_home"; chmod 755 "$rl_work"
  rl_cg="/sys/fs/cgroup/pelican-test-fquota-rl-$$"
  if [[ -w /sys/fs/cgroup && ! -e "$rl_cg" ]] && mkdir "$rl_cg"; then
    rl_cg_created=1
    echo 256M >"$rl_cg/memory.max" 2>/dev/null || true
  fi
  rl_gid="$(id -g "$rl_user")"
  # shellcheck disable=SC2016
  bash -c '[[ -n "$1" ]] && echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ \
    "$([[ $rl_cg_created -eq 1 ]] && echo "$rl_cg")" \
    setpriv --reuid "$rl_user" --regid "$rl_gid" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_home" FQ_WORK="$rl_work" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t_fquota_storage.sh"
  exit $?
fi

is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
own_work=0
if [[ -n "${FQ_WORK:-}" ]]; then work="$FQ_WORK"; else work="$(mktemp -d /tmp/pelican-fquota-XXXX)"; own_work=1; fi
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mark="fqmark-$$-$RANDOM"
cg_base="/sys/fs/cgroup/pelican-test-fquota-$$"
daemon_pid="" sb="" sb_created=0 loop_mnt="" loop_img=""
if [[ $is_root -eq 1 ]]; then
  sb="ptfqsb$$"; sb="${sb:0:31}"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb failed"; exit 1; }
  sb_created=1
fi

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

cleanup() {
  stop_daemon
  for c in "$cg_base"-*; do [[ -d "$c" ]] && kill_cgroup_tree "$c"; done
  kill_mark "$mark"
  local m
  while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  if [[ -n "$loop_mnt" ]] && mountpoint -q "$loop_mnt"; then umount -l "$loop_mnt" 2>/dev/null || echo "t_fquota: could not unmount $loop_mnt" >&2; fi
  [[ -n "$loop_img" ]] && rm -f "$loop_img"
  if [[ $own_work -eq 1 ]]; then rm -rf "$work"; fi
  if [[ $sb_created -eq 1 ]]; then
    kill_uid "$sb"
    sleep 0.2
    userdel "$sb" 2>/dev/null || echo "t_fquota: could not delete user $sb" >&2
  fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
skip()  { n=$((n + 1)); echo "ok $n # SKIP $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 60 "$PELICAN" "$@"; }

# $1 = tag (dir under $work, cgroup suffix), $2 = data dir, $3 = storage_max, $4 = host.storage
# The hard path names its data dir with runtime.data_dir in the config, as
# INSTALL's hard-quota recipe says (jf2-root2), not PELICAN_DATA_DIR.
cfg_dd=""
start_daemon() {
  local tag="$1"
  export PELICAN_CONFIG_DIR="$work/$tag/etc" PELICAN_DATA_DIR="$2" PELICAN_RUN_DIR="$work/$tag/run"
  mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
  chmod 700 "$PELICAN_RUN_DIR" "$PELICAN_DATA_DIR"
  cfg_dd=""
  if [[ $tag == hard ]]; then cfg_dd="$2"; unset PELICAN_DATA_DIR; fi
  write_config "$3" "$4"
  local dargs=(daemon --foreground)
  [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg_base-$tag")
  logf="$work/$tag/daemon-fquota.log"
  "$PELICAN" "${dargs[@]}" >"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 100); do
    P status >/dev/null 2>&1 && return 0
    kill -0 "$daemon_pid" 2>/dev/null || break
    sleep 0.1
  done
  diag "$(tail -n 20 "$logf")"
  return 1
}

write_config() {
  {
    printf '[host]\nstorage = "%s"\n\n[instance]\nstorage_max = "%s"\n' "$2" "$1"
    [[ -n "${3:-}" ]] && printf 'inodes_max = %s\n' "$3"
    [[ $is_root -eq 1 ]] && printf '\n[security]\nsandbox_user = "%s"\n' "$sb"
    [[ -n "$cfg_dd" ]] && printf '\n[runtime]\ndata_dir = "%s"\n' "$cfg_dd"
  } >"$PELICAN_CONFIG_DIR/pelican.toml"
}

# await $1 (topic) in the background into $2; run "${@:3}"; wait. rc of await.
await_after() {
  local topic="$1" out="$2"; shift 2
  P await "$topic" --timeout 20s >"$out" 2>&1 &
  local ap=$!
  sleep 0.3
  "$@" >/dev/null 2>&1
  wait "$ap"
}

freeze_state() { # $1 = instance; prints 1/0, or "none" without a cgroup
  local f
  # The instance group itself, not one of its x-<seq> / p- / t- / init leaves (jf2-root2).
  f="$(find "$cg_base-$2" -path "*$1*" -not -path "*/i-*/*/*" -name cgroup.freeze 2>/dev/null | head -1)"
  [[ -n "$f" ]] && cat "$f" || echo none
}

echo "# t_fquota: uid=$(id -u) work=$work binary=$PELICAN"

# ============================ soft path ============================
soft="$work/soft"
if start_daemon soft "$soft/data" 20MiB 60GiB; then ok "daemon up (soft data dir)"; else notok "daemon up"; exit 1; fi
P image create minimal >/dev/null 2>&1 || P image list 2>/dev/null | grep -q minimal || diag "image create minimal failed"
st="$(P status 2>&1)"
if grep -q '^storage: soft' <<<"$st"; then ok "status reports the soft mechanism"; else notok "status reports soft"; diag "$st"; fi

revive() { P resume "$1" >/dev/null 2>&1 || true; }   # rootless: storage evicted it

out="$(P spawn q1 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)" || { notok "spawn q1"; diag "$out"; }
sleep 2.5
st="$(P status q1 2>&1)"
if grep -Eq '^storage: .* / 20MiB \(soft, scanned [0-9]+s ago\)$' <<<"$st"; then ok "status q1: storage line"; else notok "status q1: storage line"; diag "$st"; fi
lim="$(P exec q1 -- cat /proc/self/limits 2>&1 | grep 'Max file size')"
if [[ $is_root -eq 1 ]]; then
  if grep -Eq '20971520 +20971520' <<<"$lim"; then ok "RLIMIT_FSIZE soft = hard = storage_max (root: the instance cannot raise it)"; else notok "RLIMIT_FSIZE root"; diag "$lim"; fi
else
  if grep -q '20971520' <<<"$lim"; then ok "RLIMIT_FSIZE soft = storage_max"; else notok "RLIMIT_FSIZE"; diag "$lim"; fi
fi

# --- over the limit: two 12MiB files ---
await_after instance.storage_exceeded "$work/ex1.out" P exec q1 -- /bin/sh -c 'dd if=/dev/zero of=a bs=1M count=12 && dd if=/dev/zero of=b bs=1M count=12'
arc=$?
if [[ $arc -eq 0 ]] && grep -q '"q1"' "$work/ex1.out" && grep -q '"limit":20971520' "$work/ex1.out" && grep -q '"reason":"storage_max"' "$work/ex1.out"; then
  ok "instance.storage_exceeded with used/limit/reason"
else notok "instance.storage_exceeded"; diag "rc=$arc $(cat "$work/ex1.out")"; fi
st="$(P status q1 2>&1)"
if [[ $is_root -eq 1 ]]; then
  grep -q 'OVER LIMIT: frozen, exec refused (storage_max)' <<<"$st" && ok "status q1: over limit, frozen, reason" || { notok "status q1 over limit"; diag "$st"; }
  fz="$(freeze_state q1 soft)"; [[ "$fz" == 1 ]] && ok "instance cgroup frozen" || { notok "instance cgroup frozen (cgroup.freeze=$fz)"; diag "$(find "$cg_base-soft" -name cgroup.freeze -exec grep -H . {} + 2>&1)"; }
else
  grep -q 'OVER LIMIT: evicted, exec refused (storage_max)' <<<"$st" && ok "no freezer (rootless, no cgroup): evicted instead" || { notok "rootless eviction"; diag "$st"; }
  out="$(P resume q1 2>&1)"; rc=$?
  [[ $rc -ne 0 ]] && grep -q 'over its storage limit' <<<"$out" && ok "resume refused while over" || { notok "resume refused while over"; diag "rc=$rc $out"; }
fi
out="$(P exec q1 -- true 2>&1)"; rc=$?
if [[ $rc -ne 0 ]] && grep -q 'over its storage limit' <<<"$out"; then ok "exec refused with a clear message"; else notok "exec refused"; diag "rc=$rc $out"; fi
out="$(echo more | P write q1 c 2>&1)"; rc=$?
if [[ $rc -ne 0 ]] && grep -q 'storage limit' <<<"$out"; then ok "growing write refused"; else notok "growing write refused"; diag "rc=$rc $out"; fi

# --- delete (truncate through write) -> usable again ---
await_after instance.storage_ok "$work/ok1.out" P write q1 a </dev/null
arc=$?
revive q1
out="$(P exec q1 -- echo alive 2>&1)"
if [[ $arc -eq 0 && "$out" == alive ]]; then ok "truncating a file: storage_ok, exec works again"; else notok "recover by truncation"; diag "await rc=$arc $(cat "$work/ok1.out")"; diag "$out"; fi
[[ $is_root -eq 1 ]] && { fz="$(freeze_state q1 soft)"; [[ "$fz" == 0 ]] && ok "thawed" || notok "thawed (cgroup.freeze=$fz)"; }

# --- a deleted-but-open file still counts (b 12MiB + unlinked 12MiB) ---
# Rootless (no freezer) the storage stop itself evicts q1, killing the
# holder: storage_ok can come before `hibernate`, so its await starts now.
okp=""
if [[ $is_root -eq 0 ]]; then P await instance.storage_ok --timeout 40s >"$work/ok4.out" 2>&1 & okp=$!; sleep 0.3; fi
P exec q1 -- /bin/sh -c "dd if=/dev/zero of=u1 bs=1M count=12 2>/dev/null; exec 3<u1; rm u1; sleep 60; : $mark" >/dev/null 2>&1 &
bgx=$!
P await instance.storage_exceeded --timeout 20s >"$work/ex4.out" 2>&1; arc=$?
ls_out="$(P exec q1 -- ls 2>&1)"
if [[ $arc -eq 0 ]] && grep -q '"q1"' "$work/ex4.out"; then ok "a file unlinked but held open is counted"; else notok "unlinked-open counted"; diag "$(cat "$work/ex4.out")"; fi
if [[ -n "$okp" ]]; then
  P hibernate q1 >/dev/null 2>&1; wait "$okp"; arc=$?
else
  await_after instance.storage_ok "$work/ok4.out" P hibernate q1; arc=$?
fi
[[ $arc -eq 0 ]] && ok "stopping its holder frees it: storage_ok" || { notok "storage_ok after hibernate"; diag "$(cat "$work/ok4.out")"; }
# Hibernate stops every process of the instance: program, exec leaves, all.
left=""
for _ in $(seq 20); do left="$(mark_pids "$mark")"; [[ -z "$left" ]] && break; sleep 0.1; done
cgleft=""
[[ $is_root -eq 1 ]] && cgleft="$(find "$cg_base-soft" -path '*/i-q1*' -name cgroup.procs -exec cat {} + 2>/dev/null)"
[[ -z "$left" && -z "$cgleft" ]] && ok "after hibernate the instance has 0 processes (every leaf)" || { notok "processes left after hibernate"; diag "pgrep: $left cgroup: $cgleft"; }
kill "$bgx" 2>/dev/null; wait "$bgx" 2>/dev/null
revive q1

# --- inode budget ---
write_config 20MiB 60GiB 40
P config reload >/dev/null 2>&1
await_after instance.storage_exceeded "$work/ex5.out" P exec q1 -- /bin/sh -c 'mkdir m; i=0; while [ $i -lt 60 ]; do : > m/f$i; i=$((i+1)); done'
arc=$?
if [[ $arc -eq 0 ]] && grep -q '"reason":"inodes_max"' "$work/ex5.out"; then ok "instance.inodes_max enforced (soft)"; else notok "inodes_max"; diag "$(cat "$work/ex5.out")"; fi
write_config 20MiB 60GiB 1000000
await_after instance.storage_ok "$work/ok5.out" P config reload
[[ $? -eq 0 ]] && ok "raising inodes_max: storage_ok" || { notok "inodes recover"; diag "$(cat "$work/ok5.out")"; }
revive q1

# --- a tree too deep to vouch for fails closed ---
await_after instance.storage_exceeded "$work/ex6.out" P exec q1 -- /bin/sh -c 'mkdir deep && cd deep && i=0; while [ $i -lt 300 ]; do mkdir d && cd d; i=$((i+1)); done'
arc=$?
if [[ $arc -eq 0 ]] && grep -q 'deeper' "$work/ex6.out"; then ok "a too-deep tree fails closed (over, with a reason)"; else notok "deep tree fails closed"; diag "$(cat "$work/ex6.out")"; fi
await_after instance.storage_ok "$work/ok6.out" rm -rf "$soft/data/instances/q1/workspace/deep"
[[ $? -eq 0 ]] && ok "removing it: storage_ok" || { notok "deep recover"; diag "$(cat "$work/ok6.out")"; }
revive q1

# --- over again, then raise the limit with a reload ---
await_after instance.storage_exceeded "$work/ex2.out" P exec q1 -- dd if=/dev/zero of=c bs=1M count=12
arc=$?
[[ $arc -eq 0 ]] && ok "over the limit again" || { notok "over again"; diag "$(cat "$work/ex2.out")"; }
write_config 40MiB 64MiB
P await instance.storage_ok --timeout 20s >"$work/ok2.out" 2>&1 & ap=$!
sleep 0.3
P config reload >/dev/null 2>&1
# jf2-root2: the verdict follows the new limit at once, not at the next scan.
st_now="$(P status q1 2>&1)"; ex_now="$(P exec q1 -- echo now 2>&1)"
wait "$ap"; arc=$?
if ! grep -q 'OVER LIMIT' <<<"$st_now" && ! grep -q 'over its storage limit' <<<"$ex_now"; then ok "right after the reload: status not over the limit, exec not refused for storage"; else notok "verdict lags the reload"; diag "$st_now"; diag "$ex_now"; fi
revive q1
out="$(P exec q1 -- echo alive 2>&1)"
if [[ $arc -eq 0 && "$out" == alive ]]; then ok "reload raising storage_max: storage_ok, exec works"; else notok "recover by reload"; diag "await rc=$arc $(cat "$work/ok2.out")"; diag "$out"; fi
lim="$(P exec q1 -- cat /proc/self/limits 2>&1 | grep 'Max file size')"
if grep -q '41943040' <<<"$lim"; then ok "RLIMIT_FSIZE follows the reloaded limit"; else notok "RLIMIT_FSIZE after reload"; diag "$lim"; fi
st="$(P status q1 2>&1)"
grep -q ' / 40MiB (soft' <<<"$st" && ok "status q1 shows the new limit" || { notok "status shows 40MiB"; diag "$st"; }

# --- host.storage = 64MiB at runtime: q2 grows past its reservation ---
P exec q1 -- dd if=/dev/zero of=d bs=1M count=12 >/dev/null 2>&1   # q1: 36MiB
out="$(P spawn q2 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)" || diag "spawn q2: $out"
await_after host.storage_exceeded "$work/hx1.out" P exec q2 -- dd if=/dev/zero of=a bs=1M count=30   # total 66MiB
arc=$?
if [[ $arc -eq 0 ]] && grep -q '"stopped":\["q' "$work/hx1.out"; then ok "host.storage_exceeded at runtime; the biggest grower is stopped"; else notok "host.storage_exceeded"; diag "rc=$arc $(cat "$work/hx1.out")"; fi
out="$(P spawn q3 2>&1)"; rc=$?
if [[ $rc -ne 0 ]] && grep -q 'host.storage reached' <<<"$out"; then ok "spawn refused at host.storage"; else notok "spawn refused at host.storage"; diag "rc=$rc $out"; fi
await_after host.storage_ok "$work/hok.out" P destroy q2
[[ $? -eq 0 ]] && ok "destroying one: host.storage_ok" || { notok "host.storage_ok"; diag "$(cat "$work/hok.out")"; }
revive q1
out="$(P spawn q3 2>&1)"; rc=$?
[[ $rc -eq 0 ]] && ok "after destroy the host has room: spawn works" || { notok "spawn after destroy"; diag "$out"; }
P destroy q3 >/dev/null 2>&1
P destroy q1 >/dev/null 2>&1

# --- root: a storage freeze survives a daemon crash and is thawed by the new one ---
if [[ $is_root -eq 1 ]]; then
  P spawn r1 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" >/dev/null 2>&1
  sleep 1
  await_after instance.storage_exceeded "$work/rx.out" P exec r1 -- /bin/sh -c 'for f in a b c d; do dd if=/dev/zero of=$f bs=1M count=12 2>/dev/null; done'
  fz="$(freeze_state r1 soft)"
  [[ "$fz" == 1 && -e "$soft/data/instances/r1/storage-frozen" ]] && ok "r1 frozen; freeze recorded in the instance dir" || notok "r1 frozen + marker (freeze=$fz)"
  kill -KILL "$daemon_pid"; wait "$daemon_pid" 2>/dev/null; daemon_pid=""
  start_daemon soft "$soft/data" 40MiB 64MiB || notok "daemon restart"
  sleep 4
  fz="$(freeze_state r1 soft)"
  st="$(P status r1 2>&1)"
  [[ "$fz" == 1 ]] && grep -q 'OVER LIMIT: frozen' <<<"$st" && ok "after a crash the new daemon keeps the freeze it owns" || { notok "freeze kept after restart (freeze=$fz)"; diag "$st"; }
  await_after instance.storage_ok "$work/rok.out" P write r1 a </dev/null
  fz="$(freeze_state r1 soft)"
  [[ "$fz" == 0 && ! -e "$soft/data/instances/r1/storage-frozen" ]] && ok "and thaws it once under the limit" || notok "thaw after restart (freeze=$fz)"
  P destroy r1 >/dev/null 2>&1
fi
stop_daemon

# ============================ hard path ============================
if [[ $is_root -ne 1 ]]; then
  skip "hard path (prjquota) needs root"
else
  # A sparse image file: ext4 (project,quota features; needs the kernel's
  # quota_v2 module) or else XFS (quota built in). Mounted with prjquota.
  loop_img="$(mktemp /tmp/pelican-fquota-img-XXXX)"
  loop_mnt="$work/hardmnt"; mkdir -p "$loop_mnt"
  loop_ok=0 loop_fs=""
  if command -v mkfs.ext4 >/dev/null && truncate -s 160M "$loop_img" && mkfs.ext4 -q -F -O quota,project "$loop_img" >/dev/null 2>&1 \
     && mount -o loop,prjquota "$loop_img" "$loop_mnt" 2>/dev/null; then loop_ok=1 loop_fs=ext4
  elif command -v mkfs.xfs >/dev/null && truncate -s 320M "$loop_img" && mkfs.xfs -q -f "$loop_img" >/dev/null 2>&1 \
     && mount -o loop,prjquota "$loop_img" "$loop_mnt" 2>/dev/null; then loop_ok=1 loop_fs=xfs
  fi
  if [[ $loop_ok -eq 1 ]]; then
    diag "hard path on a loop-mounted $loop_fs with prjquota"
    if start_daemon hard "$loop_mnt/data" 20MiB 100MiB; then ok "daemon up (prjquota data dir)"; else notok "daemon up (hard)"; fi
    sj="$(P status --json 2>&1)"
    grep -qF "\"data_dir\":\"$loop_mnt/data\"" <<<"$sj" && ok "runtime.data_dir in the config is the data dir (status shows it)" || { notok "runtime.data_dir honoured"; diag "$sj"; }
    P image create minimal >/dev/null 2>&1 || diag "image create minimal failed (hard)"
    st="$(P status 2>&1)"
    if grep -q '^storage: hard (project quota)' <<<"$st"; then ok "status reports the hard mechanism"; else notok "status reports hard"; diag "$st"; fi
    out="$(P spawn h1 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)" || { notok "spawn h1"; diag "$out"; }
    sleep 2.5
    await_after instance.storage_exceeded "$work/hx.out" true &
    awp=$!
    out="$(P exec h1 -- dd if=/dev/zero of=a bs=1M count=30 2>&1)"; rc=$?
    wait "$awp"; arc=$?
    if [[ $rc -ne 0 ]] && grep -qiE 'quota|no space' <<<"$out"; then ok "write past the project limit fails (EDQUOT on ext4, ENOSPC on XFS)"; else notok "EDQUOT"; diag "rc=$rc $out"; fi
    if [[ $arc -eq 0 ]] && grep -q '"mode":"hard"' "$work/hx.out"; then ok "instance.storage_exceeded (hard)"; else notok "storage_exceeded hard"; diag "$(cat "$work/hx.out")"; fi
    st="$(P status h1 2>&1)"
    grep -Eq '^storage: (19\.[0-9]|20)(\.[0-9])?MiB / 20MiB \(hard' <<<"$st" && ok "status h1: exact usage from the kernel" || { notok "status h1 hard usage"; diag "$st"; }
    # jf2-root2: at the project limit ENOSPC/EDQUOT is the instance's limit, not a full disk.
    out="$(head -c 4194304 /dev/zero | P write h1 wq.bin 2>&1)"; rc=$?
    if [[ $rc -ne 0 ]] && grep -q 'storage limit' <<<"$out" && ! grep -q 'no space left on device' <<<"$out"; then ok "a write at the project limit names the instance storage limit, not a full disk"; else notok "write at the project limit message"; diag "rc=$rc $out"; fi
    write_config 64MiB 100MiB
    P config reload >/dev/null 2>&1
    out="$(P exec h1 -- dd if=/dev/zero of=b bs=1M count=30 2>&1)"; rc=$?
    [[ $rc -eq 0 ]] && ok "reload raises the project limit live" || { notok "reload raises project limit"; diag "$out"; }
    # The project quota caps inodes too.
    write_config 64MiB 100MiB 50
    P config reload >/dev/null 2>&1
    out="$(P exec h1 -- /bin/sh -c 'mkdir m; i=0; while [ $i -lt 100 ]; do : > m/f$i || exit 1; i=$((i+1)); done' 2>&1)"; rc=$?
    if [[ $rc -ne 0 ]] && grep -qiE 'quota|no space' <<<"$out"; then ok "project quota caps inodes (instance.inodes_max)"; else notok "hard inode cap"; diag "rc=$rc $out"; fi
    P destroy h1 >/dev/null 2>&1
    stop_daemon
  else
    skip "hard path: cannot make a prjquota loop fs here"
  fi
fi

left="$(mark_pids "$mark")"
[[ -z "$left" ]] && ok "no instance processes left" || notok "processes left: $left"
echo "1..$n"
[[ $failed -eq 0 ]]
