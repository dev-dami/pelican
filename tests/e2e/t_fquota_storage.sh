#!/usr/bin/env bash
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
      pkill -KILL -u "$rl_user" 2>/dev/null || true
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
  pkill -KILL -f "$mark" 2>/dev/null || true
  local m
  while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  if [[ -n "$loop_mnt" ]] && mountpoint -q "$loop_mnt"; then umount -l "$loop_mnt" 2>/dev/null || echo "t_fquota: could not unmount $loop_mnt" >&2; fi
  [[ -n "$loop_img" ]] && rm -f "$loop_img"
  if [[ $own_work -eq 1 ]]; then rm -rf "$work"; fi
  if [[ $sb_created -eq 1 ]]; then
    pkill -KILL -u "$sb" 2>/dev/null || true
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
start_daemon() {
  local tag="$1"
  export PELICAN_CONFIG_DIR="$work/$tag/etc" PELICAN_DATA_DIR="$2" PELICAN_RUN_DIR="$work/$tag/run"
  mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
  chmod 700 "$PELICAN_RUN_DIR" "$PELICAN_DATA_DIR"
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
    [[ $is_root -eq 1 ]] && printf '\n[security]\nsandbox_user = "%s"\n' "$sb"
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
  f="$(find "$cg_base-$2" -path "*$1*" -name cgroup.freeze 2>/dev/null | head -1)"
  [[ -n "$f" ]] && cat "$f" || echo none
}

echo "# t_fquota: uid=$(id -u) work=$work binary=$PELICAN"

# ============================ soft path ============================
soft="$work/soft"
if start_daemon soft "$soft/data" 20MiB 60GiB; then ok "daemon up (soft data dir)"; else notok "daemon up"; exit 1; fi
P image create minimal >/dev/null 2>&1 || P image list 2>/dev/null | grep -q minimal || diag "image create minimal failed"
st="$(P status 2>&1)"
if grep -q '^storage: soft' <<<"$st"; then ok "status reports the soft mechanism"; else notok "status reports soft"; diag "$st"; fi

out="$(P spawn q1 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)" || { notok "spawn q1"; diag "$out"; }
sleep 2.5
st="$(P status q1 2>&1)"
if grep -Eq '^storage: .* / 20MiB \(soft, scanned [0-9]+s ago\)$' <<<"$st"; then ok "status q1: storage line"; else notok "status q1: storage line"; diag "$st"; fi
lim="$(P exec q1 -- cat /proc/self/limits 2>&1 | grep 'Max file size')"
if grep -q '20971520' <<<"$lim"; then ok "RLIMIT_FSIZE soft = storage_max in instance processes"; else notok "RLIMIT_FSIZE"; diag "$lim"; fi

# Write past the limit: two 12MiB files.
await_after instance.storage_exceeded "$work/ex1.out" P exec q1 -- /bin/sh -c 'dd if=/dev/zero of=a bs=1M count=12 && dd if=/dev/zero of=b bs=1M count=12'
arc=$?
if [[ $arc -eq 0 ]] && grep -q '"q1"' "$work/ex1.out" && grep -q '"limit":20971520' "$work/ex1.out"; then
  ok "instance.storage_exceeded with used/limit"
else notok "instance.storage_exceeded"; diag "rc=$arc $(cat "$work/ex1.out")"; fi
st="$(P status q1 2>&1)"
if grep -q 'OVER LIMIT: frozen, exec refused' <<<"$st"; then ok "status q1 says over limit"; else notok "status q1 over limit"; diag "$st"; fi
fz="$(freeze_state q1 soft)"
if [[ $is_root -eq 1 ]]; then
  if [[ "$fz" == 1 ]]; then ok "instance cgroup frozen"; else notok "instance cgroup frozen (cgroup.freeze=$fz)"; fi
else
  diag "rootless: cgroup.freeze=$fz (no instance cgroup = refusal only)"
fi
out="$(P exec q1 -- true 2>&1)"; rc=$?
if [[ $rc -ne 0 ]] && grep -q 'over its storage limit' <<<"$out"; then ok "exec refused with a clear message"; else notok "exec refused"; diag "rc=$rc $out"; fi
out="$(echo more | P write q1 c 2>&1)"; rc=$?
if [[ $rc -ne 0 ]] && grep -q 'storage limit' <<<"$out"; then ok "growing write refused"; else notok "growing write refused"; diag "rc=$rc $out"; fi

# Delete (truncate through write) -> usable again.
await_after instance.storage_ok "$work/ok1.out" P write q1 a </dev/null
arc=$?
out="$(P exec q1 -- echo alive 2>&1)"
if [[ $arc -eq 0 && "$out" == alive ]]; then ok "truncating a file: storage_ok, exec works again"; else notok "recover by truncation"; diag "await rc=$arc $(cat "$work/ok1.out")"; diag "$out"; fi
[[ $is_root -eq 1 ]] && { fz="$(freeze_state q1 soft)"; [[ "$fz" == 0 ]] && ok "thawed" || notok "thawed (cgroup.freeze=$fz)"; }

# Over again, then raise the limit with a reload.
await_after instance.storage_exceeded "$work/ex2.out" P exec q1 -- dd if=/dev/zero of=c bs=1M count=12
arc=$?
[[ $arc -eq 0 ]] && ok "over the limit again" || { notok "over again"; diag "$(cat "$work/ex2.out")"; }
write_config 40MiB 64MiB
await_after instance.storage_ok "$work/ok2.out" P config reload
arc=$?
out="$(P exec q1 -- echo alive 2>&1)"
if [[ $arc -eq 0 && "$out" == alive ]]; then ok "reload raising storage_max: storage_ok, exec works"; else notok "recover by reload"; diag "await rc=$arc $(cat "$work/ok2.out")"; diag "$out"; fi
lim="$(P exec q1 -- cat /proc/self/limits 2>&1 | grep 'Max file size')"
if grep -q '41943040' <<<"$lim"; then ok "RLIMIT_FSIZE follows the reloaded limit"; else notok "RLIMIT_FSIZE after reload"; diag "$lim"; fi
st="$(P status q1 2>&1)"
grep -q ' / 40MiB (soft' <<<"$st" && ok "status q1 shows the new limit" || { notok "status shows 40MiB"; diag "$st"; }

# host.storage = 64MiB: two instances under their own 40MiB limit push the
# measured total past it; a new spawn is refused until one is destroyed.
P exec q1 -- dd if=/dev/zero of=d bs=1M count=12 >/dev/null 2>&1   # q1: 36MiB
out="$(P spawn q2 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)" || diag "spawn q2: $out"
P exec q2 -- dd if=/dev/zero of=a bs=1M count=30 >/dev/null 2>&1   # total 66MiB
refused=0
for _ in $(seq 20); do
  if out="$(P spawn q3 2>&1)"; then P destroy q3 >/dev/null 2>&1; else
    grep -q 'host.storage reached' <<<"$out" && { refused=1; break; }
  fi
  sleep 0.5
done
if [[ $refused -eq 1 ]]; then ok "spawn refused at host.storage"; diag "$out"; else notok "spawn refused at host.storage"; diag "$out"; fi
P destroy q2 >/dev/null 2>&1 || diag "destroy q2 failed"
out="$(P spawn q3 2>&1)"; rc=$?
[[ $rc -eq 0 ]] && ok "after destroy the host has room: spawn works" || { notok "spawn after destroy"; diag "$out"; }
P destroy q3 >/dev/null 2>&1
P destroy q1 >/dev/null 2>&1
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
    write_config 64MiB 100MiB
    P config reload >/dev/null 2>&1
    out="$(P exec h1 -- dd if=/dev/zero of=b bs=1M count=30 2>&1)"; rc=$?
    [[ $rc -eq 0 ]] && ok "reload raises the project limit live" || { notok "reload raises project limit"; diag "$out"; }
    P destroy h1 >/dev/null 2>&1
    stop_daemon
  else
    skip "hard path: cannot make a prjquota loop fs here"
  fi
fi

left="$(pgrep -f -- "$mark" || true)"
[[ -z "$left" ]] && ok "no instance processes left" || notok "processes left: $left"
echo "1..$n"
[[ $failed -eq 0 ]]
