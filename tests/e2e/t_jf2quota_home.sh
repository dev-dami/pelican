#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# jf2-quota: storage_max counts every instance-writable tree, the agent home
# ($HOME of a turn) included, on the soft and the hard path; the soft write
# watch bounds overshoot; an exec running when the instance freezes ends with
# a clear error instead of hanging.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_jf2quota_home.sh   # as root
#
# Soft (data dir on the host fs): a Claude Code turn (local mock LLM, fake
# key) runs dd 2x40MiB into $HOME against storage_max = 64MiB -> the turn is
# stopped, instance.storage_exceeded, status shows the home's usage, the next
# turn is refused. Six parallel exec writers against 64MiB: the peak usage is
# reported and must stay under 2x the limit. An exec still running when the
# instance freezes gets "instance frozen: storage limit exceeded".
# Hard (loop-mounted ext4/XFS with prjquota): the same turn's dd fails with
# EDQUOT/ENOSPC at the limit, the home holds at most storage_max, status says
# hard; a home whose project id was cleared (an instance from before) is
# re-tagged at the next daemon start (migration), and a turn's writes are
# capped again.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-jf2quota-<pid>,
# user ptjq<pid> (sandbox), a loop mount under the work dir; removes exactly
# those. SKIP (exit 0) when not root or node/claude are missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_jf2quota: no binary at $PELICAN" >&2; exit 2; }
MOCK="$repo/tests/e2e/a2_agent_mock.js"
[[ $(id -u) -eq 0 ]] || { echo "1..0 # SKIP needs root (full rung, cgroup freeze, prjquota)"; exit 0; }
command -v node >/dev/null && command -v claude >/dev/null || { echo "1..0 # SKIP needs node and claude"; exit 0; }
CL="$(readlink -f "$(command -v claude)")"

work="$(mktemp -d /tmp/pelican-jf2quota-XXXX)"; chmod 755 "$work"
cg="/sys/fs/cgroup/pelican-test-jf2quota-$$"   # daemons use $cg-soft, $cg-hard
sb="ptjq$$"; sb="${sb:0:31}"
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
sb_created=1 daemon_pid="" mock_pid="" loop_mnt="" loop_img=""
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
stop_daemon() {
  [[ -n $daemon_pid ]] || return 0
  if kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 80); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  wait "$daemon_pid" 2>/dev/null; daemon_pid=""
}
cleanup() {
  stop_daemon
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
  local c; for c in "$cg"-soft "$cg"-hard; do kill_cgroup_tree "$c"; done
  local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  [[ -n $loop_img ]] && rm -f "$loop_img"
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then kill_uid "$sb"; sleep 0.2; userdel "$sb" 2>/dev/null; fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
skip()  { n=$((n + 1)); echo "ok $n # SKIP $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 120 "$PELICAN" "$@"; }
echo "# t_jf2quota: work=$work claude=$CL"

PORT=$((22000 + $$ % 20000))
REQLOG="$work/requests.jsonl" PORT=$PORT STREAM_SECS=0 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }
urlenc() { node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$1"; }
key="sk-ant-fake-$$-$RANDOM-jf2key"

# $1 = tag, $2 = data dir
start_daemon() {
  local tag=$1
  export PELICAN_CONFIG_DIR="$work/$tag/etc" PELICAN_DATA_DIR="$2" PELICAN_RUN_DIR="$work/$tag/run"
  unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
  mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
  printf '%s\n' "$key" >"$PELICAN_CONFIG_DIR/claude.key"; chmod 600 "$PELICAN_CONFIG_DIR/claude.key"
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[host]
storage = "60GiB"

[instance]
memory_min = "32MiB"
memory_default = "256MiB"
memory_max = "256MiB"
storage_max = "64MiB"

[security]
network = "host"
sandbox_user = "$sb"

[agents]
claude = "$CL"
claude_base_url = "http://127.0.0.1:$PORT"
turn_timeout = "90s"

[agents.creds]
claude_api_key_file = "$PELICAN_CONFIG_DIR/claude.key"

[agents.gateway]
allow_http_loopback = true
EOF
  logf="$work/$tag/daemon-jf2quota.log"
  (umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg-$tag") >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 100); do P status >/dev/null 2>&1 && return 0; kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  diag "$(tail -20 "$logf")"; return 1
}
home_kib() { du -sk "$PELICAN_DATA_DIR/instances/$1/agent" 2>/dev/null | awk '{print $1}'; }
dd_home='for f in big1 big2; do dd if=/dev/zero of="$HOME/$f" bs=1M count=40 2>&1 | tail -n 1; done; echo wrote-home'
# Soft: the turn stays alive past the limit, so the storage stop (not the
# turn's own end) decides how it finishes (jf2-root2 r1).
dd_home_live="$dd_home; sleep 60"

# ============================ soft path ============================
if start_daemon soft "$work/soft/data"; then ok "daemon up (soft data dir)"; else notok "daemon up (soft)"; echo "1..$n"; exit 1; fi
out="$(P image create host 2>&1)" || { notok "image create host"; diag "$out"; }
grep -q '^storage: soft' <<<"$(P status 2>&1)" && ok "status reports soft storage" || notok "status reports soft storage"
out="$(P spawn s1 --agent claude 2>&1)" || { notok "spawn s1 --agent claude"; diag "$out"; }
sleep 2.5
mockset "/__set?cmd=$(urlenc "$dd_home_live")"
P await instance.storage_exceeded --timeout 40s >"$work/sx.out" 2>&1 & ap=$!; sleep 0.3
P turn s1 "fill the home" >"$work/s1.t1.out" 2>&1; trc=$?
wait "$ap"; arc=$?
kib=$(home_kib s1)
diag "turn rc=$trc; agent home ${kib}KiB"
if [[ $arc -eq 0 ]] && grep -q '"s1"' "$work/sx.out"; then ok "soft: a turn writing past storage_max into \$HOME -> instance.storage_exceeded"; else notok "soft: storage_exceeded from the home"; diag "$(cat "$work/sx.out")"; diag "$(tail -5 "$work/s1.t1.out")"; fi
st="$(P status s1 2>&1)"
if grep -q 'OVER LIMIT' <<<"$st" && grep -Eq '^storage: [0-9.]+MiB / 64MiB' <<<"$st"; then ok "soft: status s1 shows the home's usage, over the limit"; else notok "soft: status s1 over limit"; diag "$st"; fi
used=$(grep -Eo '^storage: [0-9.]+MiB' <<<"$st" | grep -Eo '[0-9.]+')
[[ -n $used && ${used%.*} -ge 64 && $((kib / 1024)) -ge 64 ]] && ok "soft: reported usage ($used MiB) matches the home on disk ($((kib / 1024)) MiB)" || notok "soft: usage $used MiB vs du $((kib / 1024)) MiB"
grep -Eq 'turn stopped: instance over its storage limit \([0-9.]+MiB of 64MiB\)' "$work/s1.t1.out" \
  && ok "soft: the stopped turn says 'turn stopped: instance over its storage limit (X of 64MiB)'" \
  || { notok "soft: stopped turn message"; diag "$(tail -3 "$work/s1.t1.out")"; }
out="$(P turn s1 "again" 2>&1)"; rc=$?
[[ $rc -ne 0 ]] && grep -q 'storage limit' <<<"$out" && ok "soft: the next turn is refused with the storage reason" || { notok "soft: next turn refused"; diag "rc=$rc $out"; }
grep -qF 'pelican write s1 --home <path> < /dev/null' <<<"$out" && grep -q 'restart the daemon' <<<"$out" \
  && ok "soft: the agent refusal lists write --home and raising the limit" || { notok "soft: agent ways out"; diag "$out"; }
# The way out it names: empty the turn's files in the agent home.
P await instance.storage_ok --timeout 40s >"$work/so.out" 2>&1 & ap=$!; sleep 0.3
o1="$(P write s1 --home big1 </dev/null 2>&1)" && o2="$(P write s1 --home big2 </dev/null 2>&1)"; wrc=$?
wait "$ap"; arc=$?
if [[ $wrc -eq 0 && $arc -eq 0 ]] && ! grep -q 'OVER LIMIT' <<<"$(P status s1 2>&1)"; then ok "soft: write --home < /dev/null frees the agent home -> instance.storage_ok"; else notok "soft: write --home recovery (write rc=$wrc await rc=$arc)"; diag "${o1:-} ${o2:-} $(cat "$work/so.out")"; fi
out="$(echo x | P write s1 --home big1 2>&1)"; rc=$?
[[ $rc -ne 0 ]] && grep -q 'only empties a file' <<<"$out" && ok "soft: write --home with data is refused" || { notok "soft: write --home with data"; diag "rc=$rc $out"; }
# write --home refuses what is not the instance's own single file: a symlink
# to a host file, a host file hard-linked in (even one the instance owns),
# a missing file (never created). The host files stay untouched.
shome="$PELICAN_DATA_DIR/instances/s1/agent"; suid=$(stat -c %u "$shome")
printf 'host secret\n' >"$work/host-a"; printf 'host owned by instance\n' >"$work/host-b"; chown "$suid" "$work/host-b"
ln -s "$work/host-a" "$shome/lnk"; ln "$work/host-b" "$shome/hl"
out="$(P write s1 --home lnk </dev/null 2>&1)"; rc=$?
[[ $rc -ne 0 ]] && grep -q 'symlink' <<<"$out" && [[ $(stat -c %s "$work/host-a") -gt 0 ]] && ok "soft: write --home refuses a symlink to a host file, which stays intact" || { notok "soft: write --home symlink"; diag "rc=$rc $out"; }
out="$(P write s1 --home hl </dev/null 2>&1)"; rc=$?
[[ $rc -ne 0 ]] && grep -q 'hard link' <<<"$out" && [[ $(stat -c %s "$work/host-b") -gt 0 ]] && ok "soft: write --home refuses a hard-linked host file, which stays intact" || { notok "soft: write --home hard link"; diag "rc=$rc $out"; }
out="$(P write s1 --home nothere/new.log </dev/null 2>&1)"; rc=$?
[[ $rc -ne 0 ]] && grep -q 'no such file' <<<"$out" && [[ ! -e $shome/nothere ]] && ok "soft: write --home on a missing file creates nothing" || { notok "soft: write --home missing file"; diag "rc=$rc $out"; }
rm -f "$shome/lnk" "$shome/hl"
P destroy s1 >/dev/null 2>&1

# --- overshoot: six parallel writers against 64MiB ---
P spawn w1 --image host -- /bin/sh -c 'while :; do sleep 1; done' >/dev/null 2>&1
sleep 2.5
P await instance.storage_exceeded --timeout 40s >"$work/wx.out" 2>&1 & ap=$!; sleep 0.3
t0=$(date +%s%N)
# Writers stay alive past the limit (deterministic stop); one leaves the
# exec's session (setsid) and keeps appending: the stop must reach it too.
P exec w1 -- /bin/sh -c 'setsid /bin/sh -c "while :; do echo y >>/workspace/q; sleep 0.05; done" </dev/null >/dev/null 2>&1 & for i in 1 2 3 4 5 6; do (dd if=/dev/zero of=/workspace/p$i bs=1M count=60 2>/dev/null; while :; do echo x >>/workspace/p$i; sleep 0.1; done) & done; wait' >"$work/w1.out" 2>&1; erc=$?
wait "$ap"
t1=$(date +%s%N)
peak_kib=$(du -sk "$PELICAN_DATA_DIR/instances/w1/workspace" 2>/dev/null | awk '{print $1}')
diag "six writers: exec rc=$erc after $(((t1 - t0) / 1000000)) ms; workspace ${peak_kib}KiB at the freeze ($(tail -1 "$work/w1.out"))"
if [[ $((peak_kib / 1024)) -lt 128 ]]; then ok "overshoot bounded: $((peak_kib / 1024)) MiB against 64MiB (< 2x)"; else notok "overshoot $((peak_kib / 1024)) MiB against 64MiB"; fi
if [[ $erc -ne 0 ]] && grep -q 'instance frozen: storage limit exceeded' "$work/w1.out"; then ok "the exec running at the freeze ends with 'instance frozen: storage limit exceeded'"; else notok "frozen exec message"; diag "rc=$erc $(cat "$work/w1.out")"; fi
# jf2-root2: the exec ran in its own cgroup <instance>/x-<seq> (exec-<seq> before dx-env); the stop
# cgroup.kills it (setsid child included), the instance's program lives on.
wcg="$cg-soft/i-w1"
exec_procs() { cat "$wcg"/x-*/cgroup.procs 2>/dev/null; }
for _ in $(seq 30); do [[ -z $(exec_procs) ]] && break; sleep 0.1; done
ls -d "$wcg"/x-* >/dev/null 2>&1 && [[ -z $(exec_procs) ]] && ok "storage stop emptied the exec's own cgroup (every writer, the setsid one too)" || { notok "storage stop left exec processes: $(exec_procs | tr '\n' ' ')"; diag "$(ls -d "$wcg"/* 2>&1 | head)"; }
[[ -n $(cat "$wcg/cgroup.procs" 2>/dev/null) ]] && ok "the instance's own program (outside the exec cgroup) was not killed" || notok "the instance's program is gone" 
out="$(P exec w1 -- true 2>&1)"
grep -qF 'pelican write w1 <path> < /dev/null' <<<"$out" && ok "the program instance refusal lists write and raising the limit" || { notok "program ways out"; diag "$out"; }
P await instance.storage_ok --timeout 40s >"$work/wo.out" 2>&1 & ap=$!; sleep 0.3
for i in 1 2 3 4 5 6; do P write w1 "p$i" </dev/null >/dev/null 2>&1; done
wait "$ap"; arc=$?
out="$(P exec w1 -- echo thawed 2>&1)"; rc=$?
if [[ $arc -eq 0 && $rc -eq 0 && $out == thawed ]]; then ok "emptying the files recovers the instance (storage_ok, exec runs again)"; else notok "recovery after emptying (await rc=$arc exec rc=$rc)"; diag "$out $(cat "$work/wo.out")"; fi
# Thawed: nothing of the stopped exec writes any more (the setsid child is dead).
q0=$(stat -c %s "$PELICAN_DATA_DIR/instances/w1/workspace/q" 2>/dev/null || echo none); sleep 1
q1=$(stat -c %s "$PELICAN_DATA_DIR/instances/w1/workspace/q" 2>/dev/null || echo none)
[[ $q0 != none && $q0 == "$q1" ]] && ok "the setsid writer of the stopped exec no longer writes after the thaw ($q0 bytes)" || notok "setsid writer still writing after the thaw ($q0 -> $q1)" 
# A slower writer that keeps going: it must not hang past the freeze.
out="$(P destroy w1 2>&1)" || { notok "destroy w1"; diag "$out"; }
P spawn w2 --image host -- /bin/sh -c 'while :; do sleep 1; done' >/dev/null 2>&1
sleep 2.5
s=$(date +%s)
out="$(timeout 60 "$PELICAN" exec w2 -- /bin/sh -c 'i=0; while [ $i -lt 20 ]; do dd if=/dev/zero of=/workspace/s$i bs=1M count=10 2>/dev/null; i=$((i+1)); sleep 0.2; done; sleep 30' 2>&1)"; rc=$?
el=$(( $(date +%s) - s ))
if [[ $rc -ne 0 && $rc -ne 124 && $el -lt 30 ]] && grep -q 'instance frozen: storage limit exceeded' <<<"$out"; then ok "a long exec does not hang on the frozen instance (${el}s, clear error)"; else notok "long exec on a frozen instance (rc=$rc ${el}s)"; diag "$out"; fi
out="$(P destroy w2 2>&1)" || { notok "destroy w2 (frozen)"; diag "$out"; }
stop_daemon

# ============================ hard path ============================
loop_img="$(mktemp /tmp/pelican-jf2quota-img-XXXX)"
loop_mnt="$work/hardmnt"; mkdir -p "$loop_mnt"
loop_ok=0 loop_fs=""
# XFS first (where the chaos judge saw the untagged home fill the disk),
# ext4 as the fallback; JQ_FS=ext4 forces ext4.
if [[ ${JQ_FS:-xfs} == xfs ]] && command -v mkfs.xfs >/dev/null && truncate -s 600M "$loop_img" && mkfs.xfs -q -f "$loop_img" >/dev/null 2>&1 \
   && mount -o loop,prjquota "$loop_img" "$loop_mnt" 2>/dev/null; then loop_ok=1 loop_fs=xfs
elif command -v mkfs.ext4 >/dev/null && truncate -s 400M "$loop_img" && mkfs.ext4 -q -F -O quota,project "$loop_img" >/dev/null 2>&1 \
   && mount -o loop,prjquota "$loop_img" "$loop_mnt" 2>/dev/null; then loop_ok=1 loop_fs=ext4
fi
[[ $loop_ok -eq 1 ]] && diag "hard path on a loop-mounted $loop_fs with prjquota"
if [[ $loop_ok -ne 1 ]]; then
  skip "hard path: cannot make a prjquota loop fs here"
else
  chmod 755 "$loop_mnt"
  if start_daemon hard "$loop_mnt/data"; then ok "daemon up (prjquota data dir)"; else notok "daemon up (hard)"; fi
  out="$(P image create host 2>&1)" || { notok "image create host (hard)"; diag "$out"; }
  grep -q '^storage: hard' <<<"$(P status 2>&1)" && ok "status reports hard storage" || notok "status reports hard"
  out="$(P spawn h1 --agent claude 2>&1)" || { notok "spawn h1 --agent claude"; diag "$out"; }
  sleep 2.5
  hdir="$PELICAN_DATA_DIR/instances/h1/agent"
  if command -v lsattr >/dev/null; then
    pid_ws=$(lsattr -pd "$PELICAN_DATA_DIR/instances/h1/workspace" 2>/dev/null | awk '{print $1}')
    pid_home=$(lsattr -pd "$hdir" 2>/dev/null | awk '{print $1}')
    [[ -n $pid_ws && $pid_ws != 0 && $pid_home == "$pid_ws" ]] && ok "hard: the agent home carries the instance's project id ($pid_home)" || notok "hard: home project id '$pid_home' vs workspace '$pid_ws'"
  fi
  mockset "/__set?cmd=$(urlenc "$dd_home")"
  P await instance.storage_exceeded --timeout 40s >"$work/hx.out" 2>&1 & ap=$!; sleep 0.3
  P turn h1 "fill the home" >"$work/h1.t1.out" 2>&1
  wait "$ap"; arc=$?
  kib=$(home_kib h1)
  diag "hard: agent home ${kib}KiB; turn: $(grep -iE 'quota|space|wrote' "$work/h1.t1.out" | head -3)"
  [[ $kib -le 65536 ]] && ok "hard: the kernel caps the home at storage_max (${kib}KiB <= 64MiB)" || notok "hard: home ${kib}KiB past 64MiB"
  [[ $arc -eq 0 ]] && grep -q '"mode":"hard"' "$work/hx.out" && ok "hard: instance.storage_exceeded (hard)" || { notok "hard: storage_exceeded"; diag "$(cat "$work/hx.out")"; }
  out="$(head -c 8388608 /dev/zero | P write h1 more 2>&1)"; rc=$?
  # jf2-root2: ENOSPC under a project quota at its limit is the instance's limit, not a full disk.
  [[ $rc -ne 0 ]] && grep -q 'instance storage limit reached' <<<"$out" && ! grep -q 'no space left on device' <<<"$out" && ok "hard: further writes refused by the kernel, named as the instance storage limit" || { notok "hard: further writes"; diag "rc=$rc $out"; }
  # Migration: a home from before (project id cleared) is re-tagged at the
  # next daemon start, and a turn's writes are capped again.
  stop_daemon
  rm -f "$hdir/big1" "$hdir/big2"
  if command -v chattr >/dev/null && chattr -R -p 0 "$hdir" 2>/dev/null; then
    # A host file (outside the instance, same fs, project 0) hard-linked
    # into the home before the migration: never moved into the project.
    head -c 2097152 /dev/zero >"$loop_mnt/host-file-jf2"
    ln "$loop_mnt/host-file-jf2" "$hdir/host-link"
    ln -s /etc/hostname "$hdir/old-symlink"
    start_daemon hard "$loop_mnt/data" || notok "daemon restart (hard)"
    for _ in $(seq 30); do [[ "$(lsattr -pd "$hdir" 2>/dev/null | awk '{print $1}')" == "$pid_ws" ]] && break; sleep 0.2; done
    [[ "$(lsattr -pd "$hdir" 2>/dev/null | awk '{print $1}')" == "$pid_ws" ]] && ok "hard: an untagged home is migrated at daemon start" || notok "hard: home not re-tagged: $(lsattr -pd "$hdir" 2>&1)"
    hp=$(lsattr -p "$loop_mnt/host-file-jf2" 2>/dev/null | awk '{print $1}')
    [[ $hp == 0 ]] && grep -q 'more than one hard link' "$logf" && ok "hard: a host file hard-linked into the home keeps its project id (0), logged" || notok "hard: host file project id '$hp' (want 0)"; diag "$(grep 'hard link' "$logf" | tail -1)"
    for _ in $(seq 30); do hu=$(P status h1 2>&1 | sed -n 's/^storage: \([0-9.]*\)\(KiB\|MiB\).*/\1\2/p'); [[ $hu == *MiB* ]] && break; sleep 0.2; done
    [[ $hu == *MiB* ]] && ok "hard: the linked file is charged to the instance ($hu)" || notok "hard: linked file not charged: '$hu'"
    rm -f "$hdir/host-link" "$hdir/old-symlink" "$loop_mnt/host-file-jf2"
    P resume h1 >/dev/null 2>&1
    P turn h1 "fill the home again" >"$work/h1.t2.out" 2>&1
    kib=$(home_kib h1)
    [[ $kib -le 65536 ]] && ok "hard: after migration the home is capped again (${kib}KiB)" || notok "hard: after migration home ${kib}KiB"
  else
    skip "hard migration: chattr -p not available"
  fi
  P destroy h1 >/dev/null 2>&1
  stop_daemon
fi

# By cgroup, not by uid: the host may run unrelated processes under the uid useradd picked.
left="$(find "$cg"-soft "$cg"-hard -name cgroup.procs -exec cat {} + 2>/dev/null)"
[[ -z $left ]] && ok "no instance processes left" || { notok "processes left: $left"; diag "$(ps -o pid,stat,args -p "$(tr '\n' ',' <<<"$left" | sed 's/,$//')" 2>&1)"; }
echo "1..$n"
[[ $failed -eq 0 ]]
