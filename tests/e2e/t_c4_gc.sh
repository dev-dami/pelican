#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# c4-gc: disk GC of agent session transcripts, against a real daemon and the
# local mock LLM (Claude Code through the credential gateway).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_c4_gc.sh        # as root (full rung)
#
# Instance g1 gets three real sessions (default, two, three; claude writes
# one transcript each under $HOME/.claude/projects). `three` is closed. Then
# transcripts are aged with touch -d and extra files are planted: an old
# orphan, a mid-age orphan, an old codex rollout, an old symlink to a host
# file, an old file owned by another uid, an old workspace file. Checks:
#   - `pelican gc g1 --dry-run` lists what would go and deletes nothing;
#   - `pelican gc g1` removes exactly the closed session's transcript, the
#     old orphan and the old codex rollout; the live sessions' transcripts
#     (however old), the mid-age orphan, the symlink target, the foreign
#     file and the workspace stay; a resume of a live session still works;
#   - the byte cap removes the oldest non-live files first (config reload
#     applies it live);
#   - an instance with a running turn is skipped;
#   - the periodic pass runs on its own (interval 2s) and removes an aged
#     orphan; status shows the last run; the metrics counters add up;
#   - a stranger (non-owner) cannot gc your instance.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-c4gc-<pid>, user
# ptgc<pid> (sandbox) and ptgs<pid> (stranger, in the socket group); removes
# exactly those. SKIP (exit 0) when not root or node/claude are missing.
# Rootless is [untested] here: the same code runs, but the files are owned by
# the daemon's own user.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_c4_gc: no binary at $PELICAN" >&2; exit 2; }
MOCK="$repo/tests/e2e/a2_agent_mock.js"
[[ $(id -u) -eq 0 ]] || { echo "1..0 # SKIP needs root (full rung, instance uids)"; exit 0; }
command -v node >/dev/null && command -v claude >/dev/null || { echo "1..0 # SKIP needs node and claude"; exit 0; }
CL="$(readlink -f "$(command -v claude)")"

work="$(mktemp -d /tmp/pelican-c4gc-XXXX)"; chmod 755 "$work"
cg="/sys/fs/cgroup/pelican-test-c4gc-$$"
sb="ptgc$$"; sb="${sb:0:31}"
st="ptgs$$"; st="${st:0:31}"; sg="ptgg$$"; sg="${sg:0:31}"
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
sb_created=1 st_created=0 sg_created=0 daemon_pid="" mock_pid=""
if groupadd --system "$sg" 2>/dev/null; then
  sg_created=1
  useradd --system --no-create-home --shell /usr/sbin/nologin -g "$sg" "$st" 2>/dev/null && st_created=1
fi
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
  kill_cgroup_tree "$cg"
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then kill_uid "$sb"; sleep 0.2; userdel "$sb" 2>/dev/null; fi
  if [[ $st_created -eq 1 ]]; then userdel "$st" 2>/dev/null; fi
  if [[ $sg_created -eq 1 ]]; then groupdel "$sg" 2>/dev/null; fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
check() { # check "name" cmd...
  local name=$1; shift
  if "$@"; then ok "$name"; else notok "$name"; fi
}
P()     { timeout 120 "$PELICAN" "$@"; }
echo "# t_c4_gc: work=$work claude=$CL"

PORT=$((24000 + $$ % 20000))
REQLOG="$work/requests.jsonl" PORT=$PORT STREAM_SECS=0 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }
urlenc() { node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$1"; }
key="sk-ant-fake-$$-$RANDOM-gckey"

export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
printf '%s\n' "$key" >"$PELICAN_CONFIG_DIR/claude.key"; chmod 600 "$PELICAN_CONFIG_DIR/claude.key"
write_conf() { # $1 = [gc] body
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "256MiB"
memory_max = "256MiB"

[security]
network = "host"
sandbox_user = "$sb"
$([[ $sg_created -eq 1 ]] && printf 'socket_group = "%s"\n' "$sg")

[agents]
claude = "$CL"
claude_base_url = "http://127.0.0.1:$PORT"
turn_timeout = "90s"

[agents.creds]
claude_api_key_file = "$PELICAN_CONFIG_DIR/claude.key"

[agents.gateway]
allow_http_loopback = true

[gc]
$1
EOF
}
write_conf 'interval = "1h"'
logf="$work/daemon-c4gc.log"
(umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >>"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0
for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi

# ---------------- three real sessions ----------------
out="$(P image create host 2>&1)" || diag "$out"
out="$(P spawn g1 --agent claude 2>&1)" || { notok "spawn g1"; diag "$out"; }
sleep 2.5
home="$PELICAN_DATA_DIR/instances/g1/agent"
hid() { P session ls g1 --json 2>/dev/null | python3 -c 'import sys,json
d=json.load(sys.stdin)
for s in d["sessions"]:
    if s["session"]==sys.argv[1]: print(s.get("harness_session",""))' "$1"; }
turn() { P turn g1 "$2" --session "$1" >"$work/turn.$1.out" 2>&1; }
turn default "first"; rc1=$?
P session open g1 two --agent claude >/dev/null 2>&1; turn two "second"; rc2=$?
P session open g1 three --agent claude >/dev/null 2>&1; turn three "third"; rc3=$?
H_DEF="$(hid default)"; H_TWO="$(hid two)"; H_THREE="$(hid three)"
diag "turn rc $rc1/$rc2/$rc3; harness ids: default=$H_DEF two=$H_TWO three=$H_THREE"
if [[ $rc1 -eq 0 && $rc2 -eq 0 && $rc3 -eq 0 && -n $H_DEF && -n $H_TWO && -n $H_THREE ]]; then ok "three sessions ran, each with its own harness session id"; else notok "three sessions"; diag "$(tail -3 "$work/turn.default.out")"; fi
tf() { find "$home/.claude/projects" -name "$1.jsonl" 2>/dev/null | head -1; }
T_DEF="$(tf "$H_DEF")"; T_TWO="$(tf "$H_TWO")"; T_THREE="$(tf "$H_THREE")"
if [[ -n $T_DEF && -n $T_TWO && -n $T_THREE ]]; then ok "claude wrote one transcript per session under .claude/projects"; else notok "transcripts missing: [$T_DEF] [$T_TWO] [$T_THREE]"; find "$home" -name '*.jsonl' | head; fi
pdir="$(dirname "${T_DEF:-$home/.claude/projects/x/y}")"
P session close g1 three >/dev/null 2>&1 && ok "session close three" || notok "session close three"
[[ -f $PELICAN_DATA_DIR/instances/g1/sessions/three.closed ]] && ok "closing a session notes its harness id" || notok "no sessions/three.closed note"
uid=$(stat -c %u "$home")

# ---------------- aged files ----------------
ago() { touch -d "$2 days ago" "$1"; }
ago "$T_DEF" 100; ago "$T_TWO" 100; ago "$T_THREE" 10
printf '{"orphan":"old"}\n' >"$pdir/orphan-old.jsonl";  ago "$pdir/orphan-old.jsonl" 45
printf '{"orphan":"mid"}\n' >"$pdir/orphan-mid.jsonl";  ago "$pdir/orphan-mid.jsonl" 20
printf '{"orphan":"new"}\n' >"$pdir/orphan-new.jsonl"
cdir="$home/.codex/sessions/2026/09/01"; mkdir -p "$cdir"
printf '{"codex":"old"}\n' >"$cdir/rollout-2026-09-01T00-00-00-dead-beef.jsonl"; ago "$cdir/rollout-2026-09-01T00-00-00-dead-beef.jsonl" 60
printf 'host-victim\n' >"$work/victim.jsonl"; ago "$work/victim.jsonl" 400
ln -s "$work/victim.jsonl" "$pdir/evil-link.jsonl"; touch -h -d "400 days ago" "$pdir/evil-link.jsonl"
printf '{"foreign":1}\n' >"$pdir/foreign.jsonl"; chown 4242 "$pdir/foreign.jsonl"; ago "$pdir/foreign.jsonl" 60
printf 'mine\n' >"$PELICAN_DATA_DIR/instances/g1/workspace/old-notes.txt"; ago "$PELICAN_DATA_DIR/instances/g1/workspace/old-notes.txt" 400
chown "$uid" "$pdir"/orphan-*.jsonl "$cdir"/rollout-*.jsonl "$PELICAN_DATA_DIR/instances/g1/workspace/old-notes.txt" 2>/dev/null

# ---------------- dry run ----------------
dry="$(P gc g1 --dry-run 2>&1)"; drc=$?
diag "$dry"
if [[ $drc -eq 0 ]] && grep -q 'would remove 3 file' <<<"$dry" && grep -q 'dry run' <<<"$dry"; then ok "gc --dry-run reports 3 files it would remove"; else notok "gc --dry-run output"; fi
grep -q "$H_THREE.jsonl" <<<"$dry" && grep -q 'orphan-old.jsonl' <<<"$dry" && grep -q 'dead-beef' <<<"$dry" && ! grep -q "$H_DEF" <<<"$dry" && ! grep -q "$H_TWO" <<<"$dry" && ! grep -q 'orphan-mid' <<<"$dry" \
  && ok "the dry run names the closed session, the old orphan and the old codex rollout, and no live or younger file" || notok "dry run file list"
all_there=1; for f in "$T_DEF" "$T_TWO" "$T_THREE" "$pdir/orphan-old.jsonl" "$pdir/orphan-mid.jsonl" "$cdir/rollout-2026-09-01T00-00-00-dead-beef.jsonl"; do [[ -e $f ]] || all_there=0; done
[[ $all_there -eq 1 ]] && ok "dry run deleted nothing" || notok "dry run deleted something"

# ---------------- real run ----------------
sess_before="$(cat "$PELICAN_DATA_DIR"/instances/g1/sessions/*.json | md5sum)"
real="$(P gc g1 2>&1)"; rrc=$?
diag "$real"
if [[ $rrc -eq 0 ]] && grep -q 'removed 3 file' <<<"$real" && grep -qE 'removed 3 file\(s\), [0-9]+ bytes freed' <<<"$real"; then ok "gc removed 3 files and printed the bytes freed"; else notok "gc output"; fi
[[ ! -e $T_THREE ]] && ok "the closed session's transcript (10 d > closed_session_keep_days 7) is gone" || notok "closed session's transcript still there"
[[ ! -e $pdir/orphan-old.jsonl ]] && ok "the 45-day orphan is gone (transcript_keep_days 30)" || notok "old orphan still there"
[[ ! -e $cdir/rollout-2026-09-01T00-00-00-dead-beef.jsonl ]] && ok "the 60-day codex rollout of no session is gone" || notok "old codex rollout still there"
[[ -e $T_DEF && -e $T_TWO ]] && ok "live sessions' transcripts survive although 100 days old" || notok "a live session's transcript was deleted"
[[ -e $pdir/orphan-mid.jsonl && -e $pdir/orphan-new.jsonl ]] && ok "younger orphans stay (20 d, new)" || notok "a younger orphan was deleted"
[[ -L $pdir/evil-link.jsonl && $(cat "$work/victim.jsonl") == host-victim ]] && ok "a symlink (to a host file) was neither followed nor removed" || notok "symlink handling"
[[ -e $pdir/foreign.jsonl ]] && ok "a file owned by another uid is left alone" || notok "a foreign-owned file was deleted"
[[ -e $PELICAN_DATA_DIR/instances/g1/workspace/old-notes.txt ]] && ok "the workspace is untouched" || notok "a workspace file was deleted"
[[ "$(cat "$PELICAN_DATA_DIR"/instances/g1/sessions/*.json | md5sum)" == "$sess_before" ]] && ok "session records unchanged" || notok "session records changed"
[[ ! -e $PELICAN_DATA_DIR/instances/g1/sessions/three.closed ]] || diag "three.closed note kept (it ages out)"
# A resume of a live session still works (its old transcript is intact).
out="$(P turn g1 "resume me" --session two 2>&1)"; rc=$?
[[ $rc -eq 0 ]] && ok "a resume of the live session 'two' still works after the GC" || { notok "resume of the live session"; diag "$out"; }
out="$(P turn g1 "resume me" --session default 2>&1)"; rc=$?
[[ $rc -eq 0 ]] && ok "and so does 'default'" || { notok "resume of default"; diag "$out"; }
again="$(P gc g1 2>&1)"
grep -q 'removed 0 file' <<<"$again" && ok "a second run finds nothing to do" || { notok "second run"; diag "$again"; }

# ---------------- status and metrics ----------------
s="$(P status 2>&1)"
grep -qE '^gc: every 3600s; last run [0-9]+s ago \(pelican gc\): 0 file' <<<"$s" && grep -q 'total freed' <<<"$s" && ok "status shows the last gc run and the total freed" || { notok "status gc line"; diag "$(grep '^gc' <<<"$s")"; }
m="$(P metrics 2>&1)"
fr=$(awk '/^pelican_gc_files_removed_total /{print $2}' <<<"$m"); by=$(awk '/^pelican_gc_bytes_freed_total /{print $2}' <<<"$m")
[[ $fr == 3 && ${by:-0} -gt 0 ]] && ok "metrics: pelican_gc_files_removed_total 3, pelican_gc_bytes_freed_total $by" || { notok "metrics counters (files=$fr bytes=$by)"; diag "$(grep gc <<<"$m")"; }

# ---------------- byte cap, applied live by a reload ----------------
live_bytes=$(( $(stat -c %s "$T_DEF") + $(stat -c %s "$T_TWO") ))
fsz() { local f; for f in c1 c2 c3; do :; done; }
for i in 1 2 3; do head -c 600 /dev/zero | tr '\0' 'x' >"$pdir/cap-$i.jsonl"; chown "$uid" "$pdir/cap-$i.jsonl"; ago "$pdir/cap-$i.jsonl" $i; done
# Everything else non-live is gone or fresh; set the cap to live + the files
# that must stay: orphan-mid (17 bytes), orphan-new (17), the foreign file (13)
# and the symlink are not counted; cap = live + 600 + 100 slack keeps only cap-1.
others=$(( $(stat -c %s "$pdir/orphan-mid.jsonl") + $(stat -c %s "$pdir/orphan-new.jsonl") ))
cap=$(( live_bytes + others + 700 ))
write_conf "interval = \"1h\"
transcript_max_bytes_per_instance = \"${cap}B\""
P config reload >/dev/null 2>&1 && ok "config reload with a new [gc] cap" || notok "config reload"
cp="$(P gc g1 2>&1)"; diag "$cp"
# cap-3 (3 d) and cap-2 (2 d) are the oldest of the unprotected files: they go
# first; cap-1 (1 d) stays. orphan-mid (20 d) is older than all of them, so it
# goes before them.
if [[ ! -e $pdir/cap-3.jsonl && ! -e $pdir/cap-2.jsonl && -e $pdir/cap-1.jsonl && ! -e $pdir/orphan-mid.jsonl ]]; then ok "the byte cap removed the oldest non-live files first (orphan-mid 20 d, cap-3, cap-2) and stopped at the cap"; else notok "cap order: mid=$(ls $pdir/orphan-mid.jsonl 2>&1 | head -1) c3=$([[ -e $pdir/cap-3.jsonl ]] && echo y) c2=$([[ -e $pdir/cap-2.jsonl ]] && echo y) c1=$([[ -e $pdir/cap-1.jsonl ]] && echo y)"; fi
[[ -e $T_DEF && -e $T_TWO ]] && ok "the cap never touches a live transcript" || notok "cap deleted a live transcript"
grep -q 'reason\|byte' <<<"$cp" && grep -q 'over transcript_max_bytes_per_instance' <<<"$cp" && ok "the report gives the reason (over transcript_max_bytes_per_instance)" || notok "cap reason missing"

# ---------------- a running turn: skipped ----------------
mockset "/__set?cmd=$(urlenc 'sleep 14')"
P turn g1 "slow" --session two --detach >/dev/null 2>&1
for _ in $(seq 50); do P list 2>/dev/null | grep -q 'running' && break; sleep 0.2; done
printf '{"orphan":"x"}\n' >"$pdir/orphan-busy.jsonl"; chown "$uid" "$pdir/orphan-busy.jsonl"; ago "$pdir/orphan-busy.jsonl" 90
busy="$(P gc g1 2>&1)"
grep -q 'g1: skipped (a turn is running)' <<<"$busy" && [[ -e $pdir/orphan-busy.jsonl ]] && ok "an instance with a running turn is skipped" || { notok "running turn not skipped"; diag "$busy"; }
P await --until result g1 --timeout 60s >/dev/null 2>&1
mockset "/__set?cmd=$(urlenc 'ls')"
for _ in $(seq 100); do P list 2>/dev/null | grep -q 'running' || break; sleep 0.2; done

# ---------------- the periodic pass ----------------
write_conf 'interval = "2s"'
P config reload >/dev/null 2>&1 && ok "config reload: interval 2s" || notok "config reload (interval)"
gone=0; for _ in $(seq 100); do [[ -e $pdir/orphan-busy.jsonl ]] || { gone=1; break; }; sleep 0.2; done
[[ $gone -eq 1 ]] && ok "the periodic pass removed the aged orphan on its own" || { notok "periodic pass did not run"; diag "$(tail -5 "$logf")"; }
sleep 0.5
s="$(P status 2>&1)"
grep -qE '^gc: every 2s; last run [0-9]+s ago \(periodic\)' <<<"$s" && ok "status: last run by the periodic pass" || { notok "status after the periodic pass"; diag "$(grep '^gc' <<<"$s")"; }
[[ -e $T_DEF && -e $T_TWO ]] && ok "the periodic pass kept the live transcripts" || notok "periodic pass deleted a live transcript"
write_conf 'enabled = false'
P config reload >/dev/null 2>&1
printf '{"orphan":"y"}\n' >"$pdir/orphan-off.jsonl"; chown "$uid" "$pdir/orphan-off.jsonl"; ago "$pdir/orphan-off.jsonl" 90
sleep 5
[[ -e $pdir/orphan-off.jsonl ]] && ok "enabled = false stops the periodic pass" || notok "periodic pass ran while disabled"
out="$(P gc g1 2>&1)"
[[ ! -e $pdir/orphan-off.jsonl ]] && ok "pelican gc still works on demand when the periodic pass is off" || { notok "on-demand gc while disabled"; diag "$out"; }

# ---------------- owner scoping ----------------
if [[ $st_created -eq 1 ]]; then
  # The stranger (socket_group member, not admin) owns nothing here.
  cp "$PELICAN" "$work/pelican-other"; chmod 755 "$work/pelican-other"
  OP() { timeout 60 setpriv --reuid "$st" --regid "$sg" --clear-groups env -i PATH=/usr/bin:/bin HOME="$work" PELICAN_RUN_DIR="$PELICAN_RUN_DIR" "$work/pelican-other" "$@"; }
  out="$(OP gc g1 2>&1)"; rc=$?
  if [[ $rc -ne 0 ]] && grep -q 'not yours' <<<"$out"; then ok "a non-owner cannot gc someone else's instance"; else notok "non-owner gc: rc=$rc $out"; fi
  out="$(OP gc --dry-run 2>&1)"; rc=$?
  if [[ $rc -eq 0 ]] && ! grep -q 'g1' <<<"$out"; then ok "a non-owner's bare 'gc' covers none of someone else's instances"; else notok "non-owner bare gc: rc=$rc $out"; fi
else
  ok "# SKIP could not create the stranger user or group"
fi

echo "1..$n"
[[ $failed -eq 0 ]]
