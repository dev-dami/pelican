#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# jf2-turn: agent instances across daemon restarts, lost sessions, OOM and
# full-disk messages, against a real daemon, the real claude CLI and the
# local mock LLM (tests/e2e/a2_agent_mock.js). Root only (cgroup checks).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_jf2turn_restart.sh
#
# Checks: SIGTERM and SIGKILL restarts keep idle agent instances turn-ready
# (no "re-adopt ...: Empty", no resume needed); a daemon killed mid-turn:
# the orphan CLI tree is killed at the next start (never adopted as the
# instance's program), a failed-turn event `<i>.agent.result
# {error:"daemon restarted"}` is journaled, the next turn works; event seqs
# continue across restarts (one seq space); a turn killed right after the
# CLI printed its session id never bricks the instance (session not saved
# or healed); a stored session with no session file is dropped with a
# notice; an evicted (not user-hibernated) instance is resumed by a turn;
# an OOM-killed turn says "This peck reached its memory limit"; a full data dir
# says "no space left on device (data dir ...)"; a client cannot forge
# `<i>.agent.*` events.
# Creates: mktemp dir (a 512 MiB tmpfs mounted on its data dir), cgroup
# /sys/fs/cgroup/pelican-test-jf2turn-<pid>, user ptj2<pid>; removes exactly
# those. No real API is called (fake key, 127.0.0.1 only).
# SKIP (exit 0) when not root, or node / claude is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_jf2turn: no binary at $PELICAN" >&2; exit 2; }
MOCK="$repo/tests/e2e/a2_agent_mock.js"
[[ $(id -u) -eq 0 ]] || { echo "SKIP: root only"; exit 0; }
command -v node >/dev/null && command -v claude >/dev/null || { echo "SKIP: needs node and claude"; exit 0; }
CL="$(readlink -f "$(command -v claude)")"

work="$(mktemp -d /tmp/pelican-jf2turn-XXXX)"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
mounted=0
mount -t tmpfs -o size=512m,mode=0755 tmpfs "$PELICAN_DATA_DIR" && mounted=1
logf="$work/daemon.log"; : >"$logf"
cg="/sys/fs/cgroup/pelican-test-jf2turn-$$"; cg_ours=0; [[ -e $cg ]] || cg_ours=1
sb="ptj2$$"; sb="${sb:0:31}"; sb_created=0 daemon_pid="" mock_pid=""
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
sb_created=1
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
stop_daemon() { # $1 = TERM|KILL
  [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null || return 0
  kill "-$1" "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$daemon_pid" 2>/dev/null; wait "$daemon_pid" 2>/dev/null; daemon_pid=""
}
cleanup() {
  stop_daemon TERM
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then kill_uid "$sb"; sleep 0.2; userdel "$sb" 2>/dev/null; fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 120 "$PELICAN" "$@"; }
echo "# t_jf2turn: work=$work claude=$CL tmpfs=$mounted"

PORT=$((23000 + $$ % 20000))
PORT=$PORT STREAM_SECS=1 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }

printf 'sk-ant-fake-%s-jf2key\n' "$$" >"$work/etc/claude.key"; chmod 600 "$work/etc/claude.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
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
turn_timeout = "120s"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"

[agents.gateway]
allow_http_loopback = true
EOF

CGROOT="$cg"
start_daemon() {
  (umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$CGROOT") >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  local up=0; for _ in $(seq 150); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
  [[ $up -eq 1 ]]
}
check "daemon up" start_daemon || { diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; }
out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }

# dx-env: a turn runs in the leaf <instance>/t-<session>-<seq>: read the subtree.
inst_procs() { local d; d="$(find "$cg" -type d -name "i-$1" 2>/dev/null | head -1)"; [[ -n $d ]] && find "$d" -name cgroup.procs -exec cat {} + 2>/dev/null; }
# dx-env: the session lives in sessions/default.json (a v0.2 agent.json
# until the first save moves it there).
meta_file() { local d="$PELICAN_DATA_DIR/instances/$1"; if [[ -f $d/sessions/default.json ]]; then echo "$d/sessions/default.json"; else echo "$d/agent.json"; fi; }
meta_session() { sed -n 's/.*"\(harness_\)\{0,1\}session":"\([^"]*\)".*/\2/p' "$(meta_file "$1")" 2>/dev/null | sed 's/^default$//'; }
max_seq() { grep -o '"seq":[0-9]*' "$@" 2>/dev/null | cut -d: -f2 | sort -n | tail -1; }
state_of() { P list 2>/dev/null | awk -v i="$1" '$1 == i {print $2}'; }

mockset "/__set?cmd=true"
for i in d1 d2; do out="$(P spawn "$i" --agent claude 2>&1)" || { notok "spawn $i"; diag "$out"; }; done
out="$(P turn d1 "hello-$$" --json 2>&1)"; check "turn 1 on d1" test $? -eq 0 || diag "$out"
printf '%s\n' "$out" >"$work/seq1.json"
seq1="$(max_seq "$work/seq1.json")"
s1="$(meta_session d1)"
check "turn 1 saved a session" test -n "$s1"
gone=0; for _ in $(seq 50); do [[ -e $PELICAN_DATA_DIR/instances/d1/turn.running ]] || { gone=1; break; }; sleep 0.1; done
check "the turn marker goes once the turn's journaled result is durable" test $gone -eq 1

# --- clean SIGTERM restart: idle agent instances stay turn-ready ----------------
stop_daemon TERM
check "daemon restarts after SIGTERM" start_daemon || diag "$(tail -20 "$logf")"
check "no 'Empty; killing it' re-adopt for agent instances" bash -c "! grep -q 're-adopt d[12]: Empty' '$logf'"
out="$(P turn d1 "after-term-$$" --json 2>&1)"; rc=$?
check "turn after SIGTERM restart works with no resume" test $rc -eq 0 || diag "$out"
check "the session survived the restart" test "$(meta_session d1)" = "$s1"
printf '%s\n' "$out" >"$work/seq2.json"
seq2="$(max_seq "$work/seq2.json")"
check "event seqs continue across a restart ($seq1 -> $seq2)" test -n "$seq1" -a -n "$seq2" -a "${seq2:-0}" -gt "${seq1:-0}"
out="$(P turn d2 "fresh-after-term-$$" 2>&1)"; check "a never-used agent instance also takes a turn after restart" test $? -eq 0 || diag "$out"

# --- SIGKILL restart, idle ---------------------------------------------------------
stop_daemon KILL
check "daemon restarts after SIGKILL" start_daemon || diag "$(tail -20 "$logf")"
out="$(P turn d1 "after-kill-$$" --json 2>&1)"; rc=$?
check "turn after SIGKILL restart works with no resume" test $rc -eq 0 || diag "$out"
seq3="$(max_seq <(printf '%s\n' "$out"))"
check "seqs still increase after a SIGKILL ($seq2 -> $seq3)" test "${seq3:-0}" -gt "${seq2:-0}"
# jf2-chaos2: idle agent instances have empty cgroups; removing them is not a kill.
check "empty agent cgroups are not logged as killed leftovers" bash -c "! grep -q 'killed leftover.*i-d[12]' '$logf'" || diag "$(grep 'leftover' "$logf" | tail -3)"
# jf2-chaos2: status --json says the STATE the text shows.
check "status --json agrees with the text (idle)" test "$(P status d2 --json | jq -r .state)" = "$(P status d2 | awk '/^state:/ {print $2}')"

# --- SIGKILL mid-turn: orphan killed, failed turn recorded, next turn works -----
# ALWAYS: the mock streams slowly also in a resumed session.
mockset "/__set?secs=8"; mockset "/__set?always=1"
P turn d1 "orphan-$$" >"$work/orphan.out" 2>&1 &
bg=$!
usage_in() { sed -n 's/.*"usage_input_tokens":\([0-9]*\).*/\1/p' "$(meta_file "$1")" 2>/dev/null; }
in0="$(usage_in d1)"
for _ in $(seq 50); do [[ -n "$(inst_procs d1)" ]] && break; sleep 0.1; done
# Past one 5 s usage save while the stream (8 s) still runs (jf2-chaos2).
sleep 6.5
check "a turn is running in d1's cgroup" test -n "$(inst_procs d1)"
stop_daemon KILL
wait $bg 2>/dev/null
sleep 0.3
check "the orphan CLI outlives the killed daemon (precondition)" test -n "$(inst_procs d1)"
mockset "/__set?secs=1"; mockset "/__set?always=0"
check "daemon restarts after a mid-turn SIGKILL" start_daemon || diag "$(tail -20 "$logf")"
check "the orphan turn tree was killed at startup" test -z "$(inst_procs d1)" || diag "$(inst_procs d1 | xargs -r ps -o pid,args -p)"
check "the orphan was not re-adopted as the instance's program" bash -c "! grep -q 're-adopted running instance d1' '$logf'"
check "the interrupted turn is recorded as failed (journal: daemon restarted)" bash -c "grep -rqa --exclude-dir=instances 'd1.agent.result.*daemon restarted\\|daemon restarted.*d1.agent.result' '$PELICAN_DATA_DIR'" || diag "$(grep -a 'd1' "$logf" | tail -5)"
check "usage of the turn cut short by the daemon kill was saved (input ${in0:-0} -> $(usage_in d1))" test "$(usage_in d1)" -gt "${in0:-0}"
# jf2-chaos2: the 'daemon restarted' result is readable where the lost
# connection message points: await --until result, status, list.
out="$(P await --until result d1 --timeout 5s 2>&1)"; rc=$?
check "await --until result reports the 'daemon restarted' result (rc 1, not 3)" test $rc -eq 1 -a -n "$(grep 'daemon restarted' <<<"$out")" || diag "rc=$rc $out"
check "status shows the last turn failed: daemon restarted" bash -c "'$PELICAN' status d1 | grep -q 'last turn: failed (daemon restarted)'" || diag "$(P status d1)"
stop_daemon TERM
check "daemon restarts again (last result kept)" start_daemon || diag "$(tail -20 "$logf")"
out="$(P await --until result d1 --timeout 5s 2>&1)"; rc=$?
check "... after another restart await still reports it" test $rc -eq 1 -a -n "$(grep 'daemon restarted' <<<"$out")" || diag "rc=$rc $out"
check "... and list --json carries it" bash -c "'$PELICAN' list --json | jq -e '.instances[] | select(.name==\"d1\") | .last_result.code == \"daemon restarted\"' >/dev/null"
out="$(P turn d1 "after-orphan-$$" 2>&1)"; rc=$?
check "the next turn after the orphan works" test $rc -eq 0 || diag "$out"
check "d1 was never evicted by the restarts" test "$(state_of d1)" != "evicted"

# --- jf2-chaos2: a daemon killed mid agent-spawn leaves no half-made instance ------
# Needs a binary with test hooks (`zig build`, Debug, or -Dtest-hooks=true);
# a release binary has the hook compiled out, so this block is skipped.
if grep -qa PELICAN_TEST_CRASH_AT "$PELICAN"; then
stop_daemon TERM
export PELICAN_TEST_CRASH_AT=spawn
check "daemon starts with the spawn crash hook" start_daemon || diag "$(tail -20 "$logf")"
unset PELICAN_TEST_CRASH_AT
out="$(P spawn s9 --agent claude 2>&1)"; rc=$?
check "a spawn whose daemon dies mid-way says lost connection (no raw ConnectionClosed)" test $rc -ne 0 -a -n "$(grep 'lost connection to the daemon' <<<"$out")" || diag "rc=$rc $out"
check "... never the raw error name" bash -c "! grep -q 'ConnectionClosed' <<<\"\$1\"" _ "$out"
stop_daemon KILL
check "the half-spawned instance dir exists with its marker (precondition)" test -e "$PELICAN_DATA_DIR/instances/s9/spawn.incomplete"
check "daemon restarts after the mid-spawn kill" start_daemon || diag "$(tail -20 "$logf")"
check "the interrupted spawn is rolled back at startup" grep -q 'instance s9: its spawn was interrupted.*rolled back' "$logf" || diag "$(grep -a s9 "$logf" | tail -3)"
out="$(P spawn s9 --agent claude 2>&1)"; check "the same name spawns again (not 'exists')" test $? -eq 0 || diag "$out"
out="$(P turn s9 "after-spawn-crash-$$" 2>&1)"; check "... and takes a turn (an agent instance)" test $? -eq 0 || diag "${out:0:400}"
check "a completed spawn has no marker" test ! -e "$PELICAN_DATA_DIR/instances/s9/spawn.incomplete"
P destroy s9 >/dev/null 2>&1
else
  echo "# skip: mid-spawn crash checks (binary built without test hooks)"
fi

# --- a first turn killed right after the session line -----------------------------
P spawn d3 --agent claude >/dev/null 2>&1
mockset "/__set?secs=8"
P turn d3 "killme-$$" --json >"$work/d3.out" 2>&1 &
bg=$!
for _ in $(seq 100); do grep -q '"d3.agent.session"' "$work/d3.out" 2>/dev/null && break; sleep 0.1; done
check "the CLI printed its session id" grep -q '"d3.agent.session"' "$work/d3.out"
for d in "$cg"/*/i-d3 "$cg"/i-d3; do [[ -f $d/cgroup.kill ]] && echo 1 >"$d/cgroup.kill"; done
wait $bg 2>/dev/null
mockset "/__set?secs=1"
s3="$(meta_session d3)"
if [[ -n $s3 ]]; then
  check "a kept session has its session file" bash -c "ls '$PELICAN_DATA_DIR'/instances/d3/agent/.claude/projects/*/'$s3'.jsonl >/dev/null 2>&1"
else ok "the killed turn's session was not saved (no session file yet)"; fi
out="$(P turn d3 "after-kill-first-$$" 2>&1)"; rc=$?
check "the next turn on d3 works (not bricked)" test $rc -eq 0 || diag "$out"

# --- a stored session with no session file (instance bricked by an older build) ---
bogus="00000000-dead-beef-0000-000000000000"
mf="$(meta_file d3)"; sk=session; [[ $mf == */sessions/default.json ]] && sk=harness_session
sed -i "s/\"$sk\":\"[^\"]*\"/\"$sk\":\"$bogus\"/" "$mf"
grep -q "$bogus" "$mf" || sed -i "s/}\$/,\"$sk\":\"$bogus\"}/" "$mf"
out="$(P turn d3 "heal-$$" --json 2>&1)"; rc=$?
check "a turn with a lost stored session heals and works" test $rc -eq 0 || diag "${out:0:600}"
check "... with a notice saying the session could not be resumed" grep -q 'cannot be resumed' <<<"$out"
check "... and a fresh session is stored" test -n "$(meta_session d3)" -a "$(meta_session d3)" != "$bogus"

# --- a lost session the CLI itself reports: one agent.result per turn --------------
# The session file is there (so the turn resumes it) but holds nothing claude
# can resume: claude prints a failed result, and the turn is retried.
lose_session() {
  local mf sk=session lost="11111111-dead-beef-0000-000000000000" f
  mf="$(meta_file d3)"; [[ $mf == */sessions/default.json ]] && sk=harness_session
  f="$(ls "$PELICAN_DATA_DIR"/instances/d3/agent/.claude/projects/*/*.jsonl | head -1)"
  : >"${f%/*}/$lost.jsonl"; chown --reference="$f" "${f%/*}/$lost.jsonl"
  sed -i "s/\"$sk\":\"[^\"]*\"/\"$sk\":\"$lost\"/" "$mf"
  # A refused retry leaves no session in the file at all.
  grep -q "$lost" "$mf" || sed -i "s/}\$/,\"$sk\":\"$lost\"}/" "$mf"
}
lost_seen() { grep -c 'has no record of session' "$logf"; }
results() { grep -c '"topic":"d3.agent.result"' "$1"; }
# The refusal of the retry: the API key goes away while the first try runs.
hide_key_when_running() {
  for _ in $(seq 200); do [[ -n $(inst_procs d3) ]] && break; sleep 0.02; done
  mv "$work/etc/claude.key" "$work/etc/claude.key.away"
}
# Waits for the turn's result (up to 50 s, a busy box is slow to start claude
# twice), then 3 s more for a second one that must not come.
journaled() {
  for _ in $(seq 250); do [[ $(results "$work/d3.ev") -ge 1 ]] && break; sleep 0.2; done
  sleep 3; kill "$aw" 2>/dev/null; wait "$aw" 2>/dev/null; results "$work/d3.ev"
}
follow() { "$PELICAN" await d3.agent.result --count 0 --timeout 60s --json >"$work/d3.ev" 2>&1 & aw=$!; sleep 0.5; }
for mode in attached detached; do
  for retry in works refused; do
    lose_session; follow; seen="$(lost_seen)"
    if [[ $mode == detached ]]; then P turn d3 "lost-$mode-$retry-$$" --detach >/dev/null 2>&1
    else P turn d3 "lost-$mode-$retry-$$" --json >"$work/d3.out" 2>&1 & bg=$!; fi
    [[ $retry == refused ]] && hide_key_when_running
    [[ $mode == attached ]] && wait "$bg"
    got="$(journaled)"
    [[ $retry == refused ]] && mv "$work/etc/claude.key.away" "$work/etc/claude.key"
    check "lost session, $mode, retry $retry: claude reported it lost" test "$(lost_seen)" -gt "$seen"
    check "lost session, $mode, retry $retry: one agent.result" test "$got" = 1 || diag "got=$got $(cat "$work/d3.ev" | head -c 1500)"
    if [[ $retry == refused ]]; then
      check "... and it says the retry was refused" grep -q 'retry with a fresh one was refused' "$work/d3.ev"
    else
      check "... and it is the retry's success" grep -q '"ok":true' "$work/d3.ev"
    fi
  done
done

# --- evicted by the daemon vs hibernated by the user ------------------------------
P hibernate d2 >/dev/null 2>&1
out="$(P turn d2 "user-hib-$$" 2>&1)"
check "a user-hibernated instance still says resume first" grep -q "resume it first" <<<"$out" || diag "$out"
rm -f "$PELICAN_DATA_DIR/instances/d2/agent.hibernated"   # as if the governor had evicted it
out="$(P turn d2 "gov-evicted-$$" --json 2>&1)"; rc=$?
check "a turn resumes an instance the daemon evicted" test $rc -eq 0 || diag "${out:0:600}"
check "... and says so in a notice" grep -q 'resumed for this turn' <<<"$out"

# --- clients cannot forge daemon topics --------------------------------------------
out="$(P emit job9.agent.result '{"ok":true}' 2>&1)"
check "emit of <name>.agent.* is refused even with no such instance" grep -qi "daemon topic\|permission" <<<"$out" || diag "$out"

# --- OOM message -------------------------------------------------------------------
P spawn d4 --agent claude --memory 160M >/dev/null 2>&1
mockset "/__set?cmd=head%20-c%20600M%20%2Fdev%2Fzero%20%7C%20tail%20%3E%2Fdev%2Fnull"
out="$(P turn d4 "oom-$$" 2>&1)"; rc=$?
check "an OOM-killed turn names the memory limit" test $rc -ne 0 -a -n "$(grep 'This peck reached its memory limit of 160 MiB' <<<"$out")" || diag "rc=$rc ${out:0:600}"
mockset "/__set?cmd=true"

# --- full data dir -----------------------------------------------------------------
if [[ $mounted -eq 1 ]]; then
  dd if=/dev/zero of="$PELICAN_DATA_DIR/fill" bs=1M status=none 2>/dev/null
  out="$(P turn d1 "nospace-$$" --json 2>&1)"; rc=$?
  # Refused before the CLI runs, or run with its session/usage not saved:
  # either way the message names the cause and the data dir.
  check "a turn on a full data dir says no space left on device (data dir ...)" grep -q "no space left on device (data dir $PELICAN_DATA_DIR" <<<"$out" || diag "rc=$rc ${out:0:600}"
  check "... never an opaque IoFailed/OpenFailed" bash -c "! grep -q 'IoFailed\|OpenFailed' <<<\"\$1\"" _ "$out"
  rm -f "$PELICAN_DATA_DIR/fill"
  sleep 1
  out="$(P turn d1 "space-again-$$" 2>&1)"; check "after freeing space the next turn works" test $? -eq 0 || diag "${out:0:400}"
else ok "# SKIP no tmpfs for the full-disk check"; fi

# --- restart dedupe and storage freezes from markers --------------------------
stop_daemon TERM
printf 'result 5\n' >"$PELICAN_DATA_DIR/instances/d2/turn.running"   # its result was journaled
: >"$PELICAN_DATA_DIR/instances/d3/storage-frozen"                   # frozen by the previous daemon
check "daemon restarts (markers left)" start_daemon || diag "$(tail -20 "$logf")"
check "a turn whose result was recorded is not re-reported as 'daemon restarted'" bash -c "! grep -q 'agent instance d2: its interrupted turn' '$logf'"
check "... and its marker is gone" test ! -e "$PELICAN_DATA_DIR/instances/d2/turn.running"
out="$(P turn d3 "frozen-$$" 2>&1)"
check "a storage freeze recorded before the restart refuses turns at once" grep -q "storage" <<<"$out" || diag "${out:0:400}"
got=""; for _ in $(seq 60); do out="$(P turn d3 "thawed-$$" 2>&1)" && { got=1; break; }; sleep 1; done
check "... until the first scan releases it" test -n "$got" || diag "${out:0:400}"

for i in d1 d2 d3 d4; do P destroy "$i" >/dev/null 2>&1; done

# --- no cgroup (the cgroup root is not a cgroup): nothing runs uncapped -------
stop_daemon TERM
mkdir -p "$work/nocg"; CGROOT="$work/nocg"
check "daemon starts without an instance cgroup tree" start_daemon || diag "$(tail -20 "$logf")"
P spawn n1 --agent claude >/dev/null 2>&1
out="$(P turn n1 "nocg-$$" 2>&1)"; rc=$?
check "without cgroups a turn is refused: no memory cap can be enforced" test $rc -ne 0 -a -n "$(grep 'cannot enforce a peck' <<<"$out")" || diag "rc=$rc ${out:0:400}"
P destroy n1 >/dev/null 2>&1
check "no process left in any instance cgroup" test -z "$(find "$cg" -path '*/i-*' -name cgroup.procs -exec cat {} + 2>/dev/null)"
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av '^ ' "$logf" | tail -40)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
