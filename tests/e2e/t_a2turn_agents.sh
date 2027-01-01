#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# a2-turn: Claude Code and Codex as per-turn agents in Pelican instances,
# against a real daemon and the local mock LLM (tests/e2e/a2_agent_mock.js).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2turn_agents.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2turn_agents.sh --rootless  # root re-runs it as temp user pta2t<pid>: light rung
#
# Per agent (claude, codex): spawn --agent; turn 1 -> session saved in the
# instance's agent.json; the mock's tool call runs a shell command in the
# instance (side effect in the workspace); turn 2 resumes the same session
# (the mock's request log shows turn 1's prompt in turn 2's history); no
# process left in the instance between turns; hibernate + resume, then
# turn 3 still resumes. Claude also: a second concurrent turn waits in the
# is refused as busy, and a turn whose tool hangs is killed at its timeout with its whole
# process tree. The fake API key reaches the mock but never the daemon log,
# the instance meta or the journal.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-a2turn-<pid>
# (root), users ptsb<pid> (sandbox) / pta2t<pid> (--rootless); removes
# exactly those. No real API is called (fake keys, 127.0.0.1 only).
# SKIP (exit 0) when node, claude or codex is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_a2turn: no binary at $PELICAN" >&2; exit 2; }
MOCK="${A2T_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"

find_bins() {
  command -v node >/dev/null || return 1
  CL="${A2T_CLAUDE:-}"; CX="${A2T_CODEX:-}"
  if [[ -z $CL ]]; then command -v claude >/dev/null || return 1; CL="$(readlink -f "$(command -v claude)")"; fi
  if [[ -z $CX ]]; then
    command -v codex >/dev/null || return 1
    local js; js="$(readlink -f "$(command -v codex)")"
    CX="$(dirname "$js")/../node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
    [[ -x $CX ]] || CX="$js"
    CX="$(readlink -f "$CX")"
  fi
}

# ---------------------------------------------------------------------------
# --rootless (as root): hard-link the CLIs where a temp user can read them,
# then re-run this script as that user inside a test cgroup.
# ---------------------------------------------------------------------------
if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_a2turn: --rootless is run as root" >&2; exit 2; }
  find_bins || { echo "SKIP: needs node, claude, codex"; exit 0; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="pta2t$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-a2turn-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-a2turn-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_a2turn: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then kill_uid "$rl_user"; sleep 0.2; userdel "$rl_user" 2>/dev/null; fi
    rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  mkdir -p "$rl_work/bin" "$rl_work/home"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"; cp "$MOCK" "$rl_work/bin/mock.js"
  # Same filesystem: a hard link costs nothing (claude is ~400 MB).
  ln "$CL" "$rl_work/bin/claude" 2>/dev/null || cp "$CL" "$rl_work/bin/claude"
  # codex finds its helpers next to it: link its whole vendored package dir.
  cxpkg="$(dirname "$(dirname "$CX")")"
  if [[ -f $cxpkg/codex-package.json ]]; then
    cp -al "$cxpkg" "$rl_work/codexpkg" 2>/dev/null || cp -a "$cxpkg" "$rl_work/codexpkg"
    rl_cx="$rl_work/codexpkg/bin/codex"
  else
    ln "$CX" "$rl_work/bin/codex" 2>/dev/null || cp "$CX" "$rl_work/bin/codex"; rl_cx="$rl_work/bin/codex"
  fi
  chmod 755 "$rl_work" "$rl_work/bin"; chmod 644 "$rl_work/bin/mock.js"
  chown "$rl_user:" "$rl_work/home"
  mkdir "$rl_cg" && rl_cg_created=1 && echo 768M >"$rl_cg/memory.max"
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$rl_cg" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" A2T_WORK_PARENT="$rl_work/home" \
    A2T_CLAUDE="$rl_work/bin/claude" A2T_CODEX="$rl_cx" A2T_MOCK="$rl_work/bin/mock.js" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

find_bins || { echo "SKIP: needs node, claude, codex"; exit 0; }
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${A2T_WORK_PARENT:-/tmp}/pelican-a2turn-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-a2turn-$$"; [[ -e $cg ]] || cg_ours=1
  sb="ptsb$$"; sb="${sb:0:31}"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
  sb_created=1
fi
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
cleanup() {
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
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
echo "# t_a2turn: uid=$(id -u) work=$work claude=$CL codex=$CX"

PORT=$((21000 + $$ % 20000))
REQLOG="$reqlog" PORT=$PORT STREAM_SECS=1 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }

key_cl="sk-ant-fake-$$-$RANDOM-claudekey"; key_cx="sk-fake-$$-$RANDOM-openaikey"
printf '%s\n' "$key_cl" >"$work/etc/claude.key"; printf '%s\n' "$key_cx" >"$work/etc/openai.key"
chmod 600 "$work/etc/claude.key" "$work/etc/openai.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "256MiB"
memory_max = "256MiB"
storage_max = "64MiB"

[security]
# The mock listens on host loopback: the instance needs the shared host
# netns ("host"; "allow" goes through the egress proxy on full and light,
# which refuses loopback).
network = "host"
$([[ $is_root -eq 1 ]] && echo "sandbox_user = \"$sb\"")

[agents]
claude = "$CL"
codex = "$CX"
claude_base_url = "http://127.0.0.1:$PORT"
codex_base_url = "http://127.0.0.1:$PORT/v1"
turn_timeout = "120s"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"
openai_api_key_file = "$work/etc/openai.key"

[agents.gateway]
# a2-creds: the base URLs above are the gateway's upstreams; plain http only
# to loopback, and only with this opt-in.
allow_http_loopback = true
EOF

if [[ $is_root -eq 1 ]]; then
  out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
fi
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
(umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
rung="$(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"
diag "rung: $rung"

# Live agent processes: root, everything the sandbox user runs plus the
# instance cgroup; rootless, the hard-linked CLIs (paths unique to this run)
# and the tool's marker process. (Claude Code refuses a bare `sleep`.)
agent_procs() {
  # Root: everything in any instance cgroup of this run (not by uid: the
  # host may run unrelated processes under the uid useradd picks).
  if [[ $is_root -eq 1 ]]; then find "$cg" -path "*/i-*" -name cgroup.procs -exec cat {} + 2>/dev/null; else pgrep -f "^($CL|$CX)( |$)" 2>/dev/null; fi
  pgrep -f "dev/null -s 3$$" 2>/dev/null
}
procs_of() {
  local d
  if [[ $is_root -eq 1 ]]; then
    d="$(find "$cg" -type d -name "*$1*" 2>/dev/null | head -1)"
    [[ -n $d && -f $d/cgroup.procs ]] && cat "$d/cgroup.procs"
  fi
  agent_procs
}
# dx-env: the session lives in sessions/default.json (a v0.2 agent.json
# until the first save moves it there).
meta_file() { local d="$PELICAN_DATA_DIR/instances/$1"; if [[ -f $d/sessions/default.json ]]; then echo "$d/sessions/default.json"; else echo "$d/agent.json"; fi; }
meta_session() { sed -n 's/.*"\(harness_\)\{0,1\}session":"\([^"]*\)".*/\2/p' "$(meta_file "$1")" 2>/dev/null | sed 's/^default$//'; }
# Last LLM request whose body mentions $1: does it also carry $2 (history)?
history_has() { grep -F -- "$1" "$reqlog" | tail -1 | grep -qF -- "$2"; }

leg() { # $1 = claude|codex  $2 = instance name
  local kind=$1 i=$2 out rc s1 s2 s3
  # codex 0.171 sends no tools for a model it does not know: name a real one
  # (also checks that the recorded model reaches the CLI).
  local model=(); [[ $kind == codex ]] && model=(--model gpt-5.1-codex)
  out="$(P spawn "$i" --agent "$kind" "${model[@]}" 2>&1)"; check "$kind: spawn $i --agent $kind ${model[*]}" test $? -eq 0 || diag "$out"
  mockset "/__set?cmd=echo%20side-effect-$kind%20%3E%20marker-$kind.txt"
  out="$(P turn "$i" "first-$kind-$$ look around" 2>"$work/$i.t1.err")"; rc=$?
  check "$kind: turn 1 exits 0" test $rc -eq 0 || { diag "$out"; diag "$(cat "$work/$i.t1.err")"; diag "$(tail -15 "$logf")"; }
  s1="$(meta_session "$i")"
  check "$kind: turn 1 saved the CLI session in sessions/default.json" test -n "$s1"
  check "$kind: turn 1 streamed a tool call and a result" grep -q '^\[tool\]' "$work/$i.t1.err" || { diag "$out"; diag "$(cat "$work/$i.t1.err")"; }
  out="$(P read "$i" "marker-$kind.txt" 2>&1)"
  check "$kind: the tool's shell command ran inside the instance (workspace side effect)" test "$out" = "side-effect-$kind" || diag "read: $out"
  sleep 0.3
  check "$kind: no process in the instance between turns" test -z "$(procs_of "$i")" || diag "$(procs_of "$i" | xargs -r ps -o pid,user,stat,args -p | cut -c1-160; find "$cg" -type d -name "*$i*")"
  out="$(P turn "$i" "second-$kind-$$ continue" --json 2>&1)"; rc=$?
  check "$kind: turn 2 exits 0" test $rc -eq 0 || diag "$out"
  s2="$(meta_session "$i")"
  check "$kind: turn 2 keeps the session ($s1)" test -n "$s1" -a "$s1" = "$s2"
  check "$kind: turn 2's LLM request carries turn 1's prompt (resumed)" history_has "second-$kind-$$" "first-$kind-$$"
  check "$kind: --json streams $i.agent.* events" grep -q "\"topic\":\"$i.agent.text\"" <<<"$out"
  out="$(P hibernate "$i" 2>&1)"; check "$kind: hibernate between turns" test $? -eq 0 || diag "$out"
  out="$(P turn "$i" "hibernated-$kind" 2>&1)"
  check "$kind: a turn on a hibernated instance says resume first" grep -q "resume it first" <<<"$out"
  out="$(P resume "$i" 2>&1)"; check "$kind: resume" test $? -eq 0 || diag "$out"
  out="$(P turn "$i" "third-$kind-$$ after resume" 2>&1)"; rc=$?
  s3="$(meta_session "$i")"
  check "$kind: turn 3 after hibernate/resume exits 0 and keeps the session" test $rc -eq 0 -a "$s3" = "$s1" || diag "$out"
  check "$kind: turn 3's request still carries turn 1's prompt" history_has "third-$kind-$$" "first-$kind-$$"
}

leg claude c1
leg codex x1

# --- claude: busy, timeout --------------------------------------------------
# always=1: an old session streams the full slow reply again, not a 1 s one.
mockset "/__set?secs=4"
mockset "/__set?always=1"
P turn c1 "slow-$$" >/dev/null 2>&1 &
bg=$!
sleep 1.5
out="$(P turn c1 "concurrent-$$" 2>&1)"; rc=$?
# One turn at a time per instance: a second one is refused.
refused_busy() { [[ $1 -ne 0 ]] && grep -q 'a turn is already running' <<<"$2"; }
check "a second concurrent turn on the same instance is refused while the first runs" refused_busy $rc "$out" || diag "$out"
wait $bg
mockset "/__set?always=0"
mockset "/__set?secs=1"
# A fresh session: the mock only asks for a tool when the history has no tool result yet.
P spawn c2 --agent claude >/dev/null 2>&1
# The tool starts a detached grandchild and then hangs: the timeout must
# kill the CLI, the tool and the escaped grandchild.
mockset "/__set?cmd=setsid%20tail%20-f%20%2Fdev%2Fnull%20-s%203$$%20%3E%2Fdev%2Fnull%202%3E%261%20%3C%2Fdev%2Fnull%20%26%20tail%20-f%20%2Fdev%2Fnull%20-s%203$$"
t0=$(date +%s)
out="$(P turn c2 "hang-$$" --timeout 8s 2>&1)"; rc=$?
dt=$(( $(date +%s) - t0 ))
check "a hung turn is killed at its timeout (exit 124, ${dt}s)" test $rc -eq 124 -a $dt -lt 40 || diag "rc=$rc $out"
sleep 0.5
check "after the timeout no process of the turn is left (tool children too)" test -z "$(procs_of c2)" || diag "$(ps -ef | grep -E "dev/null -s 3$$" | grep -v grep)"
mockset "/__set?cmd=true"
out="$(P turn c2 "after-timeout-$$" 2>&1)"
check "the next turn after a timeout works" test $? -eq 0 || diag "$out"

# --- the instance stops during a turn ------------------------------------------
# hibernate: the turn is killed and reaped, answered "instance stopped";
# the session saved before survives (resume + turn works).
# always=1: the mock tells a turn's first request by its last message, not
# the whole history; c2 resumes a session that already holds tool results,
# which would otherwise cut the 6 s stream to 1 s and end the turn first.
mockset "/__set?always=1"
mockset "/__set?secs=6"
sess_c2="$(meta_session c2)"
P turn c2 "stopme-$$" >"$work/stop.out" 2>&1 &
bg=$!
sleep 2
out="$(P hibernate c2 2>&1)"; check "hibernate while a turn runs succeeds" test $? -eq 0 || diag "$out"
wait $bg; rc=$?
check "the running turn ends with 'instance stopped'" test $rc -ne 0 -a -n "$(grep 'instance stopped' "$work/stop.out")" || diag "rc=$rc $(cat "$work/stop.out")"
check "no agent process left after hibernate killed the turn" test -z "$(agent_procs)" || diag "$(agent_procs)"
mockset "/__set?secs=1"
mockset "/__set?always=0"
P resume c2 >/dev/null 2>&1
out="$(P turn c2 "after-stop-$$" --json 2>&1)"
check "after resume the next turn works and keeps the session" test $? -eq 0 -a -n "$sess_c2" -a "$(meta_session c2)" == "$sess_c2" || diag "$out"
# destroy + respawn under the same name: the old turn never touches the new one.
P spawn c3 --agent claude >/dev/null 2>&1
mockset "/__set?secs=6"
P turn c3 "doomed-$$" >"$work/stop3.out" 2>&1 &
bg=$!
sleep 2
out="$(P destroy c3 2>&1)"; check "destroy while a turn runs succeeds" test $? -eq 0 || diag "$out"
P spawn c3 --agent claude >/dev/null 2>&1
wait $bg
mockset "/__set?secs=1"
check "the destroyed instance's turn ends with 'instance stopped'" grep -q "instance stopped" "$work/stop3.out" || diag "$(cat "$work/stop3.out")"
sleep 0.5
check "the respawned same-name instance has no session from the old turn" test -z "$(meta_session c3)" || diag "$(cat "$(meta_file c3)")"
check "no agent process left after destroy killed the turn" test -z "$(agent_procs)" || diag "$(agent_procs)"

# --- prompt over one argv element (dx-limits) ----------------------------------
# Inline prompts stop at limits.max_prompt (124 KiB) with the upload hint; the
# same prompt by upload (turn --prompt-file) reaches claude on stdin. The
# argv-only refusal for configured adapters is checked in t_dx_harness.sh.
big="$(head -c 128000 /dev/zero | tr '\0' a)"
out="$(P turn c3 "$big" 2>&1)"; rc=$?
check "an inline prompt over limits.max_prompt is refused with the upload hint" test $rc -ne 0 -a -n "$(grep 'limits.max_prompt' <<<"$out" | grep 'upload')" || diag "rc=$rc ${out:0:300}"
printf '%s' "$big" >"$work/big-prompt.txt"
out="$(P turn c3 --prompt-file "$work/big-prompt.txt" 2>&1)"; rc=$?
check "the same prompt by upload runs (over the argv limit: claude reads it on stdin)" test $rc -eq 0 || diag "rc=$rc ${out:0:300}"

# --- storage verdict refuses turns ---------------------------------------------
dd if=/dev/zero of="$PELICAN_DATA_DIR/instances/c3/workspace/big" bs=1M count=80 status=none 2>/dev/null
got=""
for _ in $(seq 40); do
  out="$(P turn c3 "over-$$" 2>&1)"
  if grep -q "storage limit" <<<"$out"; then got=1; break; fi
  sleep 1
done
check "a turn on an instance over instance.storage_max is refused" test -n "$got" || diag "$out"
rm -f "$PELICAN_DATA_DIR/instances/c3/workspace/big"

# --- credentials --------------------------------------------------------------
check "the mock saw the configured claude key" grep -qF "\"key\":\"$key_cl\"" "$reqlog"
check "the mock saw the configured openai key" grep -qF "\"key\":\"$key_cx\"" "$reqlog"
check "no key in the daemon log" bash -c "! grep -qF -e '$key_cl' -e '$key_cx' '$logf'"
check "no key in instance meta or the journal (data dir minus agent homes)" \
  bash -c "! grep -rlF -e '$key_cl' -e '$key_cx' --exclude-dir=agent '$PELICAN_DATA_DIR'"

out="$(P turn nosuch "hi" 2>&1)"; check "turn on a missing instance fails cleanly" grep -q "not_found" <<<"$out" || diag "$out"
P spawn plain >/dev/null 2>&1
out="$(P turn plain "hi" 2>&1)"; check "turn on a non-agent instance says how to make one" grep -q "spawn <name> --agent" <<<"$out" || diag "$out"
out="$(P spawn bad --agent gemini 2>&1)"; check "spawn --agent with an unknown kind is refused" grep -q "unknown agent" <<<"$out" || diag "$out"

for i in c1 c2 c3 x1 plain; do P destroy "$i" >/dev/null 2>&1; done
check "no agent CLI or tool process left running" test -z "$(agent_procs)"
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av "^ " "$logf" | tail -40)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
