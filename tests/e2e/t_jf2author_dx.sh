#!/usr/bin/env bash
# jf2-author: the agent-author judge's DX notes, against a real daemon and
# the local mock LLM (tests/e2e/a2_agent_mock.js), with real claude/codex.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_jf2author_dx.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_jf2author_dx.sh --rootless  # root re-runs it as temp user ptjfa<pid>: light rung
#
# Checks: stdout/stderr are streamed (never pwrite at offset 0) so a
# redirect after existing content keeps it; doctor reads the running
# daemon's /proc/<pid>/environ to EOF (its PATH, not the default) and
# checks the key files; claude turns stream text_delta; codex results carry
# the last message and tool_use.input is a JSON object; await --until result
# follows a detached turn to its end; exec on an agent instance runs in it
# and shares its workspace (dx-env); list/status wording; a missing instance is named; config set
# 'k=""' writes an empty string; no key configured fails up front; the daily
# budget refusal names the instance and the limit; queued turns get position
# updates and the own-instance reason; a killed daemon is reported as a lost
# connection.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-jf2author-<pid>
# (root), users ptsb<pid> (sandbox) / ptjfa<pid> (--rootless); removes
# exactly those. No real API is called (fake keys, 127.0.0.1 only).
# SKIP (exit 0) when node, claude or codex is missing.
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_jf2author: no binary at $PELICAN" >&2; exit 2; }
MOCK="${JFA_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"

find_bins() {
  command -v node >/dev/null || return 1
  CL="${JFA_CLAUDE:-}"; CX="${JFA_CODEX:-}"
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
  [[ $(id -u) -eq 0 ]] || { echo "t_jf2author: --rootless is run as root" >&2; exit 2; }
  find_bins || { echo "SKIP: needs node, claude, codex"; exit 0; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="ptjfa$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-jf2author-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-jf2author-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_jf2author: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then userdel "$rl_user" 2>/dev/null; fi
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
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" JFA_WORK_PARENT="$rl_work/home" \
    JFA_CLAUDE="$rl_work/bin/claude" JFA_CODEX="$rl_cx" JFA_MOCK="$rl_work/bin/mock.js" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

find_bins || { echo "SKIP: needs node, claude, codex"; exit 0; }
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${JFA_WORK_PARENT:-/tmp}/pelican-jf2author-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR" "$work/etc2" "$work/pathbin"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-jf2author-$$"; [[ -e $cg ]] || cg_ours=1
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
  if [[ $sb_created -eq 1 ]]; then userdel "$sb" 2>/dev/null || echo "t_jf2author: could not delete $sb" >&2; fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
has_all() { local s="$1"; shift; local p; for p in "$@"; do grep -Eq -- "$p" <<<"$s" || return 1; done; }
P()     { timeout 120 "$PELICAN" "$@"; }
echo "# t_jf2author: uid=$(id -u) work=$work claude=$CL codex=$CX"

# --- 1. streamed stdout/stderr, no daemon needed ---------------------------
{ echo HEADER; "$PELICAN" version; "$PELICAN" nosuchcmd; } >"$work/v.log" 2>&1
check "a redirect after existing content keeps it (stdout and stderr streamed)" has_all "$(cat "$work/v.log")" '^HEADER$' 'pelican' "unknown command 'nosuchcmd'" || diag "$(cat "$work/v.log")"
check "HEADER is still the first line" test "$(head -1 "$work/v.log")" = HEADER

PORT=$((22000 + $$ % 20000))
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
allow_http_loopback = true

[governor]
max_live_turns = 1
queue_timeout = "150s"
EOF

if [[ $is_root -eq 1 ]]; then
  out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
fi
# The daemon's PATH holds a dir with `claude` in it: doctor must find it there.
ln -s "$CL" "$work/pathbin/claude"
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
(umask 022; export PATH="$work/pathbin:/usr/local/bin:/usr/bin:/bin"; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
diag "rung: $(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"

# --- 2. doctor vs the running daemon ----------------------------------------
# A config without [agents] paths: claude resolves on the daemon's own PATH,
# read from /proc/<pid>/environ to EOF (procfs says size 0).
: >"$work/etc2/pelican.toml"
out="$(PELICAN_CONFIG_DIR="$work/etc2" P doctor 2>&1)"
cl_line="$(grep -E ' claude: ' <<<"$out" | head -1)"
check "doctor: claude found on the running daemon's PATH (pid $daemon_pid), not 'will not find it'" has_all "$cl_line" "running daemon's PATH \(pid $daemon_pid\)" || diag "$out"
check "doctor: no fallback to the built-in PATH" bash -c "! grep -q 'built-in PATH' <<<\"\$1\"" _ "$out" || diag "$out"
check "doctor (no creds configured): says no API key is configured" grep -q "no API key configured for claude" <<<"$out" || diag "$out"
out="$(P doctor 2>&1)"
check "doctor: the claude and codex key files are readable by the daemon" has_all "$out" "claude key.*readable by the daemon" "codex key.*readable by the daemon" || diag "$out"

# --- 3. streaming, result message, tool_use input ---------------------------
for i in c1 c2 c3; do P spawn $i --agent claude >/dev/null 2>&1; done
P spawn x1 --agent codex --model gpt-5.1-codex >/dev/null 2>&1
# A session's first turn calls the mock's tool.
P turn c1 "deltas-$$" --json >"$work/c1.json" 2>"$work/c1.err"
check "claude: text_delta events arrive" grep -q '"c1.agent.text_delta"' "$work/c1.json" || diag "$(head -c 1500 "$work/c1.json")"
check "claude: tool_use.input is a JSON object" grep -q '"c1.agent.tool_use".*"input":{' "$work/c1.json" || diag "$(grep tool_use "$work/c1.json" | head -2)"
P turn x1 "codex-$$" --json >"$work/x1.json" 2>"$work/x1.err"
res="$(tail -1 "$work/x1.json")"
check "codex: result.message carries the last agent message (not empty)" has_all "$res" '"ok":true' '"message":"[^"]+' || diag "$res"
check "codex: tool_use.input is {\"command\": ...}" grep -q '"x1.agent.tool_use".*"input":{"command":' "$work/x1.json" || diag "$(grep tool_use "$work/x1.json" | head -2)"
check "codex: no text_delta (exec --json has none; documented)" bash -c "! grep -q 'agent.text_delta' '$work/x1.json'"
{ echo HEADER; P turn c2 "redir-$$"; } >"$work/redir.log" 2>&1; rc=$?
check "turn >log 2>&1 after a header: header kept, session, tool, result lines all there" has_all "rc=$rc $(cat "$work/redir.log")" '^rc=0 ' '\[session\]' '^\[tool\]' '^\[result\] ok=true' || diag "$(cat "$work/redir.log")"
check "turn >log 2>&1: HEADER is still the first line" test "$(head -1 "$work/redir.log")" = HEADER

# --- 5. await --until result -------------------------------------------------
mockset "/__set?secs=3"
out="$(P turn c1 "detached-$$" --detach 2>&1)"
check "detach hint names await --until result" grep -q "pelican await --until result c1" <<<"$out" || diag "$out"
P await --until result c1 >"$work/aw.out" 2>"$work/aw.err"; rc=$?
check "await --until result follows the turn to its end (exit 0, [result] ok=true)" has_all "rc=$rc $(cat "$work/aw.err")" '^rc=0 ' '\[result\] ok=true' || diag "rc=$rc $(cat "$work/aw.err" "$work/aw.out")"
check "await --until result printed the agent's text" test -s "$work/aw.out"
out="$(P await --until result c1 2>&1)"; rc=$?
check "await --until result after the turn ended: the kept last result, exit 0" has_all "rc=$rc $out" '^rc=0 ' '\[result\] ok=true \(the turn on .c1. ended [0-9]+ s before this await began\)' || diag "$out"
out="$(P await --until result c3 2>&1)"; rc=$?
check "await --until result, no turn ever ran: last result unknown, exit 3" has_all "rc=$rc $out" '^rc=3 ' 'has no recorded turn result' || diag "rc=$rc $out"
out="$(P list --json 2>&1)"
check "list --json: last_result on the agent row" grep -q '"last_result":{"ok":true' <<<"$out" || diag "${out:0:600}"
P turn c1 "detached2-$$" --detach >/dev/null 2>&1
P await --until result c1 --timeout 1s >"$work/awt.out" 2>"$work/awt.err"; rc=$?
check "await --until result that times out mid-turn: exit 124, says so" has_all "rc=$rc $(cat "$work/awt.err")" '^rc=124 ' 'timed out before the turn on .c1. ended' || diag "rc=$rc $(cat "$work/awt.err")"
P await --until result c1 >/dev/null 2>&1
mockset "/__set?secs=1"

# --- 6/8. wording --------------------------------------------------------------
# dx-env: an agent instance is an environment; exec runs in it and shares
# its workspace both ways (pelican write in, pelican read out).
P write c1 from-write.txt <<<"written-$$" >/dev/null 2>&1
out="$(P exec c1 -- sh -c 'cat from-write.txt && echo exec-$PPID > from-exec.txt' 2>&1)"; rc=$?
check "exec on an agent instance runs in its workspace (sees pelican write)" has_all "rc=$rc $out" '^rc=0 ' "written-$$" || diag "rc=$rc $out"
out="$(P read c1 from-exec.txt 2>&1)"
check "exec on an agent instance: its writes are in the same instance (pelican read)" has_all "$out" '^exec-' || diag "$out"
# The result event can arrive before the CLI tree has exited (state finishing).
for _ in $(seq 150); do P list --json 2>/dev/null | jq -e '.instances[] | select(.name=="c1") | .state=="idle"' >/dev/null && break; sleep 0.1; done
out="$(P list 2>&1)"
check "list: AGENT column, idle agents" has_all "$out" 'AGENT' 'c1 +idle +claude' 'x1 +idle +codex' || diag "$out"
out="$(P status c1 2>&1)"
check "status: agent instance (per-turn), no 'no program'" has_all "$out" 'state: +idle' 'agent instance \(per-turn\)' || diag "$out"
check "status: shows the last turn (jf2-chaos2)" grep -q '^last turn: ok' <<<"$out" || diag "$out"
out="$(P status c1 --json 2>&1)"
check "status --json says idle like the text, daemon state kept apart (jf2-chaos2)" has_all "$out" '"state":"idle"' '"instance_state":"' || diag "${out:0:400}"

out="$(P turn nosuch "x" 2>&1)"
check "a missing instance is named" grep -q "no instance named 'nosuch'" <<<"$out" || diag "$out"
out="$(P status 2>&1)"
check "status: no empty 'degraded:' heading" bash -c "! grep -A1 '^degraded:' <<<\"\$1\" | tail -1 | grep -qv '^  - '" _ "$out" || diag "$out"

# --- 9/4. config set k="", no key, creds errors ------------------------------
out="$(P config set 'agents.creds.claude_api_key_file=""' 'agents.claude_base_url=""' 2>&1)"; rc=$?
check "config set k=\"\" reloads" test $rc -eq 0 || diag "$out"
check "config set k=\"\" writes an empty string" grep -qx 'claude_api_key_file = ""' "$PELICAN_CONFIG_DIR/pelican.toml" || diag "$(grep claude_ "$PELICAN_CONFIG_DIR/pelican.toml")"
out="$(P turn c1 "nokey-$$" 2>&1)"; rc=$?
check "no key configured: the turn fails up front, naming [agents.creds]" has_all "rc=$rc $out" '^rc=1 ' 'no API key configured for claude: set \[agents.creds\]' || diag "$out"
P config set "agents.creds.claude_api_key_file=$work/etc/missing.key" "agents.claude_base_url=http://127.0.0.1:$PORT" >/dev/null 2>&1
out="$(P turn c1 "missingkey-$$" 2>&1)"
check "an unreadable key file: the caller gets a generic message (no path, no errno)" bash -c '[[ "$1" == *"the daemon'"'"'s API key for claude is unreadable"* && "$1" != *missing.key* && "$1" != *NOENT* ]]' _ "$out" || diag "$out"
check "an unreadable key file: the daemon log names the file and the errno" has_all "$(cat "$logf")" "$work/etc/missing.key" 'NOENT' || diag "$(tail -5 "$logf")"
P config set "agents.creds.claude_api_key_file=$work/etc/claude.key" >/dev/null 2>&1

# --- 4. daily budget -----------------------------------------------------------
P config set agents.max_tokens_per_day=1 >/dev/null 2>&1
out="$(P turn x1 "over-budget-$$" 2>&1)"; rc=$?
check "over budget: the turn's error names the instance and max_tokens_per_day" has_all "rc=$rc $out" '^rc=1 ' 'daily token budget for instance x1 reached \(max_tokens_per_day=1\); resets at 00:00 UTC' || diag "rc=$rc ${out:0:1500}"
P config set agents.max_tokens_per_day=0 >/dev/null 2>&1

# --- 10. queue position updates and the own-instance reason -------------------
mockset "/__set?secs=3"
P turn c1 "q1-$$" >"$work/q1.out" 2>"$work/q1.err" &
q1=$!
for _ in $(seq 50); do grep -q '\[session\]' "$work/q1.err" 2>/dev/null && break; sleep 0.2; done
P turn c1 "q2-$$" >"$work/q2.out" 2>"$work/q2.err" &
q2=$!
sleep 0.5
P turn c2 "q3-$$" >"$work/q3.out" 2>"$work/q3.err" &
q3=$!
sleep 0.5
P turn c3 "q4-$$" >"$work/q4.out" 2>"$work/q4.err" &
q4=$!
sleep 0.5
P turn c2 "q5-$$" >"$work/q5.out" 2>"$work/q5.err" &
q5=$!
wait $q1 $q2 $q3 $q4 $q5
check "a turn behind its own busy instance says so" grep -q "waiting for this instance's current turn" "$work/q2.err" || diag "$(cat "$work/q2.err")"
# Four wait behind one slot: whatever the fair order, a turn still waiting
# moves up as others start, and is told.
check "a queued turn got a position update when its place changed" grep -q '\[queued\] now position [1-3] of' "$work"/q[2-5].err || diag "$(cat "$work"/q[2-5].err)"
mockset "/__set?secs=1"

# --- 8. a killed daemon -------------------------------------------------------
# The mock holds this reply open until its client goes away, so the reply
# cannot finish before the kill even on a fast run: no sleep, the order is
# certain, and there is never a `[result]` line to hide the loss.
mockset "/__set?hold=1"
# stdout and stderr in one file (`>log 2>&1`): the streamed text is cut
# mid-line, and the error must still start its own line (jf2-root2).
P turn c2 "killme-$$" >"$work/k.err" 2>&1 &
kp=$!
for _ in $(seq 100); do grep -q '^Looking' "$work/k.err" 2>/dev/null && break; sleep 0.1; done
kill -KILL "$daemon_pid"; wait $kp
check "a killed daemon: 'lost connection to the daemon', points at status" has_all "$(cat "$work/k.err")" 'lost connection to the daemon \(it stopped or restarted\)' 'pelican status c2' || diag "$(cat "$work/k.err")"
check "a killed daemon mid-text: the error starts its own line" grep -q '^pelican turn: lost connection' "$work/k.err" || diag "$(cat "$work/k.err")"
daemon_pid=""

if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av "^ " "$logf" | tail -40)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
