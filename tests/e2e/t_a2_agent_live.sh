#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# a2-agent: src/agents against the real CLIs (claude, codex) and a local mock LLM.
#
#   bash tests/e2e/t_a2_agent_live.sh        (root; PELICAN is not used: no daemon wiring yet)
#
# Builds tests/e2e/a2_agent_probe.zig against src/agents, starts
# tests/e2e/a2_agent_mock.js, and per CLI runs a first turn and a resume with
# exactly the module's argv/env/home files, parsing stdout with agents.Parser.
# Checks: session id, tool call round trip, result ok, resume keeps the id,
# codex home has no plugin clone. Then the same as a temp non-root user (the
# sandbox uid case): claude must work without any bypass-permissions flag.
# Creates cgroup pelican-test-a2-agent-<pid>, user pta2<pid>, mktemp dirs;
# removes exactly those. No real API is called (fake keys, 127.0.0.1 only).
# SKIP (exit 0) when not root or zig, node, claude or codex is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ $(id -u) -ne 0 ]]; then echo "SKIP: needs root (test cgroup)"; exit 0; fi
for c in zig node claude codex; do command -v $c >/dev/null || { echo "SKIP: no $c"; exit 0; }; done
CL="$(readlink -f "$(command -v claude)")"
CXJS="$(readlink -f "$(command -v codex)")"
CX="$(dirname "$CXJS")/../node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
[[ -x "$CX" ]] || CX="$CXJS" # not the npm layout: use what is on PATH
CX="$(readlink -f "$CX")"

CG=/sys/fs/cgroup/pelican-test-a2-agent-$$
T="$(mktemp -d)"; chmod 755 "$T"
user="pta2$$"; user_created=0
cleanup() {
  cd /
  echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null
  [[ -d $CG ]] && { echo 1 > $CG/cgroup.kill; sleep 0.5; rmdir $CG 2>/dev/null; }
  if [[ $user_created = 1 ]]; then kill_uid "$user"; sleep 0.2; userdel "$user" 2>/dev/null; fi
  rm -rf "$T"
}
trap cleanup EXIT
n=0 failed=0
ok() { n=$((n + 1)); echo "ok $n - $1"; }
no() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $1"; }
check() { if eval "$2"; then ok "$1"; else no "$1"; fi; }

# Probe binary (outside the cgroup: zig needs more RAM than the test cap).
(cd "$T" && cp "$repo/tests/e2e/a2_agent_probe.zig" probe.zig && \
  zig build-exe -j2 --dep agents -Mroot=probe.zig -Magents="$repo/src/agents/root.zig" --name probe >build.log 2>&1)
probe_rc=$? # a failed build can still leave a partial file behind: trust the rc, not -x
check "probe builds against src/agents" "[[ $probe_rc -eq 0 && -x $T/probe ]]" || true
[[ $probe_rc -eq 0 && -x $T/probe ]] || { sed 's/^/# /' "$T/build.log" | tail -20; echo "1..$n"; exit 1; }

mkdir $CG && echo 768M > $CG/memory.max && echo $$ > $CG/cgroup.procs
PORT=$((20000 + $$ % 20000))
PORT=$PORT STREAM_SECS=1 setsid node "$repo/tests/e2e/a2_agent_mock.js" >"$T/mock.log" 2>&1 </dev/null &
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done

# run_leg <label> <runner prefix> <claude bin> <codex bin> <dir>
run_leg() {
  local L=$1 R=$2 cl=$3 cx=$4 d=$5
  mkdir -p $d/ws $d/hc $d/hx && (cd $d/ws && git init -q . && echo hi > README.md)
  [[ -n $R ]] && chown -R "$user" $d
  cd $d/ws
  timeout 90 $R $T/probe claude $cl $d/hc http://127.0.0.1:$PORT "look around" >$d/c1 2>$d/c1.err
  local sid; sid=$(awk '/^EV session/{print $3; exit}' $d/c1)
  check "$L claude: session id" "[[ -n '$sid' ]]"
  check "$L claude: Bash tool ran and returned" "grep -q '^EV tool_use Bash' $d/c1 && grep -q '^EV tool_result err=false' $d/c1"
  check "$L claude: text deltas streamed" "grep -q '^EV delta' $d/c1"
  check "$L claude: result ok, exit 0" "grep -q '^EV result ok=true' $d/c1 && grep -q 'exited = 0' $d/c1"
  check "$L claude: no unknown/overlong lines" "! grep -q '^EV unknown\|^EV overlong' $d/c1"
  timeout 90 $R $T/probe claude $cl $d/hc http://127.0.0.1:$PORT "-continue" "$sid" >$d/c2 2>$d/c2.err
  check "$L claude: resume keeps the session" "grep -q '^EV session $sid' $d/c2 && grep -q '^EV result ok=true' $d/c2"

  timeout 90 $R $T/probe codex $cx $d/hx http://127.0.0.1:$PORT/v1 "look around" >$d/x1 2>$d/x1.err
  local tid; tid=$(awk '/^EV session/{print $3; exit}' $d/x1)
  check "$L codex: thread id" "[[ -n '$tid' ]]"
  check "$L codex: result ok, exit 0" "grep -q '^EV result ok=true' $d/x1 && grep -q 'exited = 0' $d/x1"
  timeout 90 $R $T/probe codex $cx $d/hx http://127.0.0.1:$PORT/v1 "-continue" "$tid" >$d/x2 2>$d/x2.err
  check "$L codex: resume keeps the thread" "grep -q '^EV session $tid' $d/x2 && grep -q '^EV result ok=true' $d/x2"
  check "$L codex: plugins off (no marketplace clone)" "[[ ! -e $d/hx/.codex/.tmp/plugins ]] && grep -q '^plugins = false' $d/hx/.codex/config.toml"
  # Not sandboxed (limits_only rung): codex's own workspace-write sandbox, first turn + resume.
  PROBE_SANDBOXED=0 timeout 90 $R $T/probe codex $cx $d/hx http://127.0.0.1:$PORT/v1 "look around" >$d/x3 2>$d/x3.err
  local tid3; tid3=$(awk '/^EV session/{print $3; exit}' $d/x3)
  check "$L codex own sandbox: argv has workspace-write, no bypass" "grep -q 'ARG sandbox_mode=\"workspace-write\"' $d/x3 && ! grep -q 'dangerously' $d/x3"
  check "$L codex own sandbox: result ok" "grep -q '^EV result ok=true' $d/x3"
  PROBE_SANDBOXED=0 timeout 90 $R $T/probe codex $cx $d/hx http://127.0.0.1:$PORT/v1 "-" "$tid3" >$d/x4 2>$d/x4.err
  check "$L codex own sandbox: resume with prompt '-' does not wait on stdin" "grep -q '^EV session $tid3' $d/x4 && grep -q '^EV result ok=true' $d/x4 && grep -q '^ARG  -\$' $d/x4"
  for f in c1 c2 x1 x2 x3 x4; do grep -q 'result ok=true' $d/$f || { echo "# $L $f:"; sed 's/^/#   /' $d/$f $d/$f.err | tail -15; }; done
}

run_leg root "" "$CL" "$CX" "$T/root"

# Non-root (sandbox uid). /root is 0700, so hard-link the binaries into $T.
if useradd --system --no-create-home --shell /usr/sbin/nologin "$user" 2>/dev/null; then
  user_created=1
  mkdir -p $T/bin && ln "$CL" $T/bin/claude 2>/dev/null || cp "$CL" $T/bin/claude
  ln "$CX" $T/bin/codex 2>/dev/null || cp "$CX" $T/bin/codex
  run_leg nonroot "setpriv --reuid=$user --regid=$user --clear-groups" $T/bin/claude $T/bin/codex "$T/user"
else
  echo "# SKIP nonroot leg: useradd failed"
fi

echo "1..$n"
[[ $failed -eq 0 ]]
