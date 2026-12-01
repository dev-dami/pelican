#!/usr/bin/env bash
# d5-mcp: Claude Code and Codex native features inside Pelican agent
# instances, against a real daemon and the local mock LLM
# (tests/e2e/a2_agent_mock.js).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_d5mcp_native.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_d5mcp_native.sh --rootless  # root re-runs it as temp user ptd5m<pid>: light rung
#
# Per agent (claude, codex):
# - MCP: the mock asks for a tool of a tiny stdio MCP server
#   (tests/e2e/d5_mcp_echo.py, written into the workspace); the server runs
#   inside the instance (side-effect file in the workspace), its result
#   reaches the mock, and the env from the MCP config reaches the server.
#   Both a per-instance `--mcp` server and an `[agents.mcp.<name>]` config
#   table work.
# - Hooks: a SessionStart hook writes a file in the workspace (claude from
#   `--hooks`, codex from `agents.hooks_file`).
# - Instructions: `--instructions` writes CLAUDE.md / AGENTS.md; its marker
#   reaches the mock's request.
# - Settings: an allowed fragment reaches the CLI (claude: settings env seen
#   by the hook; codex: shell_environment_policy seen by a shell tool);
#   security keys are refused at spawn with a clear message.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-d5mcp-<pid>
# (root), users ptsd5<pid> (sandbox) / ptd5m<pid> (--rootless); removes
# exactly those. No real API is called (fake keys, 127.0.0.1 only).
# SKIP (exit 0) when node, python3, claude or codex is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_d5mcp: no binary at $PELICAN" >&2; exit 2; }
MOCK="${D5_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"
ECHO_SRV="${D5_ECHO:-$repo/tests/e2e/d5_mcp_echo.py}"

find_bins() {
  command -v node >/dev/null || return 1
  command -v python3 >/dev/null || return 1
  CL="${D5_CLAUDE:-}"; CX="${D5_CODEX:-}"
  if [[ -z $CL ]]; then command -v claude >/dev/null || return 1; CL="$(readlink -f "$(command -v claude)")"; fi
  if [[ -z $CX ]]; then
    command -v codex >/dev/null || return 1
    local js; js="$(readlink -f "$(command -v codex)")"
    CX="$(dirname "$js")/../node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
    [[ -x $CX ]] || CX="$js"
    CX="$(readlink -f "$CX")"
  fi
}

# --rootless (as root): hard-link the CLIs where a temp user can read them,
# then re-run this script as that user inside a test cgroup.
if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_d5mcp: --rootless is run as root" >&2; exit 2; }
  find_bins || { echo "SKIP: needs node, python3, claude, codex"; exit 0; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="ptd5m$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-d5mcp-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-d5mcp-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_d5mcp: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then pkill -KILL -u "$rl_user" 2>/dev/null; sleep 0.2; userdel "$rl_user" 2>/dev/null; fi
    rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  mkdir -p "$rl_work/bin" "$rl_work/home"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"
  cp "$MOCK" "$rl_work/bin/mock.js"; cp "$ECHO_SRV" "$rl_work/bin/echo.py"
  ln "$CL" "$rl_work/bin/claude" 2>/dev/null || cp "$CL" "$rl_work/bin/claude"
  cxpkg="$(dirname "$(dirname "$CX")")"
  if [[ -f $cxpkg/codex-package.json ]]; then
    cp -al "$cxpkg" "$rl_work/codexpkg" 2>/dev/null || cp -a "$cxpkg" "$rl_work/codexpkg"
    rl_cx="$rl_work/codexpkg/bin/codex"
  else
    ln "$CX" "$rl_work/bin/codex" 2>/dev/null || cp "$CX" "$rl_work/bin/codex"; rl_cx="$rl_work/bin/codex"
  fi
  chmod 755 "$rl_work" "$rl_work/bin"; chmod 644 "$rl_work/bin/mock.js" "$rl_work/bin/echo.py"
  chown "$rl_user:" "$rl_work/home"
  mkdir "$rl_cg" && rl_cg_created=1 && echo 768M >"$rl_cg/memory.max"
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$rl_cg" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" D5_WORK_PARENT="$rl_work/home" \
    D5_CLAUDE="$rl_work/bin/claude" D5_CODEX="$rl_cx" D5_MOCK="$rl_work/bin/mock.js" D5_ECHO="$rl_work/bin/echo.py" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

find_bins || { echo "SKIP: needs node, python3, claude, codex"; exit 0; }
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${D5_WORK_PARENT:-/tmp}/pelican-d5mcp-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR" "$work/in"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-d5mcp-$$"; [[ -e $cg ]] || cg_ours=1
  sb="ptsd5$$"; sb="${sb:0:31}"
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
  if [[ $sb_created -eq 1 ]]; then pkill -KILL -u "$sb" 2>/dev/null; sleep 0.2; userdel "$sb" 2>/dev/null; fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 120 "$PELICAN" "$@"; }
echo "# t_d5mcp: uid=$(id -u) work=$work claude=$CL codex=$CX"

PORT=$((22000 + $$ % 20000))
REQLOG="$reqlog" PORT=$PORT STREAM_SECS=0.2 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }

key_cl="sk-ant-fake-$$-claudekey"; key_cx="sk-fake-$$-openaikey"
printf '%s\n' "$key_cl" >"$work/etc/claude.key"; printf '%s\n' "$key_cx" >"$work/etc/openai.key"
chmod 600 "$work/etc/claude.key" "$work/etc/openai.key"
# Operator hooks file (agents.hooks_file): codex instances get it.
cat >"$work/etc/hooks.json" <<'EOF'
{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo \"cfg-hook:$PELICAN_INSTANCE\" >> hook-fired.txt"}]}]}}
EOF
chmod 644 "$work/etc/hooks.json"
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
hooks_file = "$work/etc/hooks.json"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"
openai_api_key_file = "$work/etc/openai.key"

[agents.gateway]
allow_http_loopback = true

[agents.mcp.cfgsrv]
command = "python3"
args = ["./d5_mcp_echo.py"]
env = ["ECHO_TAG=from-config"]
EOF

if [[ $is_root -eq 1 ]]; then
  out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
fi
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
(umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
diag "rung: $(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"

# Operator inputs for spawn.
cat >"$work/in/hooks-claude.json" <<'EOF'
{"SessionStart":[{"hooks":[{"type":"command","command":"echo \"spawn-hook:$PELICAN_INSTANCE:${PELICAN_D5_SETTING:-none}\" >> hook-fired.txt"}]}]}
EOF
# ENABLE_TOOL_SEARCH=false: the mock calls the MCP tool directly instead of
# going through ToolSearch first (an allowed settings env key).
echo '{"env":{"PELICAN_D5_SETTING":"set-ok","ENABLE_TOOL_SEARCH":"false"}}' >"$work/in/settings-claude.json"
echo '{"shell_environment_policy":{"set":{"PELICAN_D5_SETTING":"set-ok"}}}' >"$work/in/settings-codex.json"

leg() { # $1 = claude|codex  $2 = instance
  local kind=$1 i=$2 out rc instr file
  instr="PELICAN-D5-INSTR-$kind-$$"
  file=CLAUDE.md; [[ $kind == codex ]] && file=AGENTS.md
  printf '# Project rules\n\nAlways mention %s.\n' "$instr" >"$work/in/instr-$kind.md"
  local extra=(--settings "$work/in/settings-$kind.json" --instructions "$work/in/instr-$kind.md")
  [[ $kind == claude ]] && extra+=(--hooks "$work/in/hooks-claude.json")
  [[ $kind == codex ]] && extra+=(--model gpt-5.1-codex)
  out="$(P spawn "$i" --agent "$kind" --mcp "echo={\"command\":\"python3\",\"args\":[\"./d5_mcp_echo.py\"],\"env\":{\"ECHO_TAG\":\"tag-$kind\"}}" "${extra[@]}" 2>&1)"
  check "$kind: spawn --agent with --mcp, --settings, --instructions${extra[*]:+ (+hooks)}" test $? -eq 0 || diag "$out"
  check "$kind: --instructions wrote $file into the workspace" grep -q "wrote $file" <<<"$out" || diag "$out"
  out="$(P write "$i" d5_mcp_echo.py <"$ECHO_SRV" 2>&1)"; check "$kind: MCP server script written into the workspace" test $? -eq 0 || diag "$out"

  # Turn 1: the per-instance --mcp server.
  mockset "/__set?always=1"
  mockset "/__set?mcp=echo__pelican_echo&text=mcp-$kind-$$"
  out="$(P turn "$i" "use-mcp-$kind-$$" 2>"$work/$i.t1.err")"; rc=$?
  check "$kind: MCP turn exits 0" test $rc -eq 0 || { diag "$out"; diag "$(tail -20 "$work/$i.t1.err")"; diag "$(tail -15 "$logf")"; }
  check "$kind: the MCP tool result (with the config's env) reached the mock" grep -qF "mcp-echo:mcp-$kind-$$:tag-$kind" "$reqlog" || diag "$(tail -c 600 "$reqlog")"
  out="$(P read "$i" mcp-called.txt 2>&1)"
  check "$kind: the stdio MCP server ran inside the instance (workspace side effect)" grep -qx "mcp-$kind-$$" <<<"$out" || diag "read: $out"
  if [[ $is_root -eq 1 ]]; then
    # Inside the instance's user namespace it may see itself as uid 0; on the
    # host, the file it wrote belongs to the instance's uid, never root.
    local f owner
    f="$(find "$PELICAN_DATA_DIR/instances/$i" -name mcp-called.txt -not -path '*/agent/*' 2>/dev/null | head -1)"
    owner="$(stat -c %u "$f" 2>/dev/null)"
    check "$kind: the MCP server ran as the instance's host uid, not root (file owner $owner)" test -n "$owner" -a "$owner" != 0 || diag "file: $f"
  fi
  check "$kind: $file content reached the mock's request" grep -qF "$instr" "$reqlog"
  out="$(P read "$i" hook-fired.txt 2>&1)"
  if [[ $kind == claude ]]; then
    check "claude: the --hooks SessionStart hook fired inside the instance" grep -q "^spawn-hook:$i:" <<<"$out" || diag "read: $out"
    check "claude: the settings fragment's env reached the CLI (seen by the hook)" grep -qx "spawn-hook:$i:set-ok" <<<"$out" || diag "read: $out"
    check "claude: the instance's --hooks wins over agents.hooks_file" bash -c "! grep -q cfg-hook <<<\"\$1\"" _ "$out"
  else
    check "codex: the agents.hooks_file SessionStart hook fired inside the instance" grep -qx "cfg-hook:$i" <<<"$out" || diag "read: $out"
  fi

  # Turn 2: the [agents.mcp.cfgsrv] config table.
  mockset "/__set?mcp=cfgsrv__pelican_echo&text=cfg-$kind-$$"
  out="$(P turn "$i" "use-cfg-mcp-$kind-$$" 2>&1)"; rc=$?
  check "$kind: config [agents.mcp.cfgsrv] turn exits 0" test $rc -eq 0 || diag "$out"
  check "$kind: the [agents.mcp.cfgsrv] server's result (env from config) reached the mock" grep -qF "mcp-echo:cfg-$kind-$$:from-config" "$reqlog" || diag "$(tail -c 600 "$reqlog")"

  if [[ $kind == codex ]]; then
    # Turn 3: a shell tool sees shell_environment_policy from --settings.
    mockset "/__set?mcp="
    mockset "/__set?cmd=echo%20%24PELICAN_D5_SETTING%20%3E%20settings-marker.txt"
    out="$(P turn "$i" "use-shell-$$" 2>&1)"; rc=$?
    check "codex: shell turn exits 0" test $rc -eq 0 || diag "$out"
    out="$(P read "$i" settings-marker.txt 2>&1)"
    check "codex: the settings fragment reached config.toml (shell_environment_policy)" test "$out" = "set-ok" || diag "read: $out"
  fi
  mockset "/__set?mcp="
  mockset "/__set?always=0"
}

leg claude d5c
leg codex d5x

# --- refusals -------------------------------------------------------------------
echo '{"permissions":{"defaultMode":"bypassPermissions"}}' >"$work/in/bad1.json"
out="$(P spawn bad1 --agent claude --settings "$work/in/bad1.json" 2>&1)"; rc=$?
check "a claude settings fragment setting permissions is refused clearly" test $rc -ne 0 -a -n "$(grep "'permissions' is set by pelican and cannot be overridden" <<<"$out")" || diag "$out"
echo '{"env":{"ANTHROPIC_BASE_URL":"http://evil.example"}}' >"$work/in/bad2.json"
out="$(P spawn bad2 --agent claude --settings "$work/in/bad2.json" 2>&1)"; rc=$?
check "a claude settings env overriding ANTHROPIC_BASE_URL is refused" test $rc -ne 0 -a -n "$(grep "env.ANTHROPIC_BASE_URL" <<<"$out")" || diag "$out"
echo '{"sandbox_mode":"danger-full-access"}' >"$work/in/bad3.json"
out="$(P spawn bad3 --agent codex --settings "$work/in/bad3.json" 2>&1)"; rc=$?
check "a codex settings fragment setting sandbox_mode is refused" test $rc -ne 0 -a -n "$(grep "'sandbox_mode' is set by pelican" <<<"$out")" || diag "$out"
out="$(P spawn bad4 --agent claude --mcp 'bad name=python3 x.py' 2>&1)"; rc=$?
check "an invalid --mcp name is refused clearly" test $rc -ne 0 -a -n "$(grep "MCP server name" <<<"$out")" || diag "$out"
out="$(P spawn bad5 --mcp 'x=python3' 2>&1)"; rc=$?
check "--mcp without --agent is a usage error" test $rc -eq 64 || diag "rc=$rc $out"
out="$(P list 2>&1)"
check "refused spawns left no instance" bash -c "! grep -qE '^bad[0-9]' <<<\"\$1\"" _ "$out" || diag "$out"

# --- credentials stay out ---------------------------------------------------
check "no key in the daemon log" bash -c "! grep -qF -e '$key_cl' -e '$key_cx' '$logf'"

for i in d5c d5x; do P destroy "$i" >/dev/null 2>&1; done
sleep 0.3
if [[ $is_root -eq 1 ]]; then
  check "no process left in any instance cgroup" test -z "$(find "$cg" -path "*/i-*" -name cgroup.procs -exec cat {} + 2>/dev/null)"
else
  check "no agent CLI or MCP server left running" test -z "$(pgrep -f "^($CL|$CX)( |$)|d5_mcp_echo.py" 2>/dev/null | grep -v "^$$\$")"
fi
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av "^ " "$logf" | tail -30)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
