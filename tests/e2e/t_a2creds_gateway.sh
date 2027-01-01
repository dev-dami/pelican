#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# a2-creds: the credential gateway. The real provider key never enters an
# instance: each turn's CLI gets a per-instance placeholder token and a base
# URL on 127.0.0.1:3129 inside its own net namespace (security.network =
# "deny": no other network at all); the daemon swaps in the real key and
# forwards to the upstream (here the local mock LLM over plain http,
# agents.gateway.allow_http_loopback = true).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2creds_gateway.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2creds_gateway.sh --rootless  # root re-runs it as temp user pta2c<pid>: light rung
#
# Checks: a claude and a codex turn through the gateway (the mock saw the
# REAL key; the instance env, dumped by the agent's own tool, holds only the
# placeholder and the gateway URL); instance A's placeholder is refused (401)
# at instance B's gateway while B's own works; hibernate + resume rotates the
# token; after destroy (and a same-name respawn) the old token is refused;
# no real key anywhere in the data dir (agent homes included) or the daemon
# log; `pelican status` shows the gateway usage and turns emit
# agent.usage {source: gateway}; agents.max_tokens_per_day refuses with 429.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-a2creds-<pid>
# (root), users ptsb<pid> (sandbox) / pta2c<pid> (--rootless); removes
# exactly those. No real API is called (fake keys, 127.0.0.1 only).
# SKIP (exit 0) when node, curl, claude or codex is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_a2creds: no binary at $PELICAN" >&2; exit 2; }
MOCK="${A2C_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"

find_bins() {
  command -v node >/dev/null && command -v curl >/dev/null || return 1
  CL="${A2C_CLAUDE:-}"; CX="${A2C_CODEX:-}"
  if [[ -z $CL ]]; then command -v claude >/dev/null || return 1; CL="$(readlink -f "$(command -v claude)")"; fi
  if [[ -z $CX ]]; then
    command -v codex >/dev/null || return 1
    local js; js="$(readlink -f "$(command -v codex)")"
    CX="$(dirname "$js")/../node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
    [[ -x $CX ]] || CX="$js"
    CX="$(readlink -f "$CX")"
  fi
}

# --- --rootless (as root): re-run as a temp user inside a test cgroup -------
if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_a2creds: --rootless is run as root" >&2; exit 2; }
  find_bins || { echo "SKIP: needs node, curl, claude, codex"; exit 0; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="pta2c$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-a2creds-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-a2creds-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_a2creds: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then kill_uid "$rl_user"; sleep 0.2; userdel "$rl_user" 2>/dev/null; fi
    rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  mkdir -p "$rl_work/bin" "$rl_work/home"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"; cp "$MOCK" "$rl_work/bin/mock.js"
  ln "$CL" "$rl_work/bin/claude" 2>/dev/null || cp "$CL" "$rl_work/bin/claude"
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
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" A2C_WORK_PARENT="$rl_work/home" \
    A2C_CLAUDE="$rl_work/bin/claude" A2C_CODEX="$rl_cx" A2C_MOCK="$rl_work/bin/mock.js" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

find_bins || { echo "SKIP: needs node, curl, claude, codex"; exit 0; }
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${A2C_WORK_PARENT:-/tmp}/pelican-a2creds-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon-a2creds.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-a2creds-$$"; [[ -e $cg ]] || cg_ours=1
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
echo "# t_a2creds: uid=$(id -u) work=$work claude=$CL codex=$CX"

PORT=$((21000 + ($$ + 7) % 20000))
URLLOG="$work/urls.log" REQLOG="$reqlog" PORT=$PORT STREAM_SECS=1 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
urlenc() { node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$1"; }
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }
toolcmd() { mockset "/__set?cmd=$(urlenc "$1")"; }
mockset "/__set?always=1"

key_cl="sk-ant-REAL-$$-$RANDOM-claudekey"; key_cx="sk-REAL-$$-$RANDOM-openaikey"
printf '%s\n' "$key_cl" >"$work/etc/claude.key"; printf '%s\n' "$key_cx" >"$work/etc/openai.key"
chmod 600 "$work/etc/claude.key" "$work/etc/openai.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "256MiB"
memory_max = "256MiB"
storage_max = "64MiB"

[security]
# No network at all: the CLI reaches only the gateway on its own loopback.
network = "${A2C_NETWORK:-deny}"   # A2C_NETWORK=allow: the gateway beside the egress proxy
$([[ $is_root -eq 1 ]] && echo "sandbox_user = \"$sb\"")

[agents]
claude = "$CL"
codex = "$CX"
turn_timeout = "120s"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"
openai_api_key_file = "$work/etc/openai.key"

[agents.gateway]
anthropic_upstream = "http://127.0.0.1:$PORT"
openai_upstream = "http://127.0.0.1:$PORT/v1"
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
diag "rung: $(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"

# The agent's own tool dumps its environment into the workspace.
dump_env='cat /proc/self/environ | tr "\0" "\n" > env.txt; env > env2.txt'
# env2.txt (`env`) always; env.txt (/proc/self/environ) may be unreadable
# where the instance is not dumpable (light rung).
envof() { P read "$1" env2.txt 2>/dev/null; echo; P read "$1" env.txt 2>/dev/null; }
tok_of() { envof "$1" | sed -n "s/^$2=//p" | head -1; }
# No -q in the second grep: an early exit would SIGPIPE the first (pipefail).
key_seen() { grep -F -- "$1" "$reqlog" | grep -F "\"key\":\"$2\"" >/dev/null; }

# --- claude: a turn through the gateway --------------------------------------
P spawn ca --agent claude >/dev/null 2>&1
toolcmd "$dump_env"
out="$(P turn ca "claude-first-$$" --json 2>&1)"; rc=$?
check "claude: a turn through the gateway exits 0 (network = deny)" test $rc -eq 0 || { diag "${out:0:2000}"; diag "$(tail -20 "$logf")"; }
check "claude: the mock received the REAL key" key_seen "claude-first-$$" "$key_cl" || { diag "keys seen: $(grep -o '"key":"[^"]*"' "$reqlog" | sort | uniq -c)"; diag "prompt lines: $(grep -c "claude-first-$$" "$reqlog") urls: $(grep -o '"url":"[^"]*"' "$reqlog" | sort | uniq -c)"; diag "$(grep -o "claude-first.\{0,40\}" "$reqlog" | head -3)"; }
envA="$(envof ca)"
tokA="$(tok_of ca ANTHROPIC_API_KEY)"
check "claude: the instance env holds a placeholder token (sk-pelican-gw-, 256 bits)" grep -qE '^sk-pelican-gw-[0-9a-f]{64}$' <<<"$tokA" || diag "$envA"
check "claude: the instance env has the gateway base URL" grep -qx 'ANTHROPIC_BASE_URL=http://127.0.0.1:3129/anthropic' <<<"$envA" || diag "$envA"
env2A="$(P read ca env2.txt 2>&1)"
check "claude: no real key in the instance env (/proc/self/environ, env)" bash -c '! printf "%s\n%s\n" "$1" "$2" | grep -qF -e "$3" -e "$4"' _ "$envA" "$env2A" "$key_cl" "$key_cx"
check "claude: env (the shell's view) has the same placeholder" grep -qxF "ANTHROPIC_API_KEY=$tokA" <<<"$env2A"
check "claude: turn emits agent.usage from the gateway" grep -q '"topic":"ca.agent.usage".*"source":"gateway"' <<<"$out" || diag "$(grep -o '"topic":"ca.agent.usage"[^}]*' <<<"$out" | head -3)"
st="$(P status ca 2>&1)"
check "claude: status shows the gateway usage" grep -qE 'gateway usage: [1-9][0-9]* requests, [1-9][0-9]* input \+ [1-9][0-9]* output tokens' <<<"$st" || diag "$st"

# --- instance B refuses A's token, accepts its own -----------------------------
P spawn cb --agent claude >/dev/null 2>&1
# shellcheck disable=SC2016
toolcmd "curl -s -o /dev/null -w '%{http_code}' -H 'x-api-key: $tokA' -H 'content-type: application/json' -d '{}' \"\$ANTHROPIC_BASE_URL/v1/messages\" > a.txt; curl -s -o /dev/null -w '%{http_code}' -H \"x-api-key: \$ANTHROPIC_API_KEY\" -H 'content-type: application/json' -d '{}' \"\$ANTHROPIC_BASE_URL/v1/messages\" > own.txt; curl -s -o /dev/null -w '%{http_code}' -H \"x-api-key: \$ANTHROPIC_API_KEY\" -d '{}' \"\$ANTHROPIC_BASE_URL/v1/files\" > off.txt; curl -s --path-as-is -o /dev/null -w '%{http_code}' -H \"x-api-key: \$ANTHROPIC_API_KEY\" -d '{}' \"\$ANTHROPIC_BASE_URL/v1/x/../messages\" > dot.txt"
out="$(P turn cb "cross-$$" 2>&1)"; rc=$?
check "cb: turn exits 0" test $rc -eq 0 || diag "${out:0:1500}"
check "instance A's placeholder is refused at instance B's gateway (401)" test "$(P read cb a.txt 2>&1)" = 401 || diag "$(P read cb a.txt 2>&1)"
check "B's own placeholder is accepted (200 from the mock)" test "$(P read cb own.txt 2>&1)" = 200 || diag "$(P read cb own.txt 2>&1)"
check "a call off the allowlist (POST /v1/files) is refused (403)" test "$(P read cb off.txt 2>&1)" = 403 || diag "$(P read cb off.txt 2>&1)"
check "a dot-segment path is refused (403)" test "$(P read cb dot.txt 2>&1)" = 403 || diag "$(P read cb dot.txt 2>&1)"
check "the mock never saw a refused call" bash -c "! grep -qE ' /v1/files| /v1/x/' '$work/urls.log'"

# --- rotation on hibernate/resume; revoked after destroy -------------------------
toolcmd "$dump_env"
P hibernate ca >/dev/null 2>&1; P resume ca >/dev/null 2>&1
out="$(P turn ca "after-resume-$$" 2>&1)"; check "ca: turn after hibernate/resume exits 0" test $? -eq 0 || diag "${out:0:1500}"
tokA2="$(tok_of ca ANTHROPIC_API_KEY)"
check "hibernate + resume rotated the token" test -n "$tokA2" -a "$tokA2" != "$tokA"
P destroy ca >/dev/null 2>&1; P spawn ca --agent claude >/dev/null 2>&1
toolcmd "curl -s -o /dev/null -w '%{http_code}' -H 'x-api-key: $tokA2' -d '{}' \"\$ANTHROPIC_BASE_URL/v1/messages\" > old.txt"
out="$(P turn ca "respawned-$$" 2>&1)"; check "respawned ca: turn exits 0" test $? -eq 0 || diag "${out:0:1500}"
check "after destroy the old token is refused (respawned same-name instance: 401)" test "$(P read ca old.txt 2>&1)" = 401 || diag "$(P read ca old.txt 2>&1)"

# --- codex ------------------------------------------------------------------------
P spawn xa --agent codex --model gpt-5.1-codex >/dev/null 2>&1
toolcmd "$dump_env"
out="$(P turn xa "codex-first-$$" 2>&1)"; rc=$?
check "codex: a turn through the gateway exits 0" test $rc -eq 0 || { diag "${out:0:2000}"; diag "$(tail -20 "$logf")"; }
check "codex: the mock received the REAL key" key_seen "codex-first-$$" "$key_cx" || diag "$(tail -c 600 "$reqlog")"
envX="$(envof xa)"
check "codex: OPENAI_API_KEY in the instance is a placeholder" grep -qE '^OPENAI_API_KEY=sk-pelican-gw-[0-9a-f]{64}$' <<<"$envX" || diag "$envX"
check "codex: no real key in the instance env" bash -c "! grep -qF -e '$key_cl' -e '$key_cx' <<<\"\$1\"" _ "$envX"
check "codex: its provider base_url is the gateway" grep -qF 'base_url = "http://127.0.0.1:3129/openai/v1"' "$PELICAN_DATA_DIR/instances/xa/agent/.codex/config.toml" || diag "$(cat "$PELICAN_DATA_DIR/instances/xa/agent/.codex/config.toml" 2>&1)"

# --- no real key anywhere ------------------------------------------------------------
check "no real key in the daemon log" bash -c "! grep -qF -e '$key_cl' -e '$key_cx' '$logf'"
check "no real key anywhere in the data dir (agent homes and workspaces included)" \
  bash -c "! grep -rlF -e '$key_cl' -e '$key_cx' '$PELICAN_DATA_DIR'"

# --- under a budget the OpenAI body's max_output_tokens goes with a Content-Length (jf2-cl)
# A budget below the 128000 implicit output: the gateway inserts (or caps)
# max_output_tokens, buffers the body and sends its new length, never chunked.
out="$(P config set agents.max_tokens_per_day=50000 2>&1)"; check "config set agents.max_tokens_per_day=50000" test $? -eq 0 || diag "$out"
toolcmd "true"
out="$(P turn xa "codex-capped-$$" 2>&1)"; rc=$?
check "codex under a budget: a turn through the gateway exits 0" test $rc -eq 0 || diag "rc=$rc ${out:0:1500}"
# shellcheck disable=SC2016
cl_ok='const L=require("fs").readFileSync(process.argv[1],"utf8").trim().split("\n").map(l=>{try{return JSON.parse(l)}catch{return {}}});
const x=L.filter(e=>typeof e.body==="string"&&e.body.includes(process.argv[2])&&/"max_output_tokens":\s*[0-9]+/.test(e.body)).pop();
if(!x){console.log("no capped request");process.exit(1)}
console.log("cl="+x.cl+" te="+x.te+" bytes="+Buffer.byteLength(x.body)+" "+(x.body.match(/"max_output_tokens":\s*[0-9]+/)||[""])[0]);
process.exit(!x.te&&x.cl!==undefined&&+x.cl===Buffer.byteLength(x.body)?0:1)'
res="$(node -e "$cl_ok" "$reqlog" "codex-capped-$$" 2>&1)"; rc=$?
check "codex under a budget: upstream got max_output_tokens with a correct Content-Length, no Transfer-Encoding" test $rc -eq 0 || diag "$res"
diag "capped request: $res"

# --- daily budget ------------------------------------------------------------------------
out="$(P config set agents.max_tokens_per_day=1 2>&1)"; check "config set agents.max_tokens_per_day=1" test $? -eq 0 || diag "$out"
toolcmd "true"
out="$(P turn xa "over-budget-$$" 2>&1)"; rc=$?
check "over agents.max_tokens_per_day the gateway refuses (429, the turn fails clearly)" test $rc -ne 0 -a -n "$(grep -iE 'max_tokens_per_day|quota|429' <<<"$out")" || diag "rc=$rc ${out:0:1500}"
st="$(P status xa 2>&1)"
check "status shows today's tokens against the budget" grep -q 'of 1 (max_tokens_per_day)' <<<"$st" || diag "$st"
# dx-env-r2: the budget is the instance's, not a session's. A fresh session
# starts at 0 tokens of its own but is refused too; closing a session keeps
# its tokens in the day's total.
out="$(P session open xa fresh --agent codex 2>&1)"; check "session open xa fresh" test $? -eq 0 || diag "$out"
out="$(P turn xa "fresh-over-budget-$$" --session fresh 2>&1)"; rc=$?
check "a new session does not reset the instance's daily budget (refused too)" test $rc -ne 0 -a -n "$(grep -iE 'max_tokens_per_day|quota|429' <<<"$out")" || diag "rc=$rc ${out:0:1500}"
check "the day's total is kept per instance (instances/xa/usage.json)" grep -q '"day_tokens":[1-9]' "$PELICAN_DATA_DIR/instances/xa/usage.json" || diag "$(cat "$PELICAN_DATA_DIR/instances/xa/usage.json" 2>&1)"
out="$(P session close xa default 2>&1)"; check "session close xa default" test $? -eq 0 || diag "$out"
check "closing the session that spent the tokens keeps them in the day's total" grep -q '"day_tokens":[1-9]' "$PELICAN_DATA_DIR/instances/xa/usage.json" || diag "$(cat "$PELICAN_DATA_DIR/instances/xa/usage.json" 2>&1)"
out="$(P turn xa "after-close-$$" --session fresh 2>&1)"; rc=$?
check "after closing it the budget still refuses" test $rc -ne 0 || diag "rc=$rc ${out:0:800}"

diag "upstream paths seen: $(grep -v ' /__' "$work/urls.log" 2>/dev/null | sed 's/?.*//' | sort | uniq -c | tr '\n' ';')"
for i in ca cb xa; do P destroy "$i" >/dev/null 2>&1; done
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av "^ " "$logf" | tail -40)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
