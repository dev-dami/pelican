#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# jf2-agentpath: the documented agent path under the SHIPPED systemd unit.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_jf2_agentpath.sh      (root, systemd)
#
# The root-install judge ran packaging/install.sh --start and found:
#   B1  every spawn on the `host` image failed under the unit: its
#       ProtectKernelModules=yes puts a mount on /usr/lib/modules, and a
#       non-recursive bind of /usr over a locked submount is EINVAL.
#   B2a `spawn --agent` without --image wanted the minimal image.
#   B2b on the agent image claude's Bash tool found no shell (busybox only).
#   N5  doctor said claude was found (shell PATH), the daemon could not.
# Here the daemon runs in a transient unit with every [Service] property of
# packaging/pelican.service (parsed from the file, as t_c10_unit.sh does).
# Through it: spawn + exec on `host` and on `agent`; the agents quickstart
# run verbatim (a fixed list below, the commands the README's "Agents" code
# block carried before the README was rewritten for pecks) with a real claude
# and the local mock LLM (tests/e2e/a2_agent_mock.js) whose tool call writes a
# file in the workspace; the same with codex (--model, as that block says);
# doctor against the running daemon (claude not on its PATH, then set in
# [agents]). No real API is called (fake keys, 127.0.0.1 only).
# Creates its own sandbox user, socket group, unit names, mock process and
# dirs; removes exactly those. Agent legs SKIP when node/claude/codex is
# missing; the B1 legs always run.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
PELICAN="$(readlink -f "$PELICAN")"
UNIT_FILE="$repo/packaging/pelican.service"
MOCK="$repo/tests/e2e/a2_agent_mock.js"
[[ -x "$PELICAN" ]] || { echo "t_jf2_agentpath: no binary at $PELICAN" >&2; exit 2; }
if [[ $(id -u) -ne 0 ]]; then echo "1..0 # skip needs root"; exit 0; fi
case "$PELICAN" in
  /tmp/*|/var/tmp/*) echo "t_jf2_agentpath: $PELICAN is under /tmp or /var/tmp, hidden by the unit's PrivateTmp=yes" >&2; exit 2 ;;
esac
if [[ ! -d /run/systemd/system ]] || ! command -v systemd-run >/dev/null; then echo "1..0 # skip needs a running systemd"; exit 0; fi

have_agents=1 CL="" CX=""
command -v node >/dev/null || have_agents=0
if [[ $have_agents -eq 1 ]]; then
  CL="$(command -v claude 2>/dev/null)" || have_agents=0
  cxw="$(command -v codex 2>/dev/null)" || have_agents=0
  if [[ $have_agents -eq 1 ]]; then
    CL="$(readlink -f "$CL")"
    js="$(readlink -f "$cxw")"
    CX="$(dirname "$js")/../node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
    [[ -x $CX ]] || CX="$js"
    CX="$(readlink -f "$CX")"
  fi
fi

tag="$$"
sb="ptsb$tag"; sb="${sb:0:31}"
grp="ptgr$tag"; grp="${grp:0:31}"
base="$(mktemp -d /var/lib/pelican-test-jf2agent-XXXXXX)"   # outside PrivateTmp
chmod 755 "$base"
sbase="$(basename "$base")"
units=() sb_created=0 grp_created=0 mock_pid="" mounted=()

cleanup() {
  local u mp
  for u in "${units[@]}"; do
    systemctl stop "$u" >/dev/null 2>&1 || true
    systemctl reset-failed "$u" >/dev/null 2>&1 || true
  done
  for mp in "${mounted[@]}"; do umount -l "$mp" 2>/dev/null; done
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
  [[ -n ${JF2_LOG_COPY:-} && -f $base/daemon.log ]] && cp "$base/daemon.log" "$JF2_LOG_COPY"
  if [[ $sb_created -eq 1 ]]; then kill_uid "$sb"; sleep 0.2; userdel "$sb" 2>/dev/null || echo "t_jf2_agentpath: could not delete user $sb" >&2; fi
  if [[ $grp_created -eq 1 ]]; then groupdel "$grp" 2>/dev/null || echo "t_jf2_agentpath: could not delete group $grp" >&2; fi
  rm -rf "$base"
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
skip()  { n=$((n + 1)); echo "ok $n - # SKIP $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }

id -u "$sb" >/dev/null 2>&1 && { echo "Bail out! user $sb exists"; exit 1; }
getent group "$grp" >/dev/null && { echo "Bail out! group $grp exists"; exit 1; }
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd"; exit 1; }
sb_created=1
groupadd --system "$grp" || { echo "Bail out! groupadd"; exit 1; }
grp_created=1

# --- the shipped [Service] properties, parsed --------------------------------
props=()
while IFS= read -r line; do
  key="${line%%=*}"
  case "$key" in
    ExecStart|Restart|RestartSec) continue ;;
    Group) line="Group=$grp" ;;
    RuntimeDirectory) line="RuntimeDirectory=$sbase-run" ;;
    StateDirectory) line="StateDirectory=$sbase/data" ;;
  esac
  props+=("$line")
done < <(sed -n '/^\[Service\]/,/^\[/{/^[A-Za-z][A-Za-z]*=/p}' "$UNIT_FILE")
check "the shipped unit has ProtectKernelModules=yes (the B1 trigger)" bash -c 'printf "%s\n" "$@" | grep -qx ProtectKernelModules=yes' _ "${props[@]}"

RUN="/run/$sbase-run"
mkdir -p "$base/etc" "$base/data" "$base/bin"
chmod 755 "$base/etc" "$base/bin"
# `pelican` as the quickstart's commands call it: this binary, this test's dirs.
cat >"$base/bin/pelican" <<EOF
#!/bin/sh
PELICAN_RUN_DIR="$RUN" PELICAN_CONFIG_DIR="$base/etc" PELICAN_DATA_DIR="$base/data" exec timeout 180 "$PELICAN" "\$@"
EOF
chmod 755 "$base/bin/pelican"
export PATH="$base/bin:$PATH"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_RUN_DIR PELICAN_CONFIG_DIR PELICAN_DATA_DIR

PORT=$((21000 + tag % 20000))
reqlog="$base/requests.jsonl"; : >"$reqlog"
key_cl="sk-ant-fake-$tag-$RANDOM-claudekey"; key_cx="sk-fake-$tag-$RANDOM-openaikey"
printf '%s\n' "$key_cl" >"$base/etc/claude.key"; printf '%s\n' "$key_cx" >"$base/etc/openai.key"
chmod 600 "$base/etc/claude.key" "$base/etc/openai.key"
# [agents] claude/codex left "" on purpose first: under the unit the daemon's
# PATH is systemd's, which has no ~/.local/bin (N5: doctor must say so).
write_config() { # $1 = claude path, $2 = codex path
  cat >"$base/etc/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "384MiB"
memory_max = "384MiB"

[security]
sandbox_user = "$sb"
# The mock listens on host loopback.
network = "host"

[agents]
claude = "$1"
codex = "$2"
claude_base_url = "http://127.0.0.1:$PORT"
codex_base_url = "http://127.0.0.1:$PORT/v1"
turn_timeout = "120s"

[agents.creds]
claude_api_key_file = "$base/etc/claude.key"
openai_api_key_file = "$base/etc/openai.key"

[agents.gateway]
allow_http_loopback = true
EOF
  chmod 644 "$base/etc/pelican.toml"
}
write_config "" ""

u="ptjf2$tag"
units+=("$u.service")
LOG="$base/daemon.log"
start_unit() {
  local p=() x
  for x in "${props[@]}"; do p+=(-p "$x"); done
  systemd-run --quiet --unit="$u" "${p[@]}" \
    -p "StandardOutput=append:$LOG" -p "StandardError=append:$LOG" \
    --setenv=PELICAN_CONFIG_DIR="$base/etc" --setenv=PELICAN_DATA_DIR="$base/data" --setenv=PELICAN_RUN_DIR="$RUN" \
    "$PELICAN" daemon --foreground
}
wait_up() {
  local i
  for i in $(seq 150); do
    pelican status >/dev/null 2>&1 && return 0
    systemctl is-active --quiet "$u.service" || { [[ $i -gt 5 ]] && return 1; }
    sleep 0.1
  done
  return 1
}

# --- B1: host and agent images under the unit --------------------------------
out="$(pelican image create host 2>&1)" || { echo "Bail out! image create host: $out"; exit 1; }
out="$(pelican image create agent 2>&1)"; check "image create agent (bash included)" test $? -eq 0 || diag "$out"
start_unit
if wait_up; then ok "daemon up under the shipped unit's properties"
else notok "daemon up under the shipped unit's properties"; diag "$(tail -n 20 "$LOG")"; echo "1..$n"; exit 1; fi
st="$(pelican status 2>&1)"
check "status: the daemon's own launch probe works (full rung)" grep -q "rung probe: full: a real launch works here" <<<"$st" || diag "$st"

out="$(pelican spawn h1 --image host -- /bin/sh -c 'while :; do sleep 1; done' 2>&1)"
check "B1: spawn on the host image under the unit" test $? -eq 0 || { diag "$out"; diag "$(tail -n 5 "$LOG")"; }
out="$(pelican exec h1 -- bash -c 'echo via-$0-$BASH_VERSINFO' 2>&1)"
check "B1: exec bash in the host-image instance" grep -q "^via-bash-[0-9]" <<<"$out" || diag "$out"
out="$(pelican exec h1 -- sh -c 'touch /usr/pelican-ro-probe 2>&1; ls /usr/lib/modules 2>&1; :' 2>&1)"
check "B1: /usr is read-only inside (recursively bound)" grep -qi "read-only" <<<"$out" || diag "$out"
check "B1: /usr/lib/modules stays what the unit made it (not the host's modules)" bash -c '! grep -q "^$(uname -r)\$" <<<"$1"' _ "$out" || diag "$out"
pelican destroy h1 >/dev/null 2>&1

out="$(pelican spawn a1 --image agent -- /bin/sh -c 'while :; do sleep 1; done' 2>&1)"
check "spawn on the agent image under the unit" test $? -eq 0 || { diag "$out"; diag "$(tail -n 5 "$LOG")"; }
out="$(pelican exec a1 -- /bin/bash -c 'echo "$BASH_VERSION"; command -v bash git' 2>&1)"
check "B2b: the agent image has /bin/bash (and git)" bash -c 'grep -q "^[0-9]" <<<"$1" && grep -q git <<<"$1"' _ "$out" || diag "$out"
pelican destroy a1 >/dev/null 2>&1

# --- r163: mounts below a bind source never reach an instance ----------------
# A custom `bind:` image; then (host side, propagated into the unit's mount
# namespace) a tmpfs holding a unix socket, and a proc instance, below the
# bind source: each launch is refused, naming why.
tool="$base/tool"; mkdir -p "$tool/sub" "$tool/p"; echo hi >"$tool/readme"; chmod -R go-w "$tool"
out="$(pelican image extend host --with "bind:$tool:/opt/tool" --name cbind 2>&1)"
check "custom bind image builds" test $? -eq 0 || diag "$out"
out="$(pelican spawn cb1 --image cbind -- /bin/sh -c 'while :; do sleep 1; done' 2>&1)"
check "custom bind: a clean source launches" test $? -eq 0 || diag "$out"
pelican destroy cb1 >/dev/null 2>&1
mounted+=("$tool/sub")
mount -t tmpfs -o size=1m tmpfs "$tool/sub"
python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$tool/sub/agent.sock"
out="$(pelican spawn cb2 --image cbind -- /bin/true 2>&1)"; rc=$?
check "custom bind: a socket-holding tmpfs below the source refuses the launch" bash -c "[[ $rc -ne 0 ]] && grep -qi socket <<<\"\$1\"" _ "$out" || diag "$out"
diag "refusal: $out"
pelican destroy cb2 >/dev/null 2>&1
umount -l "$tool/sub"
mounted+=("$tool/p")
mount -t proc proc "$tool/p"
out="$(pelican spawn cb3 --image cbind -- /bin/true 2>&1)"; rc=$?
check "custom bind: a proc mount below the source refuses the launch" bash -c "[[ $rc -ne 0 ]] && grep -qiE \"proc|BindSource\" <<<\"\$1\"" _ "$out" || diag "$out"
diag "refusal: $out"
pelican destroy cb3 >/dev/null 2>&1
umount -l "$tool/p"
pelican image rm cbind >/dev/null 2>&1

if [[ $have_agents -eq 0 ]]; then
  for w in "agents quickstart (claude)" "codex turn" "doctor"; do skip "$w: needs node, claude and codex"; done
  echo "1..$n"; [[ $failed -eq 0 ]]; exit
fi

# --- N5: doctor resolves the CLIs as the running daemon will -----------------
REQLOG="$reqlog" PORT=$PORT STREAM_SECS=1 setsid node "$MOCK" >"$base/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }

dpid="$(systemctl show -p MainPID --value "$u.service")"
dpath="$(tr '\0' '\n' <"/proc/$dpid/environ" | sed -n 's/^PATH=//p')"
diag "daemon pid $dpid PATH=$dpath"
cl_on_dpath=0
for d in ${dpath//:/ }; do [[ -x $d/claude ]] && cl_on_dpath=1; done
out="$(pelican doctor 2>&1)"
if [[ $cl_on_dpath -eq 0 ]]; then
  check "N5: doctor says the running daemon will not find claude (not just 'found')" grep -q "claude: found at .* but the daemon will not find it on the running daemon's PATH (pid $dpid)" <<<"$out" || diag "$out"
  check "N5: doctor names the [agents] line that fixes it" grep -q 'set agents.claude = "' <<<"$out" || diag "$out"
else
  check "N5: doctor says where the running daemon finds claude" grep -q "claude: .* as the daemon finds it on the running daemon's PATH (pid $dpid)" <<<"$out" || diag "$out"
fi
write_config "$CL" "$CX"
systemctl restart "$u.service"; wait_up || { notok "daemon back up after the config change"; diag "$(tail -n 20 "$LOG")"; }
out="$(pelican doctor 2>&1)"
check "N5: with [agents] set, doctor reports the configured claude" grep -q "✓ claude: .*set by agents.claude" <<<"$out" || diag "$out"

# --- the agents quickstart, verbatim ----------------------------------------
# The README is about pecks now and no longer shows these; the list is fixed
# here. It is the `## Agents` block of the README as it stood before the
# rewrite (git show 058fa99:README.md), comments cut, in the same order.
# Every command in it is still supported, and each runs verbatim.
qs=(
  'pelican image create agent'
  'pelican doctor'
  'pelican spawn helper --agent claude'
  'pelican turn helper "list the files and write a short README"'
  'pelican turn helper "now add a build section"'
  'pelican hibernate helper'
  'pelican checkpoint helper before'
  'pelican restore helper before'
  'pelican fork helper helper-b'
)
check "agents quickstart list loaded (${#qs[@]} commands)" test "${#qs[@]}" -ge 5 || diag "$(printf '%s\n' "${qs[@]}")"
pelican image rm agent >/dev/null 2>&1   # the quickstart builds it
mockset "/__set?cmd=echo%20from-claude-tool%20%3E%20tool-claude.txt"

for c in "${qs[@]}"; do
  out="$(bash -c "$c" 2>&1)"; rc=$?
  # doctor may exit 1 on hosts that lack something unrelated; it must run.
  if [[ $rc -ne 0 && $c != "pelican doctor" ]]; then notok "quickstart: $c"; diag "rc=$rc: $out"; diag "$(tail -n 8 "$LOG")"
  else ok "quickstart: $c"; fi
  printf '%s\n' "$out" >>"$base/quickstart.out"
done
check "B2a: spawn --agent took the agent image by default" grep -q '"image":"agent"' "$base/data/instances/helper/meta.json" || diag "$(cat "$base/data/instances/helper/meta.json")"
pelican resume helper >/dev/null 2>&1
out="$(pelican read helper tool-claude.txt 2>&1)"
check "claude: the mock's Bash tool call ran in the instance and wrote a file" test "$out" = "from-claude-tool" || { diag "read: $out"; diag "$(grep -a -i "shell\|tool" "$base/quickstart.out" | tail -5)"; }
check "claude: no 'No suitable shell found'" bash -c '! grep -q "No suitable shell" "$1"' _ "$base/quickstart.out"

# --- codex on the agent image (with --model, as that block says) ------------
mockset "/__set?cmd=echo%20from-codex-tool%20%3E%20tool-codex.txt"
out="$(pelican spawn cx --agent codex --model gpt-5.1-codex 2>&1)"; check "codex: spawn --agent codex --model gpt-5.1-codex" test $? -eq 0 || diag "$out"
out="$(pelican turn cx "codex-first-$tag" 2>"$base/cx.err")"; rc=$?
check "codex: turn exits 0" test $rc -eq 0 || { diag "$out"; diag "$(tail -n 5 "$base/cx.err")"; }
out="$(pelican read cx tool-codex.txt 2>&1)"
check "codex: the mock's shell tool call ran in the instance and wrote a file" test "$out" = "from-codex-tool" || { diag "read: $out"; diag "$(tail -n 5 "$base/cx.err")"; }
# Without --model: what does codex send? (documents the default)
pelican spawn cx2 --agent codex >/dev/null 2>&1
lines_before=$(wc -l <"$reqlog")
pelican turn cx2 "codex-nomodel-$tag" >/dev/null 2>"$base/cx2.err"; rc=$?
tools="$(tail -n +"$((lines_before + 1))" "$reqlog" | grep -F "codex-nomodel-$tag" | head -1 | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const b=JSON.parse(JSON.parse(s).body);console.log((b.model||"?")+" tools="+(b.tools||[]).map(t=>t.name||(t.function&&t.function.name)).join(","))}catch(e){console.log("unparsed")}})')"
diag "codex without --model: rc=$rc model/tools: $tools"
# Not a check: codex picks its tools from what it knows about the model; the
# mock's /v1/models describes none, so codex's own default gets no tools
# here (a real provider describes it). The quickstart says to pass --model.
check "codex without --model: the turn still completes" test $rc -eq 0 || diag "$(tail -n 5 "$base/cx2.err")"

for i in helper cx cx2; do pelican destroy "$i" >/dev/null 2>&1; done
check "no key in the daemon log" bash -c "! grep -qF -e '$key_cl' -e '$key_cx' '$LOG'"
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(tail -n 30 "$LOG")"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
