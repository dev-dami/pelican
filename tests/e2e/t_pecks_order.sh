#!/usr/bin/env bash
# pecks-order: the network lock and `peck allow` together, on a real daemon.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_order.sh      # as root
#
# run, allow a domain, detach, run again (reconnect), hibernate, run again,
# daemon restart, run again, daemon crash, run again. Each reopen succeeds,
# the granted host still gets past the peck's proxy, every other host is
# refused. Then the server-side refusal: `peck live`, `exec` and `proc start`
# on a peck whose network is not locked down, called directly.
#
# `.invalid` names never resolve, so nothing leaves this host: "allowed"
# means the proxy let the request through (anything but 403).
#
# Creates: a mktemp dir under /tmp, cgroup
# /sys/fs/cgroup/pelican-test-pecksorder-<pid>. Removes exactly those and
# kills only PIDs it recorded. A fake key and the local mock model only.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
MOCK="$repo/tests/e2e/a2_agent_mock.js"
skip() { echo "SKIP: pecks-order: $*"; exit 0; }
[[ -x $PELICAN ]] || { echo "t_pecks_order: no binary at $PELICAN" >&2; exit 2; }
PELICAN="$(readlink -f "$PELICAN")"
[[ $(id -u) -eq 0 ]] || skip "the full rung needs root"
for c in node git curl timeout claude; do command -v "$c" >/dev/null || skip "needs $c"; done
CL="$(readlink -f "$(command -v claude)")"

work="$(mktemp -d /tmp/pelican-pecksorder-XXXXXX)"; chmod 755 "$work"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE SUDO_USER SUDO_UID XDG_CONFIG_HOME XDG_STATE_HOME
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL CLAUDE_CODE_OAUTH_TOKEN CLAUDE_CONFIG_DIR
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE SSH_AUTH_SOCK
export GIT_CONFIG_NOSYSTEM=1 HOME="$work/home"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
mkdir -p "$HOME" "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$HOME" "$PELICAN_RUN_DIR"
logf="$work/daemon.log"; cg="/sys/fs/cgroup/pelican-test-pecksorder-$$"; cg_ours=0
[[ -e $cg ]] || cg_ours=1
daemon_pid="" mock_pid=""

stop() { # pid, signal
  [[ -n $1 ]] && kill -0 "$1" 2>/dev/null || return 0
  kill "-${2:-TERM}" "$1" 2>/dev/null
  for _ in $(seq 100); do kill -0 "$1" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$1" 2>/dev/null
  wait "$1" 2>/dev/null
}
cleanup() {
  local d m
  stop "$daemon_pid"; stop "$mock_pid"
  if [[ $cg_ours -eq 1 && -d $cg ]]; then
    while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$cg" -depth -type d)
    sleep 0.3
    while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$cg" -depth -type d)
  fi
  while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done \
    < <(grep -F " $work/" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "${work:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

n=0 failed=0
ok()    { n=$((n+1)); echo "ok $n - $*"; }
notok() { n=$((n+1)); failed=$((failed+1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 120 "$PELICAN" "$@"; }

PORT=$((20000 + ($$ * 7919) % 20000))
REQLOG="$work/requests.jsonl" PORT="$PORT" node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!

printf 'sk-ant-fake-pecksorder-%s\n' "$$" >"$PELICAN_CONFIG_DIR/claude.key"; chmod 600 "$PELICAN_CONFIG_DIR/claude.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[security]
network = "deny"
uid_range = "$((1800000000 + ($$ % 100000) * 64)):64"

[agents]
claude = "$CL"
claude_base_url = "http://127.0.0.1:$PORT"

[agents.creds]
claude_api_key_file = "$PELICAN_CONFIG_DIR/claude.key"

[agents.gateway]
allow_http_loopback = true
EOF
cp "$PELICAN_CONFIG_DIR/pelican.toml" "$work/cfg.locked"

start_daemon() {
  (umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 200); do P status >/dev/null 2>&1 && return 0; sleep 0.1; done
  return 1
}
start_daemon || { notok "daemon starts"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; }
[[ "$(P status | sed -n 's/^rung: *//p' | head -1)" == full* ]] || skip "this host is not full rung"

mkdir -p "$work/repo"; cd "$work/repo" || exit 1
git init -q -b main . && git config user.email t@example.invalid && git config user.name t
printf 'one\n' >a.txt; git add a.txt; git commit -qm one

# `run` with stdin at its end: starts or reconnects to Claude, then detaches.
run_ok() {
  local rc
  timeout 120 "$PELICAN" run </dev/null >"$work/run.out" 2>"$work/run.err"; rc=$?
  if [[ $rc -eq 0 ]] && grep -q 'Detached from Claude' "$work/run.err"; then ok "$1: run succeeds and detaches"
  else notok "$1: run (got $rc)"; diag "$(cat "$work/run.err")"; diag "$(grep -a 'peck-' "$logf" | tail -8)"; fi
}
claude_pid() { P proc ls "$inst" --json 2>/dev/null | sed -n 's/.*"name":"claude"[^}]*"pid":\([0-9]*\).*/\1/p' | head -1; }
# HTTP status the peck's proxy answers a CONNECT with.
via_proxy() { P exec "$inst" -- sh -c "curl -s -o /dev/null -w '%{http_connect}' --max-time 20 --noproxy '' -p -x http://127.0.0.1:3128 http://$1:443/" 2>/dev/null; }
locked() { # label
  local got
  got="$(via_proxy granted.invalid)"
  [[ $got =~ ^[0-9]{3}$ && $got != 403 && $got != 000 ]] && ok "$1: the granted host gets past the proxy ($got)" || notok "$1: the granted host (got '$got')"
  for h in other.invalid sub.granted.invalid 127.0.0.1; do
    got="$(via_proxy "$h")"
    [[ $got == 403 ]] && ok "$1: $h is refused" || notok "$1: $h is not refused (got '$got')"
  done
  got="$(P exec "$inst" -- sh -c "curl -s -o /dev/null -w x --max-time 5 --noproxy '*' http://127.0.0.1:$PORT/__stats && echo reached || echo none" 2>/dev/null)"
  [[ $got == *none ]] && ok "$1: no direct route to the server's loopback" || notok "$1: direct connect (got '$got')"
}

run_ok "first run"
inst="$(P list --json | sed -n 's/.*"name":"\(peck-[a-z0-9-]*\)".*/\1/p' | head -1)"
[[ -n $inst ]] && ok "the peck exists ($inst)" || { notok "no peck after run"; echo "1..$n"; exit 1; }
out="$(P allow granted.invalid 2>&1)" && ok "allow granted.invalid" || { notok "allow"; diag "$out"; }
locked "after allow"
# One validator: a capital and a trailing dot name the same host everywhere.
out="$(P allow Granted.INVALID. 2>&1)" && ok "allow Granted.INVALID. is the same domain" || { notok "allow with capitals and a trailing dot"; diag "$out"; }
pid0="$(claude_pid)"
run_ok "reconnect"
[[ -n $pid0 && "$(claude_pid)" == "$pid0" ]] && ok "reconnect kept the same Claude (pid $pid0)" || notok "reconnect: Claude pid '$pid0' then '$(claude_pid)'"
locked "after reconnect"

# A new key, or a revoked grant, while Claude is open. The probe is a request
# through Claude's own gateway; the mock logs which real key arrived.
probe() { # prints "<http status> <key the model saw>"
  local t code
  t="$(tr '\0' '\n' <"/proc/$(claude_pid)/environ" 2>/dev/null | sed -n 's/^ANTHROPIC_AUTH_TOKEN=//p')"
  code="$(P exec "$inst" -- curl -s -o /dev/null -w '%{http_code}' --max-time 20 --noproxy '*' -H "authorization: Bearer $t" -H 'content-type: application/json' \
    -d '{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"key-probe"}]}' http://127.0.0.1:3129/anthropic/v1/messages 2>/dev/null)"
  echo "$code $(grep -a 'key-probe' "$work/requests.jsonl" 2>/dev/null | tail -1 | sed 's/.*"key":"\([^"]*\)".*/\1/')"
}
new_key() { printf '%s\n' "$1" >"$PELICAN_CONFIG_DIR/claude.key.new"; chmod 600 "$PELICAN_CONFIG_DIR/claude.key.new"; mv "$PELICAN_CONFIG_DIR/claude.key.new" "$PELICAN_CONFIG_DIR/claude.key"; }
old_key="sk-ant-fake-pecksorder-$$"
got="$(probe)"; [[ $got == "200 $old_key" ]] && ok "Claude's gateway uses the key" || notok "before a new key: $got"
new_key "sk-ant-fake-second-$$"; P config reload >/dev/null 2>&1
got="$(probe)"; [[ $got == "200 sk-ant-fake-second-$$" ]] && ok "a new key and a reload: the live gateway uses it" || notok "after a new key and reload: $got"
new_key "sk-ant-fake-third-$$"
for _ in $(seq 15); do sleep 1; got="$(probe)"; [[ $got == "200 sk-ant-fake-third-$$" ]] && break; done
[[ $got == "200 sk-ant-fake-third-$$" ]] && ok "a new key file with no reload is used within seconds" || notok "after a new key, no reload: $got"
[[ -n $pid0 && "$(claude_pid)" == "$pid0" ]] && ok "the same Claude stayed open through both" || notok "Claude pid '$pid0' then '$(claude_pid)'"
printf '\n[providers.anthropic]\ngrant = ["instance:0000000000000000"]\n' >>"$PELICAN_CONFIG_DIR/pelican.toml"; P config reload >"$work/ref.out" 2>&1 || diag "$(cat "$work/ref.out")"
sleep 1
[[ -n $pid0 ]] && ! kill -0 "$pid0" 2>/dev/null && ok "a revoked grant ends the live Claude" || notok "Claude (pid $pid0) still runs after the grant was revoked"
grep -q "claude ended: provider 'anthropic' is not granted" "$logf" && ok "and the log says why" || { notok "no reason in the log"; diag "$(grep -a 'peck live' "$logf" | tail -5)"; }
cp "$work/cfg.locked" "$PELICAN_CONFIG_DIR/pelican.toml"; new_key "$old_key"; P config reload >/dev/null 2>&1
run_ok "Claude starts again once granted"

out="$(P hibernate "$inst" 2>&1)" && ok "hibernate" || { notok "hibernate"; diag "$out"; }
run_ok "after hibernate"
locked "after hibernate"

# A resumed peck with nothing running in it keeps no process.
idle_pids() { find "$cg" -path "*/i-$inst*" -name cgroup.procs -exec cat {} + 2>/dev/null | wc -l; }
P hibernate "$inst" >/dev/null 2>&1 && P resume "$inst" >/dev/null 2>&1 && ok "hibernate and resume" || notok "hibernate and resume"
[[ "$(idle_pids)" == 0 ]] && ok "a resumed peck starts no process" || notok "a resumed peck holds $(idle_pids) processes"
P exec "$inst" -- true >/dev/null 2>&1 && ok "exec in the resumed peck" || notok "exec in the resumed peck"
idle=no; for _ in $(seq 50); do [[ "$(idle_pids)" == 0 ]] && { idle=yes; break; }; sleep 0.1; done
[[ $idle == yes && -d "$(find "$cg" -maxdepth 2 -type d -name "i-$inst*" | head -1)" ]] \
  && ok "with nothing left running, the resumed peck holds no process" || notok "the resumed peck still holds $(idle_pids) processes"
d="$(find "$cg" -maxdepth 2 -type d -name "i-$inst*" | head -1)"
echo "# idle resumed peck: memory.current=$(cat "$d/memory.current" 2>/dev/null) anon=$(sed -n 's/^anon //p' "$d/memory.stat" 2>/dev/null) file=$(sed -n 's/^file //p' "$d/memory.stat" 2>/dev/null) memory.min=$(cat "$d/memory.min" 2>/dev/null)"
run_ok "run after the idle resume"

stop "$daemon_pid"; start_daemon && ok "daemon restarted" || { notok "daemon restart"; diag "$(tail -20 "$logf")"; }
run_ok "after a daemon restart"
locked "after a daemon restart"

stop "$daemon_pid" KILL; start_daemon && ok "daemon back after a crash" || { notok "daemon after a crash"; diag "$(tail -20 "$logf")"; }
run_ok "after a daemon crash"
locked "after a daemon crash"

# The daemon refuses, not the client: these never go through `peck open`.
id="${inst#peck-}"
refused() { # label, then pelican arguments
  local label=$1 rc; shift
  timeout 60 "$PELICAN" "$@" </dev/null >"$work/ref.out" 2>&1; rc=$?
  if [[ $rc -ne 0 ]] && grep -q 'a peck must have none' "$work/ref.out"; then ok "$label is refused"
  else notok "$label (got $rc)"; diag "$(cat "$work/ref.out")"; fi
}
for mode in allow host; do
  P config set security.network "$mode" >/dev/null 2>&1; P config reload >/dev/null 2>&1
  refused "network $mode: peck live" peck live "$id"
  refused "network $mode: peck open" peck open "$id"
  refused "network $mode: peck allow" peck allow "$id" more.invalid
  refused "network $mode: exec" exec "$inst" -- true
  refused "network $mode: proc start" proc start "$inst" web -- sleep 5
  # `turn` names the instance "instance", `exec` names it "name".
  refused "network $mode: turn" turn "$inst" hi
  cp "$work/cfg.locked" "$PELICAN_CONFIG_DIR/pelican.toml"; P config reload >/dev/null 2>&1
done
run_ok "with the network locked again"
locked "with the network locked again"

# A peck program is refused at spawn, so no peck ever gets an open proxy.
P config set security.network allow >/dev/null 2>&1; P config reload >/dev/null 2>&1
refused "a peck program on an open network" spawn peck-stale --image host --agent claude -- sleep 600
[[ "$(P peck list --json)" != *stale* ]] && ok "and no peck was left behind" || notok "peck-stale was left behind"
cp "$work/cfg.locked" "$PELICAN_CONFIG_DIR/pelican.toml"; P config reload >/dev/null 2>&1

# A service that outlives the daemon, then a daemon that comes back with an
# open network: it is stopped, never given the ordinary proxy.
P proc start "$inst" svc -- sleep 600 >"$work/ref.out" 2>&1 && ok "a service in the peck" || { notok "proc start svc"; diag "$(cat "$work/ref.out")"; }
svc="$(P proc ls "$inst" --json 2>/dev/null | sed -n 's/.*"name":"svc"[^}]*"pid":\([0-9]*\).*/\1/p' | head -1)"
stop "$daemon_pid" KILL
sed 's/^network = "deny"/network = "allow"/' "$work/cfg.locked" >"$PELICAN_CONFIG_DIR/pelican.toml"
start_daemon && ok "daemon restarted with an open network" || { notok "daemon restart"; diag "$(tail -20 "$logf")"; }
grep -q 'not re-adopted: this server gives its sandboxes a network' "$logf" && ok "the log says why the peck was stopped" || { notok "no reason for the peck in the log"; diag "$(grep -a 'restart:' "$logf" | tail -8)"; }
[[ -n $svc ]] && ! kill -0 "$svc" 2>/dev/null && ok "its service was stopped" || notok "the service (pid '$svc') still runs"
stop "$daemon_pid"
cp "$work/cfg.locked" "$PELICAN_CONFIG_DIR/pelican.toml"; start_daemon || notok "daemon back on the locked network"
run_ok "the stopped peck, on a locked network again"

# A peck stays one when its sessions are closed.
P spawn peck-bare --image host --agent claude >"$work/ref.out" 2>&1 || diag "$(cat "$work/ref.out")"
P session close peck-bare default >"$work/ref.out" 2>&1 && ok "close the peck's session" || { notok "session close"; diag "$(cat "$work/ref.out")"; }
[[ "$(P peck list --json)" == *'"bare"'* ]] && ok "it is still listed as a peck" || notok "it stopped being a peck"
P config set security.network allow >/dev/null 2>&1; P config reload >/dev/null 2>&1
refused "a peck with no session: exec" exec peck-bare -- true
cp "$work/cfg.locked" "$PELICAN_CONFIG_DIR/pelican.toml"; P config reload >/dev/null 2>&1
P destroy peck-bare >/dev/null 2>&1

echo "1..$n"
if [[ $failed -ne 0 ]]; then echo "# FAILED $failed of $n"; grep -a 'restart:\|net: \|peck' "$logf" | tail -30 | sed 's/^/# /'; exit 1; fi
echo "# all $n checks passed"
