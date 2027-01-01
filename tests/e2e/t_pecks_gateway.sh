#!/usr/bin/env bash
# pecks-gateway: the credential gateway serves Claude's Anthropic route and
# nothing else, on a real daemon.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_gateway.sh      # as root
#
# A config with old provider, secret or project tables does not start the
# daemon and no value is printed. From inside a peck, with Claude's own
# placeholder: the removed routes are refused and never reach the model,
# /anthropic/v1/messages does. The real key is in no response, environment,
# data file or log. No gateway-ledger.json is written; one left by an earlier
# version is reported and left as it is.
#
# Creates: a mktemp dir under /tmp, cgroup
# /sys/fs/cgroup/pelican-test-pecksgw-<pid>. Removes exactly those and kills
# only PIDs it recorded. A fake key and the local mock model only.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
MOCK="$repo/tests/e2e/a2_agent_mock.js"
skip() { echo "SKIP: pecks-gateway: $*"; exit 0; }
[[ -x $PELICAN ]] || { echo "t_pecks_gateway: no binary at $PELICAN" >&2; exit 2; }
PELICAN="$(readlink -f "$PELICAN")"
[[ $(id -u) -eq 0 ]] || skip "the full rung needs root"
for c in node git curl timeout claude; do command -v "$c" >/dev/null || skip "needs $c"; done
CL="$(readlink -f "$(command -v claude)")"

work="$(mktemp -d /tmp/pelican-pecksgw-XXXXXX)"; chmod 755 "$work"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE SUDO_USER SUDO_UID XDG_CONFIG_HOME XDG_STATE_HOME
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL CLAUDE_CODE_OAUTH_TOKEN CLAUDE_CONFIG_DIR
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE SSH_AUTH_SOCK
export GIT_CONFIG_NOSYSTEM=1 HOME="$work/home"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
mkdir -p "$HOME" "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$HOME" "$PELICAN_RUN_DIR"
logf="$work/daemon.log"; cg="/sys/fs/cgroup/pelican-test-pecksgw-$$"; cg_ours=0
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

printf 'sk-ant-fake-pecksgw-%s\n' "$$" >"$PELICAN_CONFIG_DIR/claude.key"; chmod 600 "$PELICAN_CONFIG_DIR/claude.key"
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
bounce() { stop "$daemon_pid"; start_daemon || { notok "daemon restart"; diag "$(tail -20 "$logf")"; }; }
start_daemon || { notok "daemon starts"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; }
[[ "$(P status | sed -n 's/^rung: *//p' | head -1)" == full* ]] || skip "this host is not full rung"

key="sk-ant-fake-pecksgw-$$"
# A daemon on this config must exit by itself: prints its output.
daemon_refuses() { (umask 022; timeout 30 "$PELICAN" daemon --foreground --cgroup-root "$cg") </dev/null 2>&1; }
msg='This config uses old provider grants or secrets. This Pelican serves Claude only. Review those permissions before removing them.'
old_table() { # label, TOML
  local out rc
  stop "$daemon_pid"; daemon_pid=""
  { cat "$work/cfg.locked"; printf '\n%b' "$2"; } >"$PELICAN_CONFIG_DIR/pelican.toml"
  out="$(daemon_refuses)"; rc=$?
  if [[ $rc -ne 0 && $rc -ne 124 && $out == *"$msg"* && $out != *sk-old-value* ]]; then ok "$1: the daemon does not start"
  else notok "$1 (got $rc)"; diag "$out"; fi
  cp "$work/cfg.locked" "$PELICAN_CONFIG_DIR/pelican.toml"
}
old_table "[providers.anthropic] grant" '[providers.anthropic]\ngrant = ["owner:4242"]\n'
old_table "a custom provider" '[providers.or]\nupstream = "https://sk-old-value.invalid"\n'
old_table "[secrets.*]" '[secrets.k]\nfile = "/sk-old-value"\n'
old_table "[projects.*]" '[projects.web]\nowners = ["0"]\n'
old_table "an empty definition" '[providers]\n'
start_daemon || { notok "daemon starts"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; }

mkdir -p "$work/repo"; cd "$work/repo" || exit 1
git init -q -b main . && git config user.email t@example.invalid && git config user.name t
printf 'one\n' >a.txt; git add a.txt; git commit -qm one
if timeout 120 "$PELICAN" run </dev/null >"$work/run.out" 2>"$work/run.err"; then ok "run starts Claude"
else notok "run"; diag "$(cat "$work/run.err")"; diag "$(tail -20 "$logf")"; fi
inst="$(P list --json | sed -n 's/.*"name":"\(peck-[a-z0-9-]*\)".*/\1/p' | head -1)"
claude_pid="$(P proc ls "$inst" --json 2>/dev/null | sed -n 's/.*"name":"claude"[^}]*"pid":\([0-9]*\).*/\1/p' | head -1)"
[[ -n $inst && -n $claude_pid ]] && ok "the peck and its Claude exist" || { notok "no peck or no Claude"; echo "1..$n"; exit 1; }
cenv="$(tr '\0' '\n' <"/proc/$claude_pid/environ" 2>/dev/null)"
token="$(sed -n 's/^ANTHROPIC_AUTH_TOKEN=//p' <<<"$cenv")"
[[ $token == sk-pelican-gw-* && $cenv != *"$key"* ]] && ok "Claude has the placeholder, not the key" || notok "Claude's environment"
[[ $cenv != *GIT_CONFIG_* ]] && ok "no Git rewrite in Claude's environment" || notok "Claude has GIT_CONFIG_ variables"

# POST to the gateway from inside the peck; prints the response, head included.
post() { # path, marker
  P exec "$inst" -- curl -s -i --max-time 20 --noproxy '*' -H "authorization: Bearer $token" -H 'content-type: application/json' \
    -d "{\"model\":\"m\",\"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":\"$2\"}]}" "http://127.0.0.1:3129$1" 2>/dev/null
}
i=0
for path in /p/anthropic/v1/messages /p/openrouter/v1/messages /openai/v1/responses /git/gh/github.com/o/r.git/git-upload-pack /h/k/example.com/v1/messages /anthropicx/v1/messages; do
  i=$((i+1)); r="$(post "$path" "gw-refused-$i")"
  [[ $r == "HTTP/1.1 404 "* && $r != *"$key"* ]] && ok "$path is refused" || { notok "$path"; diag "$r"; }
done
grep -q 'gw-refused-' "$work/requests.jsonl" 2>/dev/null && notok "a refused request reached the model" || ok "no refused request reached the model"
r="$(post /anthropic/v1/messages gw-served)"
[[ $r == "HTTP/1.1 200 "* && $r != *"$key"* ]] && ok "/anthropic/v1/messages is served, without the key in the response" || { notok "/anthropic/v1/messages"; diag "$r"; }
grep 'gw-served' "$work/requests.jsonl" 2>/dev/null | grep -q "\"key\":\"$key\"" && ok "the model saw the real key" || notok "the model did not see the real key"

out="$(P spawn web-1 --agent claude --project web 2>&1)"; rc=$?
[[ $rc -ne 0 && "$(P list --json)" != *web-1* ]] && ok "spawn --project is refused" || { notok "spawn --project (got $rc)"; diag "$out"; }

lf="$PELICAN_DATA_DIR/gateway-ledger.json"
stop "$daemon_pid"; daemon_pid=""
[[ ! -e $lf ]] && ok "no gateway-ledger.json was written" || notok "gateway-ledger.json exists"
grep -q 'Old provider usage totals' "$logf" && notok "a warning about an old ledger that is not there" || ok "no warning about an old ledger that is not there"
printf '{"pelican_ledger":1,"entries":[]}' >"$lf"; before="$(stat -c '%i %s %Y %a' "$lf") $(cat "$lf")"
start_daemon && ok "the daemon starts beside an old ledger" || { notok "daemon with an old ledger"; diag "$(tail -20 "$logf")"; }
grep -q 'Old provider usage totals are no longer used. The file was left untouched.' "$logf" && ok "and says the totals are not used" || notok "no warning about the old ledger"
post /anthropic/v1/messages gw-after >/dev/null
stop "$daemon_pid"; daemon_pid=""
[[ "$(stat -c '%i %s %Y %a' "$lf") $(cat "$lf")" == "$before" ]] && ok "the old ledger is unchanged" || notok "the old ledger changed"

hits="$(grep -rlF -- "$key" "$PELICAN_DATA_DIR" "$logf" 2>/dev/null)"
[[ -z $hits ]] && ok "the real key is in no data file and not in the log" || { notok "the real key leaked"; diag "$hits"; }

echo "1..$n"
if [[ $failed -ne 0 ]]; then echo "# FAILED $failed of $n"; tail -30 "$logf" | sed 's/^/# /'; exit 1; fi
echo "# all $n checks passed"
