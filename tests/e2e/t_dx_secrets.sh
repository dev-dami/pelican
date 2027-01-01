#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# dx-secrets: [providers.*] and [secrets.*] through the credential gateway.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_secrets.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_secrets.sh --rootless  # root re-runs it as temp user ptdxs<pid>: light rung
#
# Checks: a custom provider (header auth, extra header, model allowlist)
# through a custom adapter (provider/key_env/base_url_env: the agent gets a
# placeholder and the gateway URL, the mock sees the real key); the
# openrouter preset against the mock (output cap inserted under a token
# budget, sent with a Content-Length); a requests-per-day budget (429 naming
# the scope); a git clone through the gateway's insteadOf rewrite against a
# local smart-HTTP server that wants the real token; no real key anywhere in
# the instance's env, the data dir or the daemon log; bad tables refused.
# r1: project: grants match only the project recorded at spawn (`spawn
# --project`, listed owners only; a name prefix grants nothing), instance:
# grants bind to the per-spawn unique id (a reused name does not inherit),
# an upstream echoing the key never reaches the agent, the ledger's day
# counters are saved to the data dir.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-dxs-<pid> (root),
# users ptdxssb<pid> (sandbox) / ptdxs<pid> (--rootless); removes exactly
# those. No real API (fake keys, 127.0.0.1 only).
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_dx_secrets: no binary at $PELICAN" >&2; exit 2; }
MOCK="${DXS_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"
GITSRV="${DXS_GIT:-$repo/tests/e2e/dx_git_http.py}"
for b in node curl git python3; do command -v $b >/dev/null || { echo "SKIP: needs $b"; exit 0; }; done
[[ -x /usr/lib/git-core/git-http-backend ]] || { echo "SKIP: no git-http-backend"; exit 0; }

if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_dx_secrets: --rootless is run as root" >&2; exit 2; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="ptdxs$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-dxs-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-dxs-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_dx_secrets: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then kill_uid "$rl_user"; sleep 0.2; userdel "$rl_user" 2>/dev/null; fi
    rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  mkdir -p "$rl_work/bin" "$rl_work/home"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"; cp "$MOCK" "$rl_work/bin/mock.js"; cp "$GITSRV" "$rl_work/bin/git.py"
  chmod 755 "$rl_work" "$rl_work/bin"; chmod 644 "$rl_work/bin/mock.js" "$rl_work/bin/git.py"
  chown "$rl_user:" "$rl_work/home"
  mkdir "$rl_cg" && rl_cg_created=1 && echo 256M >"$rl_cg/memory.max"
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$rl_cg" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" DXS_WORK_PARENT="$rl_work/home" \
    DXS_MOCK="$rl_work/bin/mock.js" DXS_GIT="$rl_work/bin/git.py" PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${DXS_WORK_PARENT:-/tmp}/pelican-dxs-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR" "$work/keys" "$work/git"; chmod 700 "$PELICAN_RUN_DIR" "$work/keys"
logf="$work/daemon-dxs.log"; chatlog="$work/chat-dxs.jsonl"; gitlog="$work/git-dxs.log"; : >"$chatlog"; : >"$gitlog"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid="" git_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-dxs-$$"; [[ -e $cg ]] || cg_ours=1
  sb="ptdxssb$$"; sb="${sb:0:31}"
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
  [[ -n $git_pid ]] && kill "$git_pid" 2>/dev/null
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
P()     { timeout 90 "$PELICAN" "$@"; }
echo "# t_dx_secrets: uid=$(id -u) work=$work"

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
PORT=$(free_port); GPORT=$(free_port)
key_acme="sk-acme-REAL-$$-$RANDOM$RANDOM"; key_or="sk-or-REAL-$$-$RANDOM$RANDOM"; key_gh="ghp_REAL$$x$RANDOM$RANDOM"
umask 077
printf '%s\n' "$key_acme" >"$work/keys/acme"; printf '%s\n' "$key_or" >"$work/keys/or"; printf '%s\n' "$key_gh" >"$work/keys/gh"
umask 022

CHATLOG="$chatlog" PORT=$PORT setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
git init -q --bare "$work/git/repo.git"
( cd "$work" && git init -q src && cd src && echo "hello from the gateway $$" >README && git add README \
  && git -c user.email=t@t -c user.name=t commit -qm init && git push -q "$work/git/repo.git" HEAD:refs/heads/main ) || diag "git setup failed"
git -C "$work/git/repo.git" symbolic-ref HEAD refs/heads/main
setsid python3 -I "$GITSRV" "$GPORT" "$work/git" "$key_gh" "$gitlog" >"$work/git.out" 2>&1 </dev/null &
git_pid=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$PORT/__stats" && break; sleep 0.1; done

# The agent: /bin/sh, the prompt is the model; it dumps its env and calls
# the provider with the placeholder it was given ({{ is a literal brace).
SH_CHAT='env >"$2/env.txt"; curl -sS -H "Authorization: Bearer $KEY" -H "content-type: application/json" --data "{{\"model\":\"$1\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}]}" "$BASE/chat/completions"; echo'
SH_GIT='env >"$2/env.txt"; git clone -q "http://127.0.0.1:'"$GPORT"'/repo.git" "$2/clone" 2>&1 && cat "$2/clone/README"'

write_config() { # $1 = extra TOML appended
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "128MiB"
memory_max = "128MiB"
storage_max = "64MiB"

[security]
network = "deny"
$([[ $is_root -eq 1 ]] && echo "sandbox_user = \"$sb\"")

[agents]
turn_timeout = "60s"
gateway.allow_http_loopback = true

[secrets.acme-key]
file = "$work/keys/acme"
grant = ["*"]

[projects.web]
owners = ["$(id -u)"]

[projects.locked]
owners = ["4242424"]

[secrets.or-key]
file = "$work/keys/or"
grant = ["project:web"$OR_EXTRA]

[secrets.gh]
kind = "git-token"
file = "$work/keys/gh"
hosts = ["127.0.0.1:$GPORT"]
scheme = "http"
grant = ["*"]

[providers.acme]
upstream = "http://127.0.0.1:$PORT/v1"
auth = "header:x-custom-key"
secret = "acme-key"
calls = "openai-chat"
headers = ["HTTP-Referer: https://pelican.test"]
models = ["m1"]

[providers.or]
preset = "openrouter"
upstream = "http://127.0.0.1:$PORT/api/v1"
secret = "or-key"
budget_tokens_per_day = 100000
instance_requests_per_day = 2

[agents.chat-acme]
command = "/bin/sh"
args = ['-c', '$SH_CHAT', 'sh', '{prompt}', '{workspace}']
protocol = "text"
result = "exit-code"
session_id = "none"
provider = "acme"
key_env = "KEY"
base_url_env = "BASE"

[agents.chat-or]
command = "/bin/sh"
args = ['-c', '$SH_CHAT', 'sh', '{prompt}', '{workspace}']
protocol = "text"
result = "exit-code"
session_id = "none"
provider = "or"
key_env = "KEY"
base_url_env = "BASE"

[agents.gitter]
command = "/bin/sh"
args = ['-c', '$SH_GIT', 'sh', '{prompt}', '{workspace}']
protocol = "text"
result = "exit-code"
session_id = "none"
$1
EOF
}
OR_EXTRA=""
write_config ""
cp "$PELICAN_CONFIG_DIR/pelican.toml" "$work/good.toml"
write_config $'[providers.broken]\nupstream = "https://example.com"\n'
out="$(P config get agents.turn_timeout 2>&1)"
check "config: a provider without a secret is refused" grep -q 'providers.broken.*needs secret' <<<"$out" || diag "$out"
write_config $'[secrets.nogrant]\nfile = "/x"\n'
out="$(P config get agents.turn_timeout 2>&1)"
check "config: a secret without grant is refused" grep -q 'secrets.nogrant.*needs grant' <<<"$out" || diag "$out"
write_config $'[providers.far]\npreset = "local"\nupstream = "http://ollama.lan:11434/v1"\n'
out="$(P config get agents.turn_timeout 2>&1)"
check "config: a local provider by name over http is refused (IP literal only)" grep -q 'providers.far.*http://' <<<"$out" || diag "$out"
cp "$work/good.toml" "$PELICAN_CONFIG_DIR/pelican.toml"
out="$(P config get agents.turn_timeout 2>&1)"; check "config: the providers and secrets load" test $? -eq 0 || diag "$out"

if [[ $is_root -eq 1 ]]; then
  out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
fi
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
(umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
# The config is read at start: a change takes a restart.
restart_daemon() {
  kill "$daemon_pid" 2>/dev/null; wait "$daemon_pid" 2>/dev/null
  (umask 022; exec "$PELICAN" "${dargs[@]}") >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 100); do P status >/dev/null 2>&1 && return 0; sleep 0.1; done
  notok "daemon restart"; diag "$(tail -20 "$logf")"
}

# 1. Custom provider through a custom adapter.
P spawn web-1 --agent chat-acme >/dev/null 2>&1 || notok "spawn web-1"
out="$(P turn web-1 m1 2>&1)"; rc=$?
check "acme: the turn's call went through the gateway (chat-ok keyed)" bash -c '[[ $1 -eq 0 ]] && grep -q "chat-ok keyed" <<<"$2"' _ "$rc" "$out" || { diag "$out"; diag "$(tail -8 "$logf")"; }
check "acme: the mock saw the REAL key in x-custom-key and the extra header" grep -q "\"custom\":\"$key_acme\",\"referer\":\"https://pelican.test\"" "$chatlog" || diag "$(cat "$chatlog")"
env_txt="$(P read web-1 env.txt 2>&1)"
check "acme: the agent's env has the placeholder and the /p/acme URL, not the key" bash -c 'grep -q "^KEY=sk-pelican-gw-" <<<"$1" && grep -q "^BASE=http://127.0.0.1:[0-9]*/p/acme$" <<<"$1" && ! grep -q "$2" <<<"$1"' _ "$env_txt" "$key_acme" || diag "$(grep -E '^(KEY|BASE)=' <<<"$env_txt")"
out="$(P turn web-1 m2 2>&1)"
check "acme: a model outside the allowlist is refused (403 naming it)" grep -q "model 'm2' is not allowed on 'acme'" <<<"$out" || diag "$out"

# 2. openrouter preset, token budget (output cap inserted, Content-Length kept), requests budget.
P spawn web-2 --agent chat-or --project web >/dev/null 2>&1 || notok "spawn web-2 --project web"
out="$(P turn web-2 some/model 2>&1)"
check "openrouter preset: the call reached the mock with the real bearer key" bash -c 'grep -q "chat-ok keyed" <<<"$1" && grep -q "\"url\":\"/api/v1/chat/completions\",\"key\":\"$2\"" "$3"' _ "$out" "$key_or" "$chatlog" || { diag "$out"; diag "$(tail -3 "$chatlog")"; }
check "openrouter preset: max_tokens inserted under the token budget, sent with a Content-Length" bash -c 'tail -1 "$1" | grep -qE "\"max_tokens\":[0-9]+,\"cl\":\"[0-9]+\",\"te\":\"\""' _ "$chatlog" || diag "$(tail -1 "$chatlog")"
P turn web-2 some/model >/dev/null 2>&1
out="$(P turn web-2 some/model 2>&1)"
check "requests budget: the 3rd request of the day is refused (429 naming the scope)" grep -q "daily request budget for instance web-2 on or reached (2 requests per day)" <<<"$out" || diag "$out"
P spawn api-1 --agent chat-or >/dev/null 2>&1
out="$(P turn api-1 some/model 2>&1)"
check "grant: or-key is not granted to project api (refused, the daemon log says why)" bash -c 'grep -q "not granted to instance" <<<"$1" && grep -q "secret or-key is not granted" "$2"' _ "$out" "$logf" || diag "$out"
# r1: a name prefix is not a project; only listed owners join one.
P spawn web-3 --agent chat-or >/dev/null 2>&1
out="$(P turn web-3 some/model 2>&1)"
check "project: web-3 spawned without --project gets nothing from project:web (no name-prefix trust)" grep -q "not granted to instance" <<<"$out" || diag "$out"
out="$(P spawn intruder --agent chat-or --project locked 2>&1)"; rc=$?
check "project: a uid not listed in [projects.locked] owners cannot join it" bash -c '[[ $1 -ne 0 ]] && grep -q "is not an owner of project .locked." <<<"$2"' _ "$rc" "$out" || diag "$out"
out="$(P status web-2 2>&1)"
check "project: status shows the recorded project and the instance id" bash -c 'grep -q "^project: web$" <<<"$1" && grep -qE "^id: +[0-9a-f]{16}$" <<<"$1"' _ "$out" || diag "$out"
# r1: instance: grants bind to the unique id; a reused name does not inherit.
P spawn solo --agent chat-or >/dev/null 2>&1 || notok "spawn solo"
sid="$(P status solo 2>/dev/null | sed -n 's/^id: *//p')"
OR_EXTRA=", \"instance:$sid\""
write_config ""
restart_daemon
out="$(P turn solo some/model 2>&1)"
check "instance: grant by id: solo ($sid) uses or-key" grep -q "chat-ok keyed" <<<"$out" || diag "$out"
P destroy solo >/dev/null 2>&1
P spawn solo --agent chat-or >/dev/null 2>&1 || notok "respawn solo"
sid2="$(P status solo 2>/dev/null | sed -n 's/^id: *//p')"
out="$(P turn solo some/model 2>&1)"
check "instance: a destroyed-and-respawned solo ($sid2) does not inherit the grant" bash -c '[[ $1 != "$2" ]] && grep -q "not granted to instance" <<<"$3"' _ "$sid" "$sid2" "$out" || diag "$out"
lf="$PELICAN_DATA_DIR/gateway-ledger.json"
check "ledger: day counters saved to the data dir (0600 regular file, web-2's requests on it)" bash -c '[[ -f $1 && ! -L $1 && $(stat -c %a "$1") == 600 ]] && grep -q "instance web-2 on or" "$1"' _ "$lf" || diag "$(ls -l "$lf" 2>&1)"

# 3. git clone through the gateway rewrite.
P spawn g-1 --agent gitter >/dev/null 2>&1 || notok "spawn g-1"
out="$(P turn g-1 x 2>&1)"; rc=$?
check "git: the clone through the gateway worked (token injected)" bash -c '[[ $1 -eq 0 ]] && grep -q "hello from the gateway" <<<"$2"' _ "$rc" "$out" || { diag "$out"; diag "$(cat "$gitlog")"; diag "$(tail -5 "$logf")"; }
check "git: the server saw only authorised requests" bash -c 'grep -q "auth=ok" "$1" && ! grep -q "auth=bad" "$1"' _ "$gitlog" || diag "$(cat "$gitlog")"
env_txt="$(P read g-1 env.txt 2>&1)"
check "git: the instance has the insteadOf rewrite and the placeholder only" bash -c 'grep -q "^GIT_CONFIG_VALUE_0=http://127.0.0.1:'"$GPORT"'/$" <<<"$1" && grep -q "/git/gh/127.0.0.1:'"$GPORT"'/.insteadOf" <<<"$1" && grep -q "Authorization: Bearer sk-pelican-gw-" <<<"$1"' _ "$env_txt" || diag "$(grep GIT_ <<<"$env_txt")"

# 4. No real key anywhere the instance (or a log) can see.
for k in "$key_acme" "$key_or" "$key_gh"; do
  hits="$(grep -rlF -- "$k" "$PELICAN_DATA_DIR" "$logf" 2>/dev/null)"
  check "no real key (${k:0:8}...) in the data dir (instance env dumps, homes, workspaces) or the daemon log" test -z "$hits" || diag "$hits"
done
check "daemon log has no panic" bash -c '! grep -qi "panic" "$1"' _ "$logf" || diag "$(grep -i panic "$logf" | head -5)"
echo "1..$n"
[[ $failed -eq 0 ]]
