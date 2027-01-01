#!/usr/bin/env bash
# pecks-path: the whole Pecks journey, end to end, written against the
# contract in docs/PECKS.md.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_path.sh      # as root
#
# Stage A is server setup: `pelican setup --key-file` on a `config init` file
# installs the key as a 0600 daemon-owned file, keeps every other setting, and
# a private daemon comes up on the full rung with no `host` image yet.
# Stage B is the journey on the server itself. Stage C is the same journey from
# a "laptop" (its own HOME, only git and ssh) through a private sshd on
# 127.0.0.1. Stage D is repo shapes, a peck with a hostile .git, and waking.
#
# In stages B to D a `pelican` shim records the argv of `peck live` and
# `peck allow`. For `live` it stands in for the screen, editing the peck
# through the real `pelican exec` as Claude would; `allow` and everything else
# go to the real binary. Stage B2 runs the real live screen (a real claude
# against the local mock model), with no shim.
#
# Creates: mktemp dirs under /tmp/pelican-peckspath-<pid>, cgroup
# /sys/fs/cgroup/pelican-test-peckspath-<pid>, and a throwaway sshd under the
# same dir. Removes exactly those, killing only recorded PIDs.
# No real key, no real login, no network beyond loopback.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x $PELICAN ]] || { echo "t_pecks_path: no binary at $PELICAN" >&2; exit 2; }
PELICAN="$(readlink -f "$PELICAN")"
git_bin="$(command -v git)" || { echo "t_pecks_path: needs git" >&2; exit 2; }
client_src="$repo/src/client/pecks.sh"

# The one fake key. One line, and never a real one.
KEY="sk-ant-peckspath-$$-$RANDOM-0000000000"

work="$(mktemp -d "/tmp/pelican-peckspath-$$-XXXX")" || exit 2
# A peck's own uid must be able to walk down to its workspace under here.
chmod 755 "$work"
# Nothing inherited may steer this run: its own dirs, its own socket.
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CONFIG_DIR PELICAN_DATA_DIR PELICAN_RUN_DIR
unset PELICAN_CGROUP_BASE SUDO_USER SUDO_UID DOAS_USER PKEXEC_UID XDG_CONFIG_HOME XDG_STATE_HOME
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE SSH_AUTH_SOCK
export GIT_CONFIG_NOSYSTEM=1
export HOME="$work/home" PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
mkdir -p "$HOME" "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
chmod 700 "$HOME" "$PELICAN_RUN_DIR"
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
logf="$work/daemon.log" cg="" cg_ours=0 daemon_pid="" sshd_pid="" mock_pid="" relay_pid=""

n=0 failed=0
ok()     { n=$((n+1)); echo "ok $n - $*"; }
notok()  { n=$((n+1)); failed=$((failed+1)); echo "not ok $n - $*"; }
# A stage the host cannot run says so; it is never counted as a pass.
notrun() { n=$((n+1)); echo "ok $n - # NOT RUN $*"; }
diag()   { sed 's/^/# /' <<<"$*"; }
have()   { "$@" >/dev/null 2>&1; }

kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.2
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
cleanup() {
  local p s m
  for s in "$work"/ctl/*; do
    [[ -S $s ]] && ssh -F /dev/null -o ControlPath="$s" -O exit x >/dev/null 2>&1
  done
  for p in "$sshd_pid" "$daemon_pid" "$mock_pid" "$relay_pid"; do
    [[ -n $p ]] && kill -0 "$p" 2>/dev/null || continue
    kill -TERM "$p" 2>/dev/null
    for _ in $(seq 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$p" 2>/dev/null
  done
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done \
    < <(grep -F " $work/" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "${work:?}"
}
trap cleanup EXIT

if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-peckspath-$$"
  # The daemon makes it; one it did not make is refused.
  [[ -e $cg ]] || cg_ours=1
fi

# ---------------------------------------------------------------- stage A
echo "# stage A: server setup, a real daemon on the full rung"

cfg="$PELICAN_CONFIG_DIR/pelican.toml"
out="$("$PELICAN" config init 2>&1)" && ok "config init writes a config" || { notok "config init writes a config"; diag "$out"; }
# Settings the operator already has: setup must keep them. The uid range is
# this test's own, so its pecks never share ids with another daemon.
printf 'sk-fake-openai-%s\n' "$$" >"$PELICAN_CONFIG_DIR/openai.key"; chmod 600 "$PELICAN_CONFIG_DIR/openai.key"
set_cfg() { out="$("$PELICAN" config set "$1" "$2" 2>&1)" || { notok "config set $1"; diag "$out"; }; }
set_cfg host.cpu 2
set_cfg security.uid_range 1900000000:65536
set_cfg agents.codex /usr/bin/codex
set_cfg agents.creds.openai_api_key_file "$PELICAN_CONFIG_DIR/openai.key"
# The model is the local mock: Claude never talks to anything else.
mock_port=$((20000 + ($$ * 7919) % 20000))
REQLOG="$work/requests.jsonl" PORT="$mock_port" node "$repo/tests/e2e/a2_agent_mock.js" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
set_cfg agents.claude_base_url "http://127.0.0.1:$mock_port"
set_cfg agents.gateway.allow_http_loopback true
cp "$cfg" "$work/cfg.before"

printf '%s\n' "$KEY" >"$work/key.in"
chmod 600 "$work/key.in"

out="$("$PELICAN" setup --key-file "$work/key.in" 2>"$work/setup.err")"; rc=$?
[[ $rc -eq 0 ]] && ok "setup exits 0" || { notok "setup exits 0 (got $rc)"; diag "$(cat "$work/setup.err")"; }

# 1. The key file: 0600, ours, one line, beside the config.
keyf="$PELICAN_CONFIG_DIR/claude.key"
[[ -f $keyf ]] && ok "setup wrote claude.key beside the resolved config" || notok "setup wrote claude.key beside the resolved config"
mode_bits="$(stat -c %a "$keyf" 2>/dev/null)"
[[ $mode_bits == 600 ]] && ok "claude.key is 0600" || notok "claude.key is 0600 (got ${mode_bits:-missing})"
[[ "$(stat -c %u "$keyf" 2>/dev/null)" == "$(id -u)" ]] && ok "claude.key is owned by the caller" || notok "claude.key is owned by the caller"
[[ "$(cat "$keyf" 2>/dev/null)" == "$KEY" ]] && ok "claude.key holds exactly the key" || notok "claude.key holds exactly the key"

# 2. No key bytes on stdout, in the diagnostics, or in any other file.
[[ $out != *"$KEY"* ]] && ok "setup prints no key on stdout" || notok "setup prints no key on stdout"
[[ "$(cat "$work/setup.err")" != *"$KEY"* ]] && ok "setup prints no key on stderr" || notok "setup prints no key on stderr"
others="$(grep -rlF "$KEY" "$work" 2>/dev/null | grep -v "^$keyf\$" | grep -v '^'"$work"'/key.in$')"
[[ -z $others ]] && ok "the key exists nowhere but claude.key" || { notok "the key exists nowhere but claude.key"; diag "$others"; }

# 3. The config: one line changed, nothing else moved.
[[ "$("$PELICAN" config get agents.creds.claude_api_key_file 2>&1)" == *"$keyf"* ]] \
  && ok "config sets agents.creds.claude_api_key_file to the absolute key path" \
  || notok "config sets agents.creds.claude_api_key_file to the absolute key path"
# `claude` may be added too: setup records one the service's PATH does not have.
changed="$(diff "$work/cfg.before" "$cfg" | grep '^[<>]' | grep -v -e 'claude_api_key_file' -e '^[<>] claude = ')"
[[ -z $changed ]] && ok "every other setting and comment is preserved" || { notok "every other setting and comment is preserved"; diag "$changed"; }
[[ "$(grep -c '^\[agents\]' "$cfg")" -eq 1 && "$(grep -c '^\[agents\.creds\]' "$cfg")" -eq 0 ]] \
  && ok "no duplicate or second creds table" || notok "no duplicate or second creds table"

# 4. A second run is idempotent.
cp "$cfg" "$work/cfg.once"
"$PELICAN" setup --key-file "$work/key.in" >/dev/null 2>&1
cmp -s "$cfg" "$work/cfg.once" && ok "setup twice changes nothing more" || notok "setup twice changes nothing more"

# 5. Refusals: an unsafe target, an OAuth conflict, a bad key.
chmod 644 "$keyf"
"$PELICAN" setup --key-file "$work/key.in" >"$work/out2" 2>"$work/err2"; rc=$?
[[ $rc -ne 0 ]] && ok "setup refuses a claude.key that is group-readable" || notok "setup refuses a claude.key that is group-readable"
[[ "$(cat "$work/err2")" == *"refusing"* || "$(cat "$work/err2")" == *"0600"* ]] && ok "the refusal says what is wrong" || { notok "the refusal says what is wrong"; diag "$(cat "$work/err2")"; }
chmod 600 "$keyf"
cp "$cfg" "$work/cfg.bak"
# By hand, an OAuth token in place of the API key (`config set` refuses both).
sed -i '/^creds\.claude_api_key_file *=/d' "$cfg"
sed -i 's|^\[agents\].*$|&\ncreds.claude_oauth_token_file = "/nonexistent/oauth"|' "$cfg"
"$PELICAN" setup --key-file "$work/key.in" >/dev/null 2>"$work/err3"; rc=$?
[[ $rc -ne 0 ]] && ok "setup refuses an API key beside a configured OAuth token" || notok "setup refuses an API key beside a configured OAuth token"
[[ "$(cat "$work/err3")" == *"creds.claude_oauth_token_file"* ]] && ok "the OAuth refusal names the conflicting key" || { notok "the OAuth refusal names the conflicting key"; diag "$(cat "$work/err3")"; }
cp "$work/cfg.bak" "$cfg"
: >"$work/empty.key"
"$PELICAN" setup --key-file "$work/empty.key" >/dev/null 2>&1; rc=$?
[[ $rc -ne 0 ]] && ok "setup refuses an empty key" || notok "setup refuses an empty key"
[[ "$(cat "$keyf")" == "$KEY" ]] && ok "a refused key leaves the installed one alone" || notok "a refused key leaves the installed one alone"

# 6. The daemon starts on that config and reports the full rung. No `host`
# image yet: the first `peck open` has to make it.
up=0
if [[ $is_root -eq 1 ]]; then
  ( umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg" ) >"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 150); do "$PELICAN" status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
  if [[ $up -eq 1 ]]; then
    ok "daemon starts on the config setup wrote"
    rung="$("$PELICAN" status 2>/dev/null | sed -n 's/^rung: *//p' | head -1)"
    [[ $rung == full ]] && ok "daemon reports the full rung" || { notok "daemon reports the full rung (got ${rung:-none})"; diag "$(tail -20 "$logf")"; }
  else
    notok "daemon starts on the config setup wrote"; diag "$(tail -20 "$logf")"
  fi
else
  notrun "daemon start (needs root for the full rung)"
fi

# ---------------------------------------------------------------- client, stand-in
"$PELICAN" client >"$work/client.sh" 2>"$work/client.err"
cmp -s "$work/client.sh" "$client_src" && ok "pelican client prints exactly src/client/pecks.sh" || notok "pelican client prints exactly src/client/pecks.sh"
sh -n "$work/client.sh" && ok "the printed script parses with sh" || notok "the printed script parses with sh"
if have command -v dash; then
  dash -n "$work/client.sh" && ok "the printed script parses with dash" || notok "the printed script parses with dash"
else
  notrun "dash -n: no dash on this host"
fi

"$PELICAN" peck live z </dev/null >/dev/null 2>"$work/live.err"; rc=$?
[[ $rc -eq 1 && "$(cat "$work/live.err")" == "pelican: peck not found"* ]] && ok "peck live for a peck that does not exist fails plainly" || { notok "peck live without a peck (got $rc)"; diag "$(cat "$work/live.err")"; }

standin="$work/standin"
mkdir -p "$standin/bin" "$standin/log"
shim="$standin/bin/pelican"
cat >"$shim" <<EOF
#!/bin/sh
# Records \`peck live\` and \`peck allow\`; stands in for the live screen.
log="$standin/log"
printf '%s\n' "\$1 \$2 \$3" >>"\$log/calls"
if [ "\$1" = peck ] && { [ "\$2" = live ] || [ "\$2" = allow ]; }; then
  verb=\$2; shift 2
  : >"\$log/\$verb.argv"
  for a in "\$verb" "\$@"; do printf '%s\0' "\$a" >>"\$log/\$verb.argv"; done
  if [ "\$verb" = live ] && [ -f "$standin/claude-does" ]; then
    exec "$PELICAN" exec "peck-\$1" -- /bin/sh -c "\$(cat "$standin/claude-does")"
  fi
  [ "\$verb" = live ] && exit 0
  exec "$PELICAN" peck allow "\$@"
fi
# The first of two first runs waits with its copy until the test lets it go.
if [ "\$1 \$2" = "peck put" ] && [ -f "$standin/hold-put" ]; then
  rm -f "$standin/hold-put"
  : >"$standin/held"
  i=0
  while [ ! -f "$standin/go" ] && [ \$i -lt 1200 ]; do sleep 0.1; i=\$((i+1)); done
fi
# A copy arrives and its answer is held until the test lets it go.
if [ "\$1 \$2" = "peck put" ] && [ -f "$standin/hold-answer" ]; then
  name=\$(cat "$standin/hold-answer")
  rm -f "$standin/hold-answer"
  "$PELICAN" "\$@"
  rc=\$?
  : >"$standin/answer-held-\$name"
  i=0
  while [ ! -f "$standin/go-\$name" ] && [ \$i -lt 1200 ]; do sleep 0.1; i=\$((i+1)); done
  exit \$rc
fi
# \`rm\` removes the peck, and its answer is lost.
if [ "\$1 \$2" = "peck rm" ] && [ -f "$standin/lose-rm" ]; then
  rm -f "$standin/lose-rm"
  "$PELICAN" "\$@"
  exit 1
fi
# A first run looks, and then notes nothing until the test lets it go.
if [ "\$1 \$2" = "peck open" ] && [ -f "$standin/hold-open" ]; then
  rm -f "$standin/hold-open"
  "$PELICAN" "\$@"
  rc=\$?
  : >"$standin/held"
  i=0
  while [ ! -f "$standin/go" ] && [ \$i -lt 1200 ]; do sleep 0.1; i=\$((i+1)); done
  exit \$rc
fi
# The connection drops as the copy finishes: the answer and the next look are lost.
if [ "\$1 \$2" = "peck open" ] && [ -f "$standin/no-open" ]; then
  rm -f "$standin/no-open"
  exit 1
fi
if [ "\$1 \$2" = "peck put" ] && [ -f "$standin/lose-all" ]; then
  rm -f "$standin/lose-all"
  "$PELICAN" "\$@"
  : >"$standin/no-open"
  exit 1
fi
# The server's verdict on a copy is lost: ssh ends with its own 255.
if [ "\$1 \$2" = "peck put" ] && [ -f "$standin/lose-verdict" ]; then
  rm -f "$standin/lose-verdict"
  "$PELICAN" "\$@"
  exit 255
fi
# The daemon dies as soon as the copy is finished, before anyone hears of it.
if [ "\$1 \$2" = "peck put" ] && [ -f "$standin/kill-after-put" ]; then
  rm -f "$standin/kill-after-put"
  "$PELICAN" "\$@"
  kill -KILL "\$(cat "$standin/daemon.pid")"
  exit 1
fi
# A dropped upload (half the bundle arrives), and a lost answer (it all arrives).
if [ "\$1 \$2" = "peck put" ] && [ -f "$standin/cut-put" ]; then
  rm -f "$standin/cut-put"
  head -c 100 | "$PELICAN" "\$@"
  exit 1
fi
if [ "\$1 \$2" = "peck put" ] && [ -f "$standin/lose-answer" ]; then
  rm -f "$standin/lose-answer"
  "$PELICAN" "\$@"
  exit 1
fi
# \`rm\` waits with its local records untouched until the test lets it go: the
# moment between the server's delete and the laptop's own.
if [ "\$1 \$2" = "peck rm" ] && [ -f "$standin/hold-rm" ]; then
  rm -f "$standin/hold-rm"
  "$PELICAN" "\$@"
  : >"$standin/rm-held"
  i=0
  while [ ! -f "$standin/go-rm" ] && [ \$i -lt 1200 ]; do sleep 0.1; i=\$((i+1)); done
  exit 0
fi
exec "$PELICAN" "\$@"
EOF
chmod 755 "$shim"
claude_does() { printf '%s\n' "$1" >"${standin:?}/claude-does"; }
claude_idle() { rm -f "${standin:?}/claude-does"; }
calls() { grep -c "^peck $1 " "$standin/log/calls" 2>/dev/null || true; }

# ---------------------------------------------------------------- sshd
laptop="$work/laptop" laptopbin="$work/laptop-bin"
start_sshd() {
  local d="$work/ssh" port=$((20000 + RANDOM % 20000))
  mkdir -p "$d" "$work/ctl" "$laptop" "$laptopbin"; chmod 700 "$d" "$work/ctl" "$laptop"
  ssh-keygen -q -t ed25519 -N '' -f "$d/host_key" || return 1
  ssh-keygen -q -t ed25519 -N '' -f "$d/user_key" || return 1
  cp "$d/user_key.pub" "$d/authorized_keys"
  printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d' ' -f1,2 "$d/host_key.pub")" >"$d/known_hosts"
  # The server side of the login: the private daemon and the shim, nothing else.
  cat >"$d/force.sh" <<EOF
export HOME="$HOME" PATH="$standin/bin:/usr/bin:/bin"
export PELICAN_CONFIG_DIR="$PELICAN_CONFIG_DIR" PELICAN_DATA_DIR="$PELICAN_DATA_DIR" PELICAN_RUN_DIR="$PELICAN_RUN_DIR"
printf '%s\n' "\$SSH_ORIGINAL_COMMAND" >>"$standin/log/ssh-commands"
exec /bin/sh -c "\$SSH_ORIGINAL_COMMAND"
EOF
  cat >"$d/sshd_config" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $d/host_key
PidFile $d/sshd.pid
AuthorizedKeysFile $d/authorized_keys
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
AllowUsers $(id -un)
UsePAM yes
PermitUserRC no
PermitUserEnvironment no
ForceCommand /bin/sh $d/force.sh
EOF
  cat >"$d/config" <<EOF
Host pecks-test
  HostName 127.0.0.1
  Port $port
  User $(id -un)
  IdentityFile $d/user_key
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile $d/known_hosts
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  BatchMode yes
EOF
  # Control sockets in our own dir, so cleanup can close the masters.
  cat >"$laptopbin/ssh" <<EOF
#!/bin/sh
exec "$(command -v ssh)" -F "$d/config" -o "ControlPath=$work/ctl/%C" "\$@"
EOF
  chmod 755 "$laptopbin/ssh"
  "$(command -v sshd)" -D -f "$d/sshd_config" -E "$d/sshd.log" &
  sshd_pid=$!
  for _ in $(seq 50); do
    "$laptopbin/ssh" -o ControlMaster=no -o ControlPath=none pecks-test true 2>"$d/probe.err" && return 0
    sleep 0.2
  done
  diag "$(cat "$d/probe.err" "$d/sshd.log" 2>/dev/null | tail -20)"
  return 1
}

# ---------------------------------------------------------------- journey helpers
mode=local
# The client script, run where the current journey's user sits.
C() {
  if [[ $mode == ssh ]]; then
    env -i HOME="$laptop" PATH="$laptopbin:/usr/bin:/bin" GIT_CONFIG_NOSYSTEM=1 sh "$work/client.sh" "$@"
  else
    env PELICAN_BIN="$shim" sh "$work/client.sh" "$@"
  fi
}
state_of() { if [[ $mode == ssh ]]; then echo "$laptop/.local/state/pelican"; else echo "$HOME/.local/state/pelican"; fi; }
# The documented id: folder name, then a hash of the machine id and the path.
id_of() {
  local root name
  root="$(cd "$1" && pwd -P)"
  name="$(printf '%s' "${root##*/}" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9' '[-*]' | sed 's/^-*//; s/-*$//')"
  name="$(printf '%.21s' "${name:-repo}")"
  printf '%s-%s' "$name" "$(printf '%s\n%s\n' "$(cat "$(state_of)/machine-id")" "$root" | "$git_bin" hash-object --stdin | cut -c1-10)"
}
P() { timeout 120 "$PELICAN" exec "peck-$id" -- /bin/sh -c "$1"; }
# Everything of the user's that must not move. The index is hashed first.
snap() {
  sha256sum .git/index 2>/dev/null || echo no-index
  GIT_OPTIONAL_LOCKS=0 "$git_bin" status --porcelain=v1 -uall
  "$git_bin" rev-parse -q --verify HEAD || echo unborn
  "$git_bin" symbolic-ref -q HEAD || echo detached
  "$git_bin" stash list --format='%H %gs'
  find . -path ./.git -prune -o \( -type f -o -type l \) -print0 | sort -z | xargs -0 -r sha256sum
}
refs() { "$git_bin" for-each-ref --format='%(refname) %(objectname)' | sort; }
new_refs() { comm -13 <(echo "$1") <(refs) | cut -d' ' -f1 | tr '\n' ' ' | sed 's/ $//'; }
same() { [[ "$2" == "$3" ]] && ok "$1" || { notok "$1"; diag "$(diff <(printf '%s\n' "$2") <(printf '%s\n' "$3") | head -20)"; }; }
new_repo() {
  rm -rf "${1:?}"; mkdir -p "$1"; cd "$1" || exit 1
  "$git_bin" init -q -b main . && "$git_bin" config user.email t@example.invalid && "$git_bin" config user.name t
}
run_ok() { # label, then the run arguments
  local label=$1 rc; shift
  C run "$@" >"$work/run.out" 2>"$work/run.err" </dev/null; rc=$?
  [[ $rc -eq 0 ]] && ok "$mode: $label" || { notok "$mode: $label (got $rc)"; diag "$(cat "$work/run.err")"; }
}

# ---------------------------------------------------------------- the journey
journey() {
  mode=$1
  local repo_dir="$work/My Repo $mode" id before refs0 rc out puts secret="SECRET-$1-$$-$RANDOM"
  new_repo "$repo_dir"
  mkdir sub
  printf 'clean\n' >clean.txt; printf 'keep\n' >keep.txt; printf 'gone\n' >gone.txt; printf 'inner\n' >sub/inner.txt
  printf 'skip.log\n.env\nbuild/\n' >.gitignore
  head -c 40000000 /dev/urandom >big.bin
  "$git_bin" add -A && "$git_bin" commit -qm one
  printf 'stashed\n' >clean.txt && "$git_bin" stash push -q
  printf 'staged\n' >staged.txt && "$git_bin" add staged.txt
  printf 'dirty-%s\n' "$mode" >clean.txt; printf 'untracked\n' >"new file.txt"; rm gone.txt
  # Git-ignored: none of this may reach the peck.
  printf 'ignored\n' >skip.log; printf 'API_TOKEN=%s\n' "$secret" >.env
  mkdir build && printf 'API_TOKEN=%s\n' "$secret" >build/out.env
  before="$(snap)"; refs0="$(refs)"
  : >"$standin/log/calls"; claude_idle

  # 1. First run, from a subfolder, with a hostile prompt.
  local prompt=$'-x "double" \'single\' $HOME `id` ; rm -rf /\nsecond line\n'
  cd sub || exit 1
  run_ok "run copies the repo and opens Claude" "$prompt"
  cd .. || exit 1
  if [[ ! -f "$(state_of)/machine-id" ]]; then
    notok "$mode: a machine id is kept in the state dir"; return
  fi
  [[ "$(cat "$(state_of)/machine-id")" =~ ^[0-9a-f]{32}$ ]] && ok "$mode: a random machine id is kept in the state dir" || notok "$mode: a random machine id is kept in the state dir"
  id="$(id_of "$repo_dir")"
  printf 'live\0%s\0--\0%s\0' "$id" "$prompt" >"$work/want.argv"
  cmp -s "$work/want.argv" "$standin/log/live.argv" && ok "$mode: the prompt reaches peck live byte for byte, under the documented id" \
    || { notok "$mode: the prompt reaches peck live byte for byte"; diag "$(od -c "$standin/log/live.argv" | head)"; }
  same "$mode: run left status, index, HEAD, stash and files unchanged" "$before" "$(snap)"
  same "$mode: run created no refs" "$refs0" "$(refs)"

  # 2. What arrived: the work, and nothing that git ignores.
  out="$(P 'cd /workspace && cat clean.txt staged.txt "new file.txt" sub/inner.txt && test ! -e gone.txt && git symbolic-ref HEAD' 2>&1)"
  same "$mode: dirty, staged, untracked and deleted work all arrived on branch pelican" \
    "dirty-$mode"$'\nstaged\nuntracked\ninner\nrefs/heads/pelican' "$out"
  same "$mode: a 40 MB file arrived intact (chunked put)" "$(sha256sum big.bin | cut -d' ' -f1)" "$(P 'sha256sum /workspace/big.bin | cut -d" " -f1')"
  out="$(P 'cd /workspace && ls -d skip.log .env build 2>/dev/null; echo listed')"
  [[ $out == listed ]] && ok "$mode: ignored files and the ignored .env are not in the peck" || notok "$mode: ignored files reached the peck: $out"
  # Every object in the peck's repo, decompressed, then every file.
  out="$(P 'cd /workspace && git cat-file --batch --batch-all-objects | grep -ac "^untracked$"' 2>&1)"
  [[ $out =~ ^[1-9][0-9]*$ ]] && ok "$mode: the object search finds what was sent (control)" || { notok "$mode: object search control"; diag "$out"; }
  out="$(P "cd /workspace && { git cat-file --batch --batch-all-objects; find . -type f -exec cat {} +; } | grep -ac '$secret'; true")"
  [[ $out == 0 ]] && ok "$mode: the secret is in no file and no git object in the peck" || notok "$mode: the secret reached the peck ($out)"

  # 3. Reconnect: nothing is sent again, nothing is lost.
  claude_does 'set -e; cd /workspace
    printf "committed by claude\n" >committed.txt
    git add committed.txt && git -c user.name=c -c user.email=c@peck commit -qm "claude commit"
    printf "claude edit\n" >clean.txt; printf "claude new\n" >claude.txt; rm keep.txt
    head -c 20000000 /dev/urandom >made.bin'
  printf 'changed on the laptop after sending\n' >local-only.txt
  before="$(snap)"
  run_ok "a second run reconnects"
  printf 'live\0%s\0' "$id" >"$work/want.argv"
  cmp -s "$work/want.argv" "$standin/log/live.argv" && ok "$mode: run without a prompt passes none" || notok "$mode: run without a prompt passes none"
  claude_idle
  run_ok "a third run reconnects"
  puts="$(calls put)"
  [[ $puts == 1 ]] && ok "$mode: three runs sent the repo exactly once" || notok "$mode: three runs sent the repo $puts times"
  out="$(P 'cd /workspace && cat clean.txt claude.txt committed.txt && test ! -e local-only.txt && test ! -e keep.txt && echo kept')"
  same "$mode: Claude's work survives the reconnect and no later local file was sent" $'claude edit\nclaude new\ncommitted by claude\nkept' "$out"
  same "$mode: reconnecting changed nothing of the user's" "$before" "$(snap)"

  if [[ $mode == ssh ]]; then
    out="$("$laptopbin/ssh" -T pecks-test "pelican 'peck' 'open' '$id'" 2>"$work/open.err"; echo x)"
    [[ $out =~ ^\{\"id\":\"$id\",\"new\":false,\"state\":\"[a-z_]+\",\"base\":\"[0-9a-f]{40}\"\}$'\n'x$ ]] && ok "ssh: peck open answers one clean line" || notok "ssh: peck open stdout is not clean: $out"
    "$laptopbin/ssh" -T pecks-test "pelican 'peck' 'get' '$id'" >"$work/get.bundle" 2>"$work/get.err"
    [[ "$(head -n 1 "$work/get.bundle")" == "# v"[23]" git bundle" ]] && ok "ssh: peck get stdout starts with the bundle and nothing else" || notok "ssh: peck get stdout is not clean"
  fi

  # 4. A second put is refused.
  "$git_bin" bundle create -q "$work/again.bundle" HEAD 2>/dev/null
  out="$(timeout 60 "$PELICAN" peck put "$id" <"$work/again.bundle" 2>"$work/put2.err")"; rc=$?
  [[ $rc -eq 1 && -z $out && "$(cat "$work/put2.err")" == "pelican: peck already has work" ]] \
    && ok "$mode: a second put is refused with the exact message" \
    || { notok "$mode: second put refusal (got $rc)"; diag "$(cat "$work/put2.err")"; }

  # 5. diff, then apply.
  C diff >"$work/diff.out" 2>"$work/diff.err"; rc=$?
  [[ $rc -eq 0 ]] && ok "$mode: diff exits 0" || { notok "$mode: diff exits 0 (got $rc)"; diag "$(cat "$work/diff.err")"; }
  [[ "$(head -c 11 "$work/diff.out")" == "diff --git " ]] && ok "$mode: diff stdout is the diff and nothing else" || notok "$mode: diff stdout is not clean"
  grep -q '^+claude edit$' "$work/diff.out" && grep -q '^+committed by claude$' "$work/diff.out" && grep -q '^-keep$' "$work/diff.out" \
    && ok "$mode: diff shows Claude's commit, edit and deletion" || { notok "$mode: diff shows Claude's work"; diag "$(head -30 "$work/diff.out")"; }
  ! grep -aqE "$secret|local-only|skip\.log" "$work/diff.out" && ok "$mode: diff shows no ignored or later local file" || notok "$mode: diff shows a file it should not"
  same "$mode: diff changed nothing of the user's" "$before" "$(snap)"

  out="$(C apply 2>"$work/apply.err")"; rc=$?
  [[ $rc -eq 0 && $out == "git switch pelican/$id" ]] && ok "$mode: apply creates the branch and says how to switch" || { notok "$mode: apply (got $rc: $out)"; diag "$(cat "$work/apply.err")"; }
  same "$mode: apply changed nothing of the user's tree, index, HEAD or stash" "$before" "$(snap)"
  same "$mode: apply added only the branch and the fetched ref" "refs/heads/pelican/$id refs/peck/$id" "$(new_refs "$refs0")"
  same "$mode: the branch holds Claude's work" "claude edit" "$("$git_bin" show "refs/heads/pelican/$id:clean.txt" 2>&1)"
  same "$mode: a 20 MB file Claude made came back intact (chunked get)" \
    "$(P 'sha256sum /workspace/made.bin | cut -d" " -f1')" "$("$git_bin" cat-file blob "refs/heads/pelican/$id:made.bin" | sha256sum | cut -d' ' -f1)"
  C apply >/dev/null 2>"$work/apply.err"; rc=$?
  [[ $rc -eq 0 ]] && ok "$mode: applying the same work again is fine" || { notok "$mode: repeat apply (got $rc)"; diag "$(cat "$work/apply.err")"; }
  P 'printf "more\n" >>/workspace/claude.txt'
  # The user's own commit on the applied branch: it must never be lost.
  "$git_bin" update-ref "refs/heads/pelican/$id" \
    "$("$git_bin" commit-tree "pelican/$id^{tree}" -p "pelican/$id" -m mine)"
  local heads; heads="$("$git_bin" for-each-ref refs/heads)"
  C apply >"$work/apply.out" 2>&1; rc=$?
  [[ $rc -eq 1 && "$(cat "$work/apply.out")" == "pelican: branch pelican/$id already exists; rename it "* ]] \
    && ok "$mode: a colliding apply exits 1 with the exact message" \
    || { notok "$mode: colliding apply (got $rc)"; diag "$(cat "$work/apply.out")"; }
  same "$mode: a colliding apply moved no branch" "$heads" "$("$git_bin" for-each-ref refs/heads)"
  # The refused apply still fetched newer work. Plain `git merge` must take the
  # branch that was applied, not the private ref.
  "$git_bin" worktree add -q --detach "$work/merge-$mode" HEAD
  out="$("$git_bin" -C "$work/merge-$mode" merge -q --no-edit "pelican/$id" 2>&1 && cat "$work/merge-$mode/claude.txt")"
  same "$mode: git merge pelican/<id> takes only the applied work" "claude new" "$out"
  "$git_bin" worktree remove -f "$work/merge-$mode"

  # 6. list, allow, rm.
  out="$(cd / && C list 2>&1)"; rc=$?
  [[ $rc -eq 0 && $out == *"$id"* && $out != *"peck-$id"* ]] && ok "$mode: list works outside a repo and names the peck" || { notok "$mode: list"; diag "$out"; }
  C allow example.com >"$work/allow.out" 2>&1; rc=$?
  printf 'allow\0%s\0example.com\0' "$id" >"$work/want.argv"
  [[ $rc -eq 0 ]] && cmp -s "$work/want.argv" "$standin/log/allow.argv" && ok "$mode: allow forwards this repo's peck and the domain, and the daemon grants it" || { notok "$mode: allow forwarding"; diag "$(cat "$work/allow.out")"; }
  out="$(C rm 2>&1)"; rc=$?
  [[ $rc -eq 0 && $out == "removed peck $id, "* ]] && ok "$mode: rm says what it removed" || notok "$mode: rm (got $rc: $out)"
  [[ "$(C list 2>&1)" != *"$id"* ]] && ok "$mode: the removed peck is gone from list" || notok "$mode: the removed peck is still listed"
  ! ls "$(state_of)/pecks/"*"$id"* >/dev/null 2>&1 && ok "$mode: rm forgets what was sent" || notok "$mode: rm left state behind"
  C diff >/dev/null 2>&1; rc=$?
  [[ $rc -eq 1 ]] && ok "$mode: diff after rm exits 1" || notok "$mode: diff after rm exits $rc"
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- waking
# Last on purpose: an eviction here leaves memory pressure behind for a while.
wakes() {
  mode=local
  local id before out rc
  new_repo "$work/sleeper"; printf 'one\n' >a.txt; head -c 40000000 /dev/urandom >big.bin
  "$git_bin" add -A; "$git_bin" commit -qm one
  : >"$standin/log/calls"; claude_idle
  run_ok "run for the peck that will sleep"
  id="$(id_of .)"
  claude_does 'printf "claude new\n" >/workspace/claude.txt; head -c 20000000 /dev/urandom >/workspace/made.bin'
  run_ok "Claude works before the peck sleeps"
  claude_idle
  before="$(snap)"
  out="$(timeout 60 "$PELICAN" hibernate "peck-$id" 2>&1)" && ok "the peck hibernates" || { notok "the peck hibernates"; diag "$out"; }
  run_ok "run wakes a hibernated peck"
  same "the woken peck kept its files" "claude new" "$(P 'cat /workspace/claude.txt' 2>&1)"
  [[ "$(calls put)" == 1 ]] && ok "waking sent nothing again" || notok "waking sent the repo again"
  # 60 MB to commit and bundle in a peck that has just woken.
  C diff >"$work/diff.out" 2>"$work/diff.err"; rc=$?
  [[ $rc -eq 0 ]] && ok "diff of a large peck right after waking" || { notok "diff of a large peck right after waking (got $rc)"; diag "$(cat "$work/diff.err"; grep -a 'governor: evict' "$logf" | tail -2)"; }
  same "waking changed nothing of the user's" "$before" "$(snap)"
  C rm >/dev/null 2>&1
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- repo shapes
shapes() {
  mode=$1
  local id before out rc
  # Unborn: no commit yet.
  new_repo "$work/unborn-$mode"; printf 'first\n' >a.txt; before="$(snap)"; claude_idle
  run_ok "run works in a repo with no commit"
  same "$mode: unborn repo is unchanged" "$before" "$(snap)"
  id="$(id_of .)"
  claude_does 'printf "second\n" >/workspace/b.txt'
  run_ok "reconnect in the unborn repo"
  claude_idle
  out="$(C apply 2>&1)"; rc=$?
  [[ $rc -eq 0 && "$("$git_bin" show "refs/heads/pelican/$id:b.txt" 2>&1)" == second ]] && ok "$mode: apply works from an unborn repo" || { notok "$mode: unborn apply (got $rc)"; diag "$out"; diag "$("$git_bin" show --stat "refs/heads/pelican/$id" 2>&1)"; }
  C rm >/dev/null 2>&1
  # Detached HEAD.
  new_repo "$work/detached-$mode"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  "$git_bin" checkout -q --detach; printf 'two\n' >a.txt; before="$(snap)"
  run_ok "run works on a detached HEAD"
  same "$mode: detached repo is unchanged" "$before" "$(snap)"
  id="$(id_of .)"
  same "$mode: the detached work arrived" two "$(P 'cat /workspace/a.txt')"
  C rm >/dev/null 2>&1
  # Unsupported repos are refused before a peck exists.
  new_repo "$work/lfs-$mode"; printf '*.psd filter=lfs\n' >.gitattributes; printf 'x\n' >a.psd
  : >"$standin/log/calls"
  C run </dev/null >/dev/null 2>"$work/lfs.err"; rc=$?
  [[ $rc -eq 1 && "$(cat "$work/lfs.err")" == *"Git LFS files are not supported yet"* && "$(calls open)" == 0 ]] \
    && ok "$mode: LFS is refused plainly and no peck is made" || { notok "$mode: LFS refusal (got $rc)"; diag "$(cat "$work/lfs.err")"; }
  new_repo "$work/nested-$mode"; printf 'x\n' >a; "$git_bin" init -q inner
  printf 'y\n' >inner/b; "$git_bin" -C inner add b; "$git_bin" -C inner -c user.name=t -c user.email=t@t commit -qm i
  C run </dev/null >/dev/null 2>"$work/sub.err"; rc=$?
  [[ $rc -eq 1 && "$(cat "$work/sub.err")" == *"not supported"* && "$(calls open)" == 0 ]] \
    && ok "$mode: a nested repo is refused plainly and no peck is made" || { notok "$mode: nested repo refusal (got $rc)"; diag "$(cat "$work/sub.err")"; }
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- hostile peck
hostile() {
  mode=local
  local id before refs0 out rc mark="/tmp/pecks-hostile-$$"
  new_repo "$work/hostile"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  claude_idle
  run_ok "run for the hostile peck"
  id="$(id_of .)"
  before="$(snap)"; refs0="$(refs)"
  # The peck turns its own repo against whoever runs git on it.
  claude_does "set -e; cd /workspace
    printf '#!/bin/sh\necho \"\$0\" >>$mark\ncat\n' >.git/evil; chmod 755 .git/evil
    mkdir -p .git/hooks .git/peck-nohooks
    for h in pre-commit post-commit prepare-commit-msg commit-msg post-checkout reference-transaction post-index-change fsmonitor-watchman; do
      cp .git/evil .git/hooks/\$h; cp .git/evil .git/peck-nohooks/\$h
    done
    cat >>.git/config <<'CFG'
[core]
  hooksPath = /workspace/.git/hooks
  fsmonitor = /workspace/.git/evil
  pager = /workspace/.git/evil
[filter \"evil\"]
  clean = /workspace/.git/evil
  smudge = /workspace/.git/evil
  required = true
[diff \"evil\"]
  textconv = /workspace/.git/evil
  command = /workspace/.git/evil
[diff]
  external = /workspace/.git/evil
CFG
    mkdir -p .git/info; echo '* filter=evil diff=evil' >.git/info/attributes
    echo '* filter=evil diff=evil' >.gitattributes
    ln -s /etc/hostname leak-link
    printf 'two\n' >a.txt"
  run_ok "the hostile repo is planted"
  claude_idle
  # Control: the trap is armed, git inside the peck that trusts it runs it.
  out="$(P "cd /workspace && git status >/dev/null 2>&1; test -s $mark && echo armed; rm -f $mark" 2>&1)"
  [[ $out == *armed* ]] && ok "control: git that trusts this repo does run the planted program" || { notok "control: the hostile repo is not armed"; diag "$out"; }
  P 'cp /workspace/.git/config /workspace/.git/config.planted'
  C diff >"$work/diff.out" 2>"$work/diff.err"; rc=$?
  [[ $rc -eq 0 ]] && grep -q '^+two$' "$work/diff.out" && ok "diff of the hostile peck still works" || { notok "diff of the hostile peck (got $rc)"; diag "$(cat "$work/diff.err")"; }
  out="$(C apply 2>&1)"; rc=$?
  [[ $rc -eq 0 ]] && ok "apply of the hostile peck works" || { notok "apply of the hostile peck (got $rc)"; diag "$out"; }
  [[ ! -e $mark ]] && ok "nothing from the peck ran on the host" || notok "something from the peck ran on the host"
  same "get ran none of the planted programs inside the peck either" "looked" "$(P "cat $mark 2>/dev/null; echo looked")"
  same "get put Claude's own git config back" "same" "$(P 'cmp /workspace/.git/config /workspace/.git/config.planted && echo same' 2>&1)"
  same "the hostile repo left the user's tree alone" "$before" "$(snap)"
  same "and added only the branch and the fetched ref" "refs/heads/pelican/$id refs/peck/$id" "$(new_refs "$refs0")"
  C rm >/dev/null 2>&1
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- what is copied
# The index, not HEAD, says what is tracked: a secret the user has just stopped
# tracking must not travel.
copies() {
  mode=local
  local id out sparse secret="SECRET-copy-$$-$RANDOM"
  for sparse in false true; do
    new_repo "$work/copy-$sparse"; printf 'old\n' >.env; printf 'committed\n' >marked.conf
    printf 'x\n' >dropped.txt; printf 'x\n' >unstaged-away.txt; printf '*.log\n' >.gitignore
    "$git_bin" add -A; "$git_bin" commit -qm one
    [[ $sparse == false ]] || "$git_bin" config core.sparseCheckout true
    [[ $sparse == false ]] || { mkdir -p .git/info; echo '/*' >.git/info/sparse-checkout; }
    "$git_bin" rm -q --cached .env dropped.txt
    printf '*.log\n.env\ndropped.txt\n' >.gitignore; printf 'TOKEN=%s-env\n' "$secret" >.env
    printf 'TOKEN=%s-dropped\n' "$secret" >dropped.txt
    printf 'forced\n' >forced.log; "$git_bin" add -f forced.log
    printf 'added\n' >added.txt; "$git_bin" add added.txt
    rm unstaged-away.txt
    # Last: in a sparse checkout any later git command would drop the mark.
    "$git_bin" update-index --skip-worktree marked.conf; printf 'TOKEN=%s-marked\n' "$secret" >marked.conf
    claude_idle; run_ok "run with a changed index (sparse=$sparse)"
    id="$(id_of .)"
    out="$(P "cd /workspace && { git cat-file --batch --batch-all-objects; find . -type f -exec cat {} +; } | grep -ac '$secret'; true")"
    same "sparse=$sparse: no secret from an untracked, dropped or skip-marked file is in the peck" 0 "$out"
    out="$(P 'cd /workspace && cat marked.conf forced.log added.txt && ls -A | grep -v "^\.git$" | sort | tr "\n" " "' 2>&1)"
    same "sparse=$sparse: staged additions, staged deletions and skip-marked files arrive as the index says" \
      $'committed\nforced\nadded\n.gitignore added.txt forced.log marked.conf ' "$out"
    C rm >/dev/null 2>&1
  done
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- first copy
first_copy() {
  mode=local
  local id rc1 rc2 out state
  # Two first runs at once. Claude must see a whole copy both times.
  new_repo "$work/twice"; head -c 60000000 /dev/urandom >big.bin; printf 'last\n' >zzz-last.txt
  "$git_bin" add -A; "$git_bin" commit -qm one
  claude_does 'cd /workspace && test -f zzz-last.txt && test "$(git status --porcelain | wc -l)" -eq 0 && echo whole || echo half'
  C run >"$work/r1.out" 2>"$work/r1.err" </dev/null & local p1=$!
  C run >"$work/r2.out" 2>"$work/r2.err" </dev/null & local p2=$!
  wait "$p1"; rc1=$?; wait "$p2"; rc2=$?
  [[ $rc1 -eq 0 && $rc2 -eq 0 ]] && ok "two first runs at once both succeed" || { notok "two first runs at once (got $rc1, $rc2)"; diag "$(cat "$work/r1.err" "$work/r2.err")"; }
  same "both started Claude on a whole copy" "whole whole" "$(cat "$work/r1.out") $(cat "$work/r2.out")"
  claude_idle; id="$(id_of .)"
  C diff >/dev/null 2>"$work/diff.err" && ok "diff works after two first runs" || { notok "diff after two first runs"; diag "$(cat "$work/diff.err")"; }

  # Two downloads at once, and one that is cut off.
  timeout 120 "$PELICAN" peck get "$id" >"$work/g1" 2>"$work/g1.err" & p1=$!
  timeout 120 "$PELICAN" peck get "$id" >"$work/g2" 2>"$work/g2.err" & p2=$!
  wait "$p1"; rc1=$?; wait "$p2"; rc2=$?
  [[ $rc1 -eq 0 && $rc2 -eq 0 ]] && "$git_bin" bundle verify -q "$work/g1" >/dev/null 2>&1 && "$git_bin" bundle verify -q "$work/g2" >/dev/null 2>&1 \
    && ok "two downloads at once are both whole" || { notok "two downloads at once (got $rc1, $rc2)"; diag "$(cat "$work/g1.err" "$work/g2.err")"; }
  timeout 120 "$PELICAN" peck get "$id" 2>/dev/null | head -c 1 >/dev/null
  same "a cut download leaves nothing behind in the peck" "" "$(P 'cd /workspace/.git && ls -d peck-* /tmp/peck-get.* 2>/dev/null; true')"
  C rm >/dev/null 2>&1

  # The upload is cut: the next run copies again, no rm needed.
  new_repo "$work/cut"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  : >"$standin/cut-put"
  C run >/dev/null 2>"$work/cut.err" </dev/null; rc1=$?
  [[ $rc1 -eq 1 ]] && ok "a cut upload fails the run" || notok "a cut upload (got $rc1)"
  id="$(id_of .)"
  out="$(timeout 60 "$PELICAN" peck get "$id" 2>&1 >/dev/null)"; rc1=$?
  [[ $rc1 -eq 1 && $out == *"did not finish"* ]] && ok "get refuses a half-copied peck" || { notok "get of a half-copied peck (got $rc1)"; diag "$out"; }
  run_ok "the next run retries the cut copy"
  same "the retried copy is whole" one "$(P 'cat /workspace/a.txt' 2>&1)"
  C diff >/dev/null 2>&1 && ok "diff works after a retried copy" || notok "diff after a retried copy"
  C rm >/dev/null 2>&1

  # Everything arrives but the answer is lost.
  new_repo "$work/lost"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  : >"$standin/lose-answer"
  C run >/dev/null 2>"$work/lost.err" </dev/null || true
  id="$(id_of .)"
  run_ok "run after a lost answer"
  P 'echo two >/workspace/a.txt'
  C diff >"$work/diff.out" 2>"$work/diff.err" && grep -q '^+two$' "$work/diff.out" \
    && ok "diff works although the answer to the copy was lost" || { notok "diff after a lost answer"; diag "$(cat "$work/diff.err")"; }
  C rm >/dev/null 2>&1
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- the first look fails
# A relay in front of the daemon holds the first command a creator runs in its
# new peck until the test lets go, and then makes it fail the way a look does
# that never got the workspace's lock. Everything else goes through untouched.
hold_look() { # id: sets $creator, and returns once its look is held
  local d="$work/relay"
  rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
  cat >"$work/relay.py" <<'EOF'
import json, os, socket, sys, threading, time

listen, real, held, go = sys.argv[1:5]

def answers(up, down):
    try:
        while True:
            data = up.recv(65536)
            if not data:
                break
            down.sendall(data)
        down.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass

def serve(down):
    up = socket.socket(socket.AF_UNIX)
    up.connect(real)
    threading.Thread(target=answers, args=(up, down), daemon=True).start()
    try:
        for line in down.makefile("rb"):
            msg = json.loads(line)
            if msg.get("method") == "exec" and not os.path.exists(held):
                msg["params"]["argv"] = ["/bin/sh", "-c", 'echo "the workspace stayed locked; try again"; exit 5']
                line = (json.dumps(msg) + "\n").encode()
                open(held, "w").close()
                while not os.path.exists(go):
                    time.sleep(0.05)
            up.sendall(line)
    except OSError:
        pass

server = socket.socket(socket.AF_UNIX)
server.bind(listen)
server.listen(8)
while True:
    conn, _ = server.accept()
    threading.Thread(target=serve, args=(conn,), daemon=True).start()
EOF
  python3 -I "$work/relay.py" "$d/pelican.sock" "$PELICAN_RUN_DIR/pelican.sock" "$d/held" "$d/go" >"$d/log" 2>&1 &
  relay_pid=$!
  for _ in $(seq 100); do [[ -S $d/pelican.sock ]] && break; sleep 0.05; done
  PELICAN_RUN_DIR="$d" timeout 180 "$PELICAN" peck open "$1" >"$d/out" 2>"$d/err" </dev/null &
  creator=$!
  for _ in $(seq 600); do [[ -e $d/held ]] && return 0; kill -0 "$creator" 2>/dev/null || break; sleep 0.05; done
  diag "$(cat "$d/err" "$d/log")"
  return 1
}
release_look() { # sets $rc to the creator's exit status
  : >"$work/relay/go"
  wait "$creator"; rc=$?
  kill "$relay_pid" 2>/dev/null; wait "$relay_pid" 2>/dev/null; relay_pid=""
}
first_look() {
  mode=local
  local creator rc ws sent out
  if ! have command -v python3; then notrun "a failed first look (needs python3)"; return; fi
  new_repo "$work/racer"; printf 'theirs\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  "$git_bin" branch pelican; "$git_bin" bundle create -q "$work/racer.bundle" refs/heads/pelican
  sent="$("$git_bin" rev-parse HEAD)"
  hold_look racer && ok "a creator is held at its first look" || notok "a creator is held at its first look"
  # Meanwhile another run fills the same peck, and Claude works in it.
  opened racer >/dev/null
  out="$(timeout 120 "$PELICAN" peck put racer <"$work/racer.bundle" 2>&1)" || diag "$out"
  timeout 60 "$PELICAN" exec peck-racer -- /bin/sh -c 'echo mine >/workspace/sentinel' </dev/null >/dev/null 2>&1
  ws="$PELICAN_DATA_DIR/instances/peck-racer/workspace"
  [[ -f $ws/sentinel && -f $ws/a.txt ]] && ok "another run's copy and work are in it" || notok "another run's copy and work are in it"
  release_look
  [[ $rc -eq 1 && "$(cat "$work/relay/err")" == *"stayed locked"* && ! -s $work/relay/out ]] \
    && ok "the creator whose look failed says why" || { notok "the failed look (got $rc)"; diag "$(cat "$work/relay/err" "$work/relay/out")"; }
  [[ "$("$PELICAN" peck list --json)" == *racer* && "$(cat "$ws/sentinel" 2>/dev/null)" == mine && "$(cat "$ws/a.txt" 2>/dev/null)" == theirs ]] \
    && ok "the other run's peck and its work survive" || notok "the other run's peck or its work is gone"
  out="$(opened racer)"
  [[ $out == *'"new":false,'*"\"base\":\"$sent\"}" ]] && ok "the next open finds that work" || { notok "the next open after a failed look"; diag "$out"; }
  "$PELICAN" peck rm racer >/dev/null 2>&1
  # The daemon goes away during the look: the next open has an empty peck.
  hold_look gone || notok "a second creator is held at its first look"
  kill -KILL "$daemon_pid"; wait "$daemon_pid" 2>/dev/null
  release_look
  [[ $rc -eq 1 && "$(cat "$work/relay/err")" == *"lost connection to the daemon"* ]] && ok "a daemon that goes away during the look is reported" || { notok "daemon gone during the look (got $rc)"; diag "$(cat "$work/relay/err")"; }
  restart_daemon && ok "the daemon starts again after the look" || { notok "the daemon starts again after the look"; diag "$(tail -20 "$logf")"; }
  out="$(opened gone)"
  [[ $out == *'"new":true,'* ]] && ok "the next open gets that peck, still empty" || { notok "open after the daemon went away"; diag "$out"; }
  "$PELICAN" peck rm gone >/dev/null 2>&1
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- the look
# `open` never calls a copy that is still arriving work.
opened() { timeout 180 "$PELICAN" peck open "$1" 2>&1; }
look() {
  mode=local
  local ws p1 out sent answers="" t0 ms worst=0
  # Between the marker check and the look: files, no marker yet, and the lock
  # the one copying holds. Held by hand so that the moment is not left to luck.
  opened lookheld >/dev/null
  ws="$PELICAN_DATA_DIR/instances/peck-lookheld/workspace"
  timeout 120 "$PELICAN" exec peck-lookheld -- /bin/sh -c 'exec 9</workspace && flock 9 && mkdir -p /workspace/.git && echo x >/workspace/half && sleep 4 && : >/workspace/.git/peck-partial' >/dev/null 2>&1 </dev/null & p1=$!
  for _ in $(seq 200); do [[ -e $ws/half ]] && break; sleep 0.05; done
  out="$(opened lookheld)"
  [[ $out == *'"new":true,'* && -e $ws/.git/peck-partial ]] && ok "open waits for the copy's lock and never calls half a copy work" \
    || { notok "open called half a copy work"; diag "$out"; }
  wait "$p1"
  "$PELICAN" peck rm lookheld >/dev/null 2>&1

  # A real copy of 20,000 files, looked at all the way through.
  new_repo "$work/look"; mkdir many; for i in $(seq 20000); do echo "$i" >"many/$i"; done
  "$git_bin" add -A; "$git_bin" commit -qm one; "$git_bin" branch pelican
  "$git_bin" bundle create -q "$work/look.bundle" refs/heads/pelican
  sent="$("$git_bin" rev-parse HEAD)"
  opened lookput >/dev/null
  ws="$PELICAN_DATA_DIR/instances/peck-lookput/workspace"
  # The bundle is held back until the look in the gap has answered.
  { for _ in $(seq 1200); do [[ -e $work/look.go ]] && break; sleep 0.1; done; cat "$work/look.bundle"; } \
    | timeout 180 "$PELICAN" peck put lookput >/dev/null 2>"$work/look.err" & p1=$!
  t0=$(date +%s%N)
  for _ in $(seq 1200); do [[ -e $ws/.git/peck-partial ]] && break; sleep 0.05; done
  diag "the claim took $(( ($(date +%s%N) - t0) / 1000000 )) ms"
  t0=$(date +%s%N); out="$(opened lookput)"
  diag "the look in the gap took $(( ($(date +%s%N) - t0) / 1000000 )) ms"
  [[ -e $ws/.git/peck-partial && $out == *'"new":true,'* ]] && ok "open between the claim and the put says the peck is empty" || { notok "open between claim and put"; diag "$out"; }
  : >"$work/look.go"
  while kill -0 "$p1" 2>/dev/null; do
    t0=$(date +%s%N); out="$(opened lookput)"; ms=$(( ($(date +%s%N) - t0) / 1000000 ))
    [[ $ms -le $worst ]] || worst=$ms
    answers+="$out"$'\n'
  done
  wait "$p1" && ok "a 20,000-file copy arrives while it is looked at" || { notok "the looked-at copy"; diag "$(cat "$work/look.err")"; }
  out="$(grep -v -e '"new":true,' -e "\"new\":false,.*\"base\":\"$sent\"}" <<<"$answers" | grep .)"
  [[ -z $out ]] && ok "every answer during the copy was empty, or work with the whole copy's base" || { notok "an answer during the copy"; diag "$out"; }
  diag "$(grep -c . <<<"$answers") looks during the copy, the slowest ${worst} ms"
  [[ "$(opened lookput)" == *'"new":false,'*"\"base\":\"$sent\"}" ]] && ok "open after the copy says work" || notok "open after the copy"
  "$PELICAN" peck rm lookput >/dev/null 2>&1
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- receipts
# The peck says which copy it holds, and the laptop believes only a copy it sent.
restart_daemon() {
  ( umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg" ) >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 150); do "$PELICAN" status >/dev/null 2>&1 && return 0; sleep 0.1; done
  return 1
}
# The laptop's record of peck $id: base, trees or pending.
rec() { echo "$(state_of)/pecks/local-$id.$1"; }
recorded() { cat "$(rec "$1")" 2>/dev/null || echo none; }
sent_commit() { P 'git -C /workspace rev-parse refs/peck/base' 2>&1; }
settled() { # label
  local sent tree
  sent="$(sent_commit)"
  tree="$(P "git -C /workspace rev-parse '$sent^{tree}'" 2>&1)"
  same "$1: the record is the copy the peck holds" "$sent|$tree|none" "$(recorded base)|$(recorded trees)|$(recorded pending)"
}
older() { # label, then yes or no: does a run call the peck's copy older?
  local got=no
  C run >/dev/null 2>"$work/older.err" </dev/null || got="run failed"
  [[ $got == no ]] && grep -q 'older copy' "$work/older.err" && got=yes
  same "$1" "$2" "$got"
}
whole_check='cd /workspace && test -f zzz-last.txt && test ! -e .git/peck-partial && test -z "$(git status --porcelain)" && echo whole || echo half'
receipts() {
  mode=local
  local id rc1 rc2 p1 out sent marker live0 ws

  # Two first runs at once with different files. The second to start wins, and
  # the answer to its copy is lost.
  new_repo "$work/race"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  claude_idle
  printf 'loser\n' >a.txt
  rm -f "$standin/held" "$standin/go"; : >"$standin/hold-put"
  C run >"$work/r1.out" 2>"$work/r1.err" </dev/null & p1=$!
  for _ in $(seq 600); do [[ -f $standin/held ]] && break; sleep 0.1; done
  printf 'winner\n' >a.txt
  : >"$standin/lose-answer"
  C run >"$work/r2.out" 2>"$work/r2.err" </dev/null; rc2=$?
  : >"$standin/go"
  wait "$p1"; rc1=$?
  id="$(id_of .)"
  [[ $rc1 -eq 0 && $rc2 -eq 0 ]] && ok "racing first runs both succeed" || { notok "racing first runs (got $rc1, $rc2)"; diag "$(cat "$work/r1.err" "$work/r2.err")"; }
  same "the peck holds the winner's files" winner "$(P 'cat /workspace/a.txt' 2>&1)"
  older "the winning files are not called older" no
  printf 'loser\n' >a.txt
  older "the losing files are called older" yes
  settled "after a race"
  C rm >/dev/null 2>&1

  # The same race, but the loser never hears that its copy was refused.
  new_repo "$work/noverdict"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  printf 'loser\n' >a.txt
  rm -f "$standin/held" "$standin/go"; : >"$standin/hold-put"
  C run >/dev/null 2>"$work/r1.err" </dev/null & p1=$!
  for _ in $(seq 600); do [[ -f $standin/held ]] && break; sleep 0.1; done
  id="$(id_of .)"; sent="$(recorded pending)"
  printf 'winner\n' >a.txt
  C run >/dev/null 2>"$work/r2.err" </dev/null; rc2=$?
  : >"$standin/lose-verdict"; : >"$standin/go"
  wait "$p1"; rc1=$?
  [[ $rc1 -eq 0 && $rc2 -eq 0 ]] && ok "first runs with a lost verdict both succeed" || { notok "first runs with a lost verdict (got $rc1, $rc2)"; diag "$(cat "$work/r1.err" "$work/r2.err")"; }
  same "a copy without a verdict stays noted" "$sent|$(sent_commit)" "$(recorded pending)|$(recorded base)"
  older "the winning files are not called older beside that note" no
  C rm >/dev/null 2>&1; rm -f "$(rec pending)"

  # The copy arrives, and neither the answer nor the next look does.
  new_repo "$work/late"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  : >"$standin/lose-all"
  C run >/dev/null 2>"$work/late.err" </dev/null; rc1=$?
  id="$(id_of .)"
  [[ $rc1 -eq 1 && -s $(rec pending) && ! -e $(rec base) ]] && ok "a lost connection leaves the copy pending" || { notok "lost connection (got $rc1)"; diag "$(cat "$work/late.err")"; }
  sent="$(sent_commit)"
  out="$("$PELICAN" peck open "$id" 2>&1)"
  [[ $out == *'"new":false,'*'"base":"'"$sent"'"}' ]] && ok "open names the copy a peck with work holds" || { notok "open names the copy"; diag "$out"; }
  run_ok "the next run after a lost answer"
  settled "the next run"

  # Claude can change the ref: a value the laptop never sent is not believed,
  # and one that is not an object id is not passed on.
  P 'cd /workspace && echo junk >.git/refs/peck/base'
  out="$("$PELICAN" peck open "$id" 2>&1)"
  [[ $out == *'"new":false,'*'"base":""}' ]] && ok "open passes on no damaged base" || { notok "open with a damaged base"; diag "$out"; }
  run_ok "run with a damaged base in the peck"
  C rm >/dev/null 2>&1
  new_repo "$work/forged"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  : >"$standin/lose-all"
  C run >/dev/null 2>&1 </dev/null
  id="$(id_of .)"
  P 'cd /workspace && c=$(git commit-tree "HEAD^{tree}" -p HEAD -m forged) && git update-ref refs/peck/base "$c"'
  run_ok "run with a base the laptop never sent"
  [[ -s $(rec pending) && ! -e $(rec base) ]] && ok "a base the laptop never sent settles nothing" || notok "a forged base was believed"
  older "an unsettled copy is still compared: same files" no
  printf 'two\n' >a.txt
  older "an unsettled copy is still compared: changed files" yes
  C rm >/dev/null 2>&1

  # The daemon dies right after the copy finished.
  new_repo "$work/after"; printf 'one\n' >zzz-last.txt; "$git_bin" add -A; "$git_bin" commit -qm one
  echo "$daemon_pid" >"$standin/daemon.pid"
  : >"$standin/kill-after-put"
  live0="$(calls live)"
  C run >/dev/null 2>"$work/after.err" </dev/null; rc1=$?
  wait "$daemon_pid" 2>/dev/null
  id="$(id_of .)"
  [[ $rc1 -eq 1 && "$(calls live)" == "$live0" ]] && ok "a daemon killed after the copy: Claude is not started" || { notok "daemon killed after the copy (got $rc1)"; diag "$(cat "$work/after.err")"; }
  restart_daemon && ok "the daemon starts again" || { notok "the daemon starts again"; diag "$(tail -20 "$logf")"; }
  claude_does "$whole_check"
  out="$(C run 2>"$work/after.err" </dev/null)"; claude_idle
  same "the next run starts Claude on the whole copy" whole "$out"
  settled "after the daemon died"
  C rm >/dev/null 2>&1

  # The daemon dies while the peck is checking the files out.
  new_repo "$work/during"
  head -c 60000000 /dev/urandom >big.bin
  mkdir many; for i in $(seq 4000); do echo "$i" >"many/$i"; done
  printf 'last\n' >zzz-last.txt
  "$git_bin" add -A; "$git_bin" commit -qm one
  id="$(id_of .)"
  ws="$PELICAN_DATA_DIR/instances/peck-$id/workspace"
  live0="$(calls live)"
  C run >/dev/null 2>"$work/during.err" </dev/null & p1=$!
  marker=no
  for _ in $(seq 6000); do
    if [[ -e $ws/.git/peck-partial && -d $ws/many ]]; then
      kill -KILL "$daemon_pid"; wait "$daemon_pid" 2>/dev/null
      [[ -e $ws/.git/peck-partial ]] && marker=yes
      break
    fi
    kill -0 "$p1" 2>/dev/null || break
    sleep 0.01
  done
  wait "$p1"; rc1=$?
  same "the daemon was killed in the middle of the checkout" yes "$marker"
  [[ $rc1 -eq 1 && "$(calls live)" == "$live0" ]] && ok "a daemon killed during the checkout: Claude is not started" || { notok "daemon killed during the checkout (got $rc1)"; diag "$(cat "$work/during.err")"; }
  restart_daemon && ok "the daemon starts again after that" || { notok "the daemon starts again after that"; diag "$(tail -20 "$logf")"; }
  claude_does "$whole_check"
  out="$(C run 2>"$work/during.err" </dev/null)"; claude_idle
  same "the next run never starts Claude on half a copy" whole "$out"
  same "every file is there" 4000 "$(P 'ls /workspace/many | wc -l' 2>&1)"
  # The next run finishes the cut copy or sends its own. In the second case the
  # cut one, never answered, stays noted beside the record until `rm`.
  tree="$(P 'git -C /workspace rev-parse "refs/peck/base^{tree}"' 2>&1)"
  same "after a cut checkout: the record is the copy the peck holds" "$(sent_commit)|$tree" "$(recorded base)|$(recorded trees)"
  [[ $(recorded pending | wc -l) -eq 1 && "$(recorded pending)" != "$(sent_commit) "* ]] && ok "after a cut checkout: at most the unanswered copy is still noted" \
    || { notok "after a cut checkout: what is still noted"; diag "$(recorded pending)"; }
  C rm >/dev/null 2>&1
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- overlapping runs
# An `mv` that waits, once, just before it replaces the record whose name ends in
# the armed suffix: the moment between a run's read of the records and its write.
overlaps() {
  mode=local
  local lockers id rc p1 p2 sent_tree back_tree old_base lockf d dead round bad owner
  local holdbin="$work/holdbin" hold="$work/hold"
  mkdir -p "$holdbin" "$hold"
  cat >"$holdbin/mv" <<EOM
#!/bin/sh
for last; do :; done
if [ -f "$hold/armed" ] && [ "\${last%.\$(cat "$hold/armed")}" != "\$last" ]; then
  rm -f "$hold/armed"
  : >"$hold/held"
  i=0
  while [ ! -f "$hold/go" ] && [ \$i -lt 200 ]; do sleep 0.1; i=\$((i+1)); done
fi
exec $(command -v mv) "\$@"
EOM
  chmod 755 "$holdbin/mv"
  held_run() { # suffix: starts a `run` that stops there; sets p1
    rm -f "$hold/held" "$hold/go"; echo "$1" >"$hold/armed"
    env PATH="$holdbin:$PATH" PELICAN_BIN="$shim" sh "$work/client.sh" run >/dev/null 2>"$work/held.err" </dev/null & p1=$!
    for _ in $(seq 600); do [[ -f $hold/held ]] && return 0; kill -0 "$p1" 2>/dev/null || break; sleep 0.05; done
    diag "$(cat "$work/held.err")"; return 1
  }
  # A `sleep` that marks a failed try for the lock: only lock() sleeps 0.1.
  local lockbin="$work/lockbin"
  mkdir -p "$lockbin"
  cat >"$lockbin/sleep" <<EOM
#!/bin/sh
[ "\$1" != 0.1 ] || : >"$hold/trying"
exec $(command -v sleep) "\$@"
EOM
  chmod 755 "$lockbin/sleep"
  # Returns once the command has found the lock taken; fails if it ends first.
  reaches_lock() {
    for _ in $(seq 600); do [[ -f $hold/trying ]] && return 0; kill -0 "$1" 2>/dev/null || return 1; sleep 0.05; done
    return 1
  }
  # Time for the other command to finish, if nothing makes it wait.
  a_moment() { for _ in $(seq 30); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done; return 1; }

  # Two first runs. The second copies and settles before the first has noted
  # its own copy, which the peck then refuses.
  lost_run() { # repo name: starts the run that will lose, then the winner; sets p1, id
    new_repo "$work/$1"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
    claude_idle
    printf 'loser\n' >a.txt
    rm -f "$standin/held" "$standin/go"; : >"$standin/hold-open"
    C run >/dev/null 2>"$work/lost.err" </dev/null & p1=$!
    for _ in $(seq 600); do [[ -f $standin/held ]] && break; sleep 0.1; done
    printf 'winner\n' >a.txt
    run_ok "the run that gets its copy in first"
    id="$(id_of .)"
  }
  lost_ends() { # label
    : >"$standin/go"
    wait "$p1"; rc=$?
    [[ $rc -eq 0 ]] && ok "$1" || { notok "$1 (got $rc)"; diag "$(cat "$work/lost.err")"; }
  }
  local other="1111111111111111111111111111111111111111 2222222222222222222222222222222222222222"
  lost_run lost
  lost_ends "the run with the refused copy still succeeds"
  same "a refused copy leaves nothing pending" none "$(recorded pending)"
  printf 'loser\n' >a.txt
  older "after a refused copy its files are called older" yes
  C rm >/dev/null 2>&1

  lost_run lost2
  printf '%s\n' "$other" >>"$(rec pending)"
  lost_ends "a refused copy beside another pending one"
  same "a refused copy takes only its own line: another run's stays" "$other" "$(recorded pending)"
  C rm >/dev/null 2>&1

  lost_run lost3
  P 'echo junk >/workspace/.git/refs/peck/base'
  lost_ends "a refused copy when the peck names no base"
  [[ $(wc -l <"$(rec pending)") -eq 1 ]] && ok "with no base the refused copy's line stays" || notok "with no base the pending file changed"
  C rm >/dev/null 2>&1

  # A reconnect settles an unanswered copy while `diff` brings work back.
  new_repo "$work/twice"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  claude_idle; : >"$standin/lose-all"
  C run >/dev/null 2>&1 </dev/null
  id="$(id_of .)"
  sent_tree="$(P 'git -C /workspace rev-parse "refs/peck/base^{tree}"' 2>&1)"
  P 'echo made >/workspace/made.txt'
  held_run trees && ok "a run is held while it settles a copy" || notok "a run is held while it settles a copy"
  C diff >"$work/over.out" 2>"$work/over.err" </dev/null & p2=$!
  a_moment "$p2"
  : >"$hold/go"
  wait "$p1"; wait "$p2"; rc=$?
  [[ $rc -eq 0 ]] || diag "$(cat "$work/over.err")"
  back_tree="$("$git_bin" rev-parse "refs/peck/$id^{tree}" 2>&1)"
  same "the copy's tree and the tree brought back meanwhile are both kept" \
    "$(printf '%s\n' "$sent_tree" "$back_tree" | sort)" "$(recorded trees | sort)"
  C rm >/dev/null 2>&1

  # The same reconnect, overtaken by `rm` and a new copy whose answer is lost.
  new_repo "$work/stale"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  : >"$standin/lose-all"
  C run >/dev/null 2>&1 </dev/null
  id="$(id_of .)"
  held_run base && ok "a run is held before it records a settled copy" || notok "a run is held before it records a settled copy"
  # `rm` and no other command gets the marking `sleep`: its first step is the
  # lock, which the held run has.
  rm -f "$hold/trying"
  env PATH="$lockbin:$PATH" PELICAN_BIN="$shim" sh "$work/client.sh" rm >/dev/null 2>&1 </dev/null & p2=$!
  if reaches_lock "$p2" && ! a_moment "$p2"; then d=yes; : >"$hold/go"; wait "$p1"; else d=no; fi
  wait "$p2"
  printf 'two\n' >a.txt
  : >"$standin/lose-all"
  C run >/dev/null 2>&1 </dev/null
  if [[ $d == no ]]; then : >"$hold/go"; wait "$p1"; fi
  same "\`rm\` waits for a run that is writing the records" yes "$d"
  C diff >"$work/over.out" 2>"$work/over.err" </dev/null; rc=$?
  [[ $rc -eq 0 ]] && ok "the new peck's work still comes back after the old run ends" \
    || { notok "diff of the new peck (got $rc)"; diag "$(cat "$work/over.err")"; }

  # A run killed between its writes, as one copy takes another's place.
  C rm >/dev/null 2>&1; rm -f "$(rec pending)"
  : >"$standin/lose-all"
  C run >/dev/null 2>&1 </dev/null
  sent_tree="$(recorded pending)"
  old_base="$("$git_bin" rev-parse HEAD) $("$git_bin" rev-parse 'HEAD^{tree}')"
  echo "${old_base% *}" >"$(rec base)"; echo "${old_base#* }" >"$(rec trees)"
  held_run trees && ok "a run is held after it replaced the base" || notok "a run is held after it replaced the base"
  kill -KILL "$p1"; wait "$p1" 2>/dev/null; : >"$hold/go"
  same "a run killed there loses neither copy" "$(printf '%s\n' "$old_base" "$sent_tree" | sort)|${sent_tree% *}" \
    "$(sort "$(rec pending)" 2>&1)|$(recorded base)"
  run_ok "the next run after it"
  same "and it leaves only the replaced copy noted" "$old_base" "$(recorded pending)"
  C rm >/dev/null 2>&1; rm -f "$(rec pending)"
  run_ok "run for the lock a killed run leaves"

  # A lock left by a run that was killed.
  lockf="$(state_of)/pecks/local-$id.lock"
  dead="$(sh -c 'echo $$')"
  echo "$dead" >"$lockf"
  timeout 60 env PELICAN_BIN="$shim" sh "$work/client.sh" diff >/dev/null 2>"$work/over.err" </dev/null; rc=$?
  [[ $rc -eq 0 && ! -e $lockf ]] && ok "a dead owner's lock is taken over and then removed" \
    || { notok "a dead owner's lock (got $rc)"; diag "$(cat "$work/over.err")"; }
  C rm >/dev/null 2>&1

  # The lock itself, from the script's own functions (all but the last line).
  d="$work/locks"; mkdir -p "$d"
  sed '$d' "$work/client.sh" >"$d/lib.sh"
  cat >"$d/locker.sh" <<'EOM'
. "$1"
state_dir=$2 lock_path=$2/p.lock
lock
echo "in $$" >>"$2/order"
sleep "$3"
echo "out $$" >>"$2/order"
unlock
EOM
  bad=0
  for round in 1 2 3 4 5; do
    : >"$d/order"; echo "$dead" >"$d/p.lock"
    lockers=()
    for _ in 1 2 3 4 5 6; do sh "$d/locker.sh" "$d/lib.sh" "$d" 0.1 2>>"$d/err" & lockers+=($!); done
    wait "${lockers[@]}"
    [[ "$(awk '$1=="in"{if(h!="")b=1; h=$2} $1=="out"{if(h!=$2)b=1; h=""; n++} END{print b+0, n+0}' "$d/order")" == "0 6" ]] || bad=$((bad+1))
    [[ -z "$(ls -A "$d" | grep -e '^p\.lock' -e '^\.new\.')" ]] || bad=$((bad+1))
  done
  [[ $bad -eq 0 ]] && ok "waiters on a dead owner's lock take it one at a time, and it goes away" \
    || { notok "waiters on a dead lock ($bad bad rounds)"; diag "$(cat "$d/order" "$d/err")"; }
  : >"$d/order"
  sh "$d/locker.sh" "$d/lib.sh" "$d" 2 2>>"$d/err" & p1=$!
  for _ in $(seq 100); do [[ -s $d/order ]] && break; sleep 0.05; done
  kill -TERM "$p1"; wait "$p1"; rc=$?
  [[ $rc -eq 143 && ! -e $d/p.lock ]] && ok "a run that is stopped takes its lock with it" || notok "the lock of a stopped run (got $rc)"
  sleep 120 & owner=$!
  echo "$owner" >"$d/p.lock"
  timeout 100 sh "$d/locker.sh" "$d/lib.sh" "$d" 0 2>"$d/err"; rc=$?
  [[ $rc -eq 1 && "$(cat "$d/err")" == *"still using this peck's records"* && "$(cat "$d/p.lock")" == "$owner" ]] \
    && ok "a living owner's lock is waited for, then reported and left alone" \
    || { notok "a living owner's lock (got $rc)"; diag "$(cat "$d/err")"; }
  kill "$owner"; wait "$owner" 2>/dev/null
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- forgetting
# `rm` deletes the peck on the server first and its records after, with no lock
# held across the ssh. A `run` that starts in between makes another peck and
# writes records of its own: `rm` must not take those with it.
forgetting() {
  mode=local
  local id rc p1 out base_now tree_now
  # Starts a `rm` that stops once the server has removed the peck, and returns
  # when it is stopped there.
  held_rm() {
    rm -f "$standin/rm-held" "$standin/go-rm"
    : >"$standin/hold-rm"
    C rm >"$work/rm.out" 2>"$work/rm.err" </dev/null & p1=$!
    for _ in $(seq 600); do [[ -f $standin/rm-held ]] && return 0; kill -0 "$p1" 2>/dev/null || break; sleep 0.05; done
    diag "$(cat "$work/rm.err")"
    return 1
  }
  released_rm() { # label
    : >"$standin/go-rm"
    wait "$p1"; rc=$?
    [[ $rc -eq 0 && "$(cat "$work/rm.out")" == "removed peck $id, "* ]] && ok "$1" || { notok "$1 (got $rc)"; diag "$(cat "$work/rm.out" "$work/rm.err")"; }
  }
  gone_records() { # label: none of the records of a settled peck is left
    local f left=""
    for f in base trees applied; do [[ -e $(rec "$f") ]] && left+="$(rec "$f") "; done
    same "$1" "" "$left"
  }

  # a. A run settles a whole new peck while `rm` is between the two.
  new_repo "$work/forget-a"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  claude_idle; run_ok "run for the peck an rm removes"
  id="$(id_of .)"
  out="$(P 'git -C /workspace rev-parse "refs/peck/base^{tree}"' 2>&1)"
  held_rm && ok "rm is held after the server removed the peck" || notok "rm is held after the server removed the peck"
  printf 'two\n' >a.txt
  claude_does 'printf "new peck\n" >/workspace/from-new.txt'
  run_ok "a run makes another peck while rm is held"
  claude_idle
  base_now="$(P 'git -C /workspace rev-parse refs/peck/base' 2>&1)"
  tree_now="$(P 'git -C /workspace rev-parse "refs/peck/base^{tree}"' 2>&1)"
  released_rm "the held rm goes on and finishes"
  same "rm keeps the records the new run wrote" "$base_now|$tree_now|none" "$(recorded base)|$(recorded trees)|$(recorded pending)"
  [[ -s $(rec trees) && "$(recorded trees)" != *"$out"* ]] && ok "the old settle trace is gone" \
    || { notok "the old settle trace is still there"; diag "$(cat "$(rec trees)")"; }
  C diff >"$work/diff.out" 2>"$work/diff.err"; rc=$?
  [[ $rc -eq 0 ]] && grep -q '^+new peck$' "$work/diff.out" && ok "diff brings back the new peck's work after rm" \
    || { notok "diff after the held rm (got $rc)"; diag "$(cat "$work/diff.err")"; }
  out="$(C apply 2>&1)"; rc=$?
  [[ $rc -eq 0 && "$("$git_bin" show "refs/heads/pelican/$id:from-new.txt" 2>&1)" == "new peck" ]] \
    && ok "apply brings back the new peck's work after rm" || { notok "apply after the held rm (got $rc)"; diag "$out"; }
  cd "$work" || exit 1

  # The same files at the same second: the two copies must still differ.
  new_repo "$work/forget-same"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  export GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000'
  claude_idle; run_ok "run for a peck whose copy is made twice"
  id="$(id_of .)"
  out="$(recorded base)"
  held_rm && ok "rm is held before the same files are copied again" || notok "rm is held before the same files are copied again"
  claude_does 'printf "same\n" >/workspace/same.txt'
  run_ok "a run copies the same files while rm is held"
  claude_idle
  base_now="$(P 'git -C /workspace rev-parse refs/peck/base' 2>&1)"
  released_rm "the held rm goes on after an equal copy"
  [[ $base_now != "$out" ]] && ok "two copies of the same files differ" || notok "two copies of the same files have one ID"
  same "rm keeps the record of the equal copy" "$base_now" "$(recorded base)"
  out="$(C apply 2>&1)"; rc=$?
  [[ $rc -eq 0 && "$("$git_bin" show "refs/heads/pelican/$id:same.txt" 2>&1)" == "same" ]] \
    && ok "apply brings back the work on the equal copy" || { notok "apply after an equal copy (got $rc)"; diag "$out"; }
  unset GIT_AUTHOR_DATE GIT_COMMITTER_DATE
  cd "$work" || exit 1

  # b. The same, but the new run's answer is lost: only its pending line is there.
  new_repo "$work/forget-b"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  claude_idle; run_ok "run for the peck a lost answer leaves pending"
  id="$(id_of .)"
  held_rm && ok "a second rm is held after the server removed the peck" || notok "a second rm is held after the server removed the peck"
  printf 'two\n' >a.txt
  : >"$standin/lose-all"
  C run >/dev/null 2>"$work/lost.err" </dev/null; rc=$?
  [[ $rc -eq 1 ]] && ok "the new run's answer is lost" || { notok "the new run with a lost answer (got $rc)"; diag "$(cat "$work/lost.err")"; }
  released_rm "the held rm goes on with only a pending line to weigh"
  same "rm keeps the pending line the new run added, and drops the old base" \
    "none|none|yes" "$(recorded base)|$(recorded trees)|$([[ -s $(rec pending) ]] && echo yes)"
  claude_does 'printf "b work\n" >/workspace/b.txt'
  run_ok "a later run settles the pending copy"
  claude_idle
  out="$(C apply 2>&1)"; rc=$?
  [[ $rc -eq 0 && "$("$git_bin" show "refs/heads/pelican/$id:b.txt" 2>&1)" == "b work" ]] \
    && ok "apply brings back the work of the new peck" || { notok "apply after a pending line survived rm (got $rc)"; diag "$out"; }
  C rm >/dev/null 2>&1
  cd "$work" || exit 1

  # c. A copy's answer is held, `rm`'s answer is lost, and the answer to the copy
  # that replaces it is held too. The first answer must leave the second's line.
  new_repo "$work/forget-late"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  claude_idle; id="$(id_of .)"
  held_copy() { # name: starts a `run` whose copy arrives and is not yet answered
    rm -f "$standin/answer-held-$1" "$standin/go-$1"; echo "$1" >"$standin/hold-answer"
    C run >/dev/null 2>"$work/$1.err" </dev/null & p1=$!
    for _ in $(seq 600); do [[ -f $standin/answer-held-$1 ]] && return 0; kill -0 "$p1" 2>/dev/null || break; sleep 0.05; done
    diag "$(cat "$work/$1.err")"; return 1
  }
  local pa pb line_b
  held_copy first && ok "the first copy arrives and its answer is held" || notok "the first copy's answer is held"
  pa=$p1
  : >"$standin/lose-rm"
  C rm >/dev/null 2>"$work/rm.err" </dev/null; rc=$?
  [[ $rc -ne 0 && -s $(rec pending) ]] && ok "an rm with a lost answer leaves the records" || { notok "rm with a lost answer (got $rc)"; diag "$(cat "$work/rm.err")"; }
  printf 'two\n' >a.txt
  held_copy second && ok "the replacing copy arrives and its answer is held" || notok "the replacing copy's answer is held"
  pb=$p1
  line_b="$(tail -n 1 "$(rec pending)")"
  : >"$standin/go-first"; wait "$pa"; rc=$?
  [[ $rc -eq 0 ]] && ok "the first run ends after its late answer" || { notok "the first run (got $rc)"; diag "$(cat "$work/first.err")"; }
  same "a late answer keeps the line of the copy sent after it" "$line_b" "$(recorded pending)"
  : >"$standin/go-second"; wait "$pb"; rc=$?
  [[ $rc -eq 0 ]] && ok "the second run ends after its answer" || { notok "the second run (got $rc)"; diag "$(cat "$work/second.err")"; }
  P 'echo b work >/workspace/b.txt'
  C diff >"$work/diff.out" 2>"$work/diff.err"; rc=$?
  [[ $rc -eq 0 ]] && grep -q '^+b work$' "$work/diff.out" && ok "diff brings back the replacing peck's work" \
    || { notok "diff after a late answer (got $rc)"; diag "$(cat "$work/diff.err")"; }
  out="$(C apply 2>&1)"; rc=$?
  [[ $rc -eq 0 && "$("$git_bin" show "refs/heads/pelican/$id:b.txt" 2>&1)" == "b work" ]] \
    && ok "apply brings back the replacing peck's work" || { notok "apply after a late answer (got $rc)"; diag "$out"; }
  C rm >/dev/null 2>&1
  cd "$work" || exit 1

  # d. A copy held since before the `rm` fills the peck made after it. The answer
  # to the copy the removed peck had must not cost the new peck its record,
  # whichever of the two answers comes first.
  local pc first
  for first in old new; do
    new_repo "$work/forget-order-$first"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
    claude_idle; id="$(id_of .)"
    rm -f "$standin/held" "$standin/go"; : >"$standin/hold-put"
    C run >/dev/null 2>"$work/early.err" </dev/null & pa=$!
    for _ in $(seq 600); do [[ -f $standin/held ]] && break; sleep 0.05; done
    [[ -f $standin/held ]] && ok "$first answer first: a copy is held before it is sent" || notok "$first answer first: a copy is held before it is sent"
    printf 'two\n' >a.txt
    held_copy old && ok "$first answer first: another copy fills the peck" || notok "$first answer first: another copy fills the peck"
    pb=$p1
    : >"$standin/lose-rm"
    C rm >/dev/null 2>"$work/rm.err" </dev/null
    "$PELICAN" peck open "$id" >/dev/null 2>"$work/open.err" </dev/null || diag "$(cat "$work/open.err")"
    # The stand-in holds this answer as well when the old one is to come first.
    if [[ $first == old ]]; then rm -f "$standin/answer-held-new" "$standin/go-new"; echo new >"$standin/hold-answer"; fi
    : >"$standin/go"
    if [[ $first == old ]]; then
      for _ in $(seq 600); do [[ -f $standin/answer-held-new ]] && break; sleep 0.05; done
      : >"$standin/go-old"; wait "$pb"; rc=$?
      : >"$standin/go-new"; wait "$pa"; pc=$?
    else
      wait "$pa"; pc=$?
      : >"$standin/go-old"; wait "$pb"; rc=$?
    fi
    same "$first answer first: both runs end well" "0 0" "$pc $rc"
    P 'echo new work >/workspace/n.txt'
    C diff >"$work/diff.out" 2>"$work/diff.err"; rc=$?
    [[ $rc -eq 0 ]] && grep -q '^+new work$' "$work/diff.out" && ok "$first answer first: diff brings back the new peck's work" \
      || { notok "$first answer first: diff (got $rc)"; diag "$(cat "$work/diff.err")"; }
    same "$first answer first: the record is the copy the new peck holds" "$(sent_commit)" "$(recorded base)"
    out="$(C apply 2>&1)"; rc=$?
    [[ $rc -eq 0 && "$("$git_bin" show "refs/heads/pelican/$id:n.txt" 2>&1)" == "new work" ]] \
      && ok "$first answer first: apply brings back the new peck's work" || { notok "$first answer first: apply (got $rc)"; diag "$out"; }
    C rm >/dev/null 2>&1
    gone_records "$first answer first: rm then forgets every copy"
    cd "$work" || exit 1
  done

  # e. The same copy, but the `rm` is answered before it lands in the peck made
  # after it. Then once more with the connection lost as it lands, and once with
  # the `rm` answered only after that: a later run finds it.
  local how want p_rm
  for how in answered lost late-rm; do
    want=0; [[ $how == answered ]] || want=1
    new_repo "$work/forget-landed-$how"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
    claude_idle; id="$(id_of .)"
    rm -f "$standin/held" "$standin/go"; : >"$standin/hold-put"
    C run >/dev/null 2>"$work/early.err" </dev/null & pa=$!
    for _ in $(seq 600); do [[ -f $standin/held ]] && break; sleep 0.05; done
    if [[ $how == late-rm ]]; then
      held_rm && ok "rm is held while a copy is held before it is sent" || notok "rm is held beside a held copy"
      p_rm=$p1
    else
      C rm >/dev/null 2>"$work/rm.err" </dev/null; rc=$?
      [[ $rc -eq 0 && -s $(rec pending) ]] && ok "rm keeps the note of a copy that is held before it is sent ($how)" || { notok "rm beside a held copy, $how (got $rc)"; diag "$(cat "$work/rm.err")"; }
    fi
    [[ $how == answered ]] || : >"$standin/lose-all"
    "$PELICAN" peck open "$id" >/dev/null 2>"$work/open.err" </dev/null || diag "$(cat "$work/open.err")"
    : >"$standin/go"; wait "$pa"; pc=$?
    [[ $pc -eq $want ]] && ok "the held copy fills the peck made after the rm ($how)" || { notok "the held copy, $how (got $pc)"; diag "$(cat "$work/early.err")"; }
    if [[ $how == late-rm ]]; then p1=$p_rm; released_rm "the held rm goes on after the copy landed"; fi
    [[ $how == answered ]] || run_ok "a run once the connection is back ($how)"
    settled "after a copy outlived an rm ($how)"
    P 'echo late work >/workspace/n.txt'
    out="$(C apply 2>&1)"; rc=$?
    [[ $rc -eq 0 && "$("$git_bin" show "refs/heads/pelican/$id:n.txt" 2>&1)" == "late work" ]] \
      && ok "apply brings back the work on it ($how)" || { notok "apply after a copy outlived an rm, $how (got $rc)"; diag "$out"; }
    C rm >/dev/null 2>&1
    cd "$work" || exit 1
  done

  # f. A plain rm forgets a settled peck. The note of an unanswered copy stays.
  new_repo "$work/forget-c"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  claude_idle; run_ok "run for the peck a plain rm removes"
  id="$(id_of .)"
  [[ -e $(rec base) && -e $(rec trees) ]] && ok "a settled run left a base and a tree" || notok "a settled run left a base and a tree"
  C rm >"$work/rm.out" 2>"$work/rm.err"; rc=$?
  [[ $rc -eq 0 ]] && ok "a plain rm of a settled peck" || { notok "a plain rm (got $rc)"; diag "$(cat "$work/rm.err")"; }
  gone_records "a plain rm leaves no record"
  same "a plain rm of a settled peck leaves no note" none "$(recorded pending)"
  cd "$work" || exit 1
  new_repo "$work/forget-d"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  : >"$standin/lose-all"
  C run >/dev/null 2>&1 </dev/null
  id="$(id_of .)"
  [[ -s $(rec pending) && ! -e $(rec base) ]] && ok "an unsettled copy is left pending" || notok "an unsettled copy is left pending"
  # As an older script could leave it: a tree without its base.
  "$git_bin" rev-parse 'HEAD^{tree}' >"$(rec trees)"
  C rm >"$work/rm.out" 2>"$work/rm.err"; rc=$?
  [[ $rc -eq 0 ]] && ok "a plain rm of a peck with only a pending line" || { notok "a plain rm with a pending line (got $rc)"; diag "$(cat "$work/rm.err")"; }
  gone_records "a plain rm leaves only the note of an unsettled peck"
  same "a plain rm of an unsettled peck prints no error" "" "$(cat "$work/rm.err")"
  out="$(C diff 2>&1)"; rc=$?
  [[ $rc -ne 0 && "$out" == *"peck not found"* ]] && ok "diff says that the peck is gone" || { notok "diff after rm of an unsettled peck (got $rc)"; diag "$out"; }
  run_ok "the next run starts anew beside the old note"
  out="$(C apply 2>&1)"; rc=$?
  [[ $rc -eq 0 ]] && ok "and apply works" || { notok "apply beside an old note (got $rc)"; diag "$out"; }
  C rm >/dev/null 2>&1
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- get
# Everything Claude could see, to compare before and after a download.
peck_view='cd /workspace && { cat .git/HEAD; sha256sum .git/index .git/config; GIT_OPTIONAL_LOCKS=0 git status --porcelain -uall; git for-each-ref; git stash list; git count-objects -v; ls -A .git | sort; find . -path ./.git -prune -o -type f -print0 | sort -z | xargs -0 sha256sum; }'
claude_git='set -e; cd /workspace; export GIT_AUTHOR_NAME=c GIT_AUTHOR_EMAIL=c@peck GIT_COMMITTER_NAME=c GIT_COMMITTER_EMAIL=c@peck'
work_of_claude() {
  mode=local
  local id before log files rc
  new_repo "$work/busy"; printf '*.log\n' >.gitignore; printf 'a\n' >a.txt; "$git_bin" add -A; "$git_bin" commit -qm one
  printf 'dirty\n' >>a.txt
  "$git_bin" config user.name 'Ada "$(id)" O'\''Neil'
  claude_idle; run_ok "run for the busy peck"
  id="$(id_of .)"
  same "the peck commits as the user, whatever the name holds" 'Ada "$(id)" O'\''Neil <t@example.invalid>' \
    "$(P 'cd /workspace && echo "$(git config user.name) <$(git config user.email)>"' 2>&1)"
  # A side branch, a stash, a commit on pelican, then a rebase that stops on a
  # conflict, with a force-added ignored file staged on top.
  out="$(P "$claude_git"'
    echo stashed >>a.txt; git stash push -qm kept-aside
    git checkout -q -b side; echo s >side.txt; git add side.txt; git commit -qm on-side
    git checkout -q pelican; echo p >c.txt; git add c.txt; git commit -qm on-pelican
    git checkout -q -b topic HEAD~1; echo t >c.txt; git add c.txt; git commit -qm on-topic
    git rebase pelican >/dev/null 2>&1 || true
    echo forced >forced.log; git add -f forced.log; echo loose >loose.txt' 2>&1)" || diag "$out"
  before="$(P "$peck_view")"
  C apply >"$work/apply.out" 2>&1; rc=$?
  [[ $rc -eq 0 ]] && ok "apply of a peck in the middle of a rebase" || { notok "apply mid-rebase (got $rc)"; diag "$(cat "$work/apply.out")"; }
  same "get changed nothing Claude can see" "$before" "$(P "$peck_view")"
  log="$("$git_bin" log --format=%s "refs/heads/pelican/$id" 2>&1)"
  for s in on-side on-pelican on-topic kept-aside; do
    [[ $log == *"$s"* ]] && ok "the branch holds Claude's $s commit" || notok "the branch lost Claude's $s commit"
  done
  files="$("$git_bin" ls-tree -r --name-only "refs/heads/pelican/$id" 2>&1 | tr '\n' ' ')"
  same "the branch holds the staged, ignored and loose files" ".gitignore a.txt c.txt forced.log loose.txt " "$files"

  # Claude rewrites the very commit that was sent: the work must still come back.
  P "$claude_git"'
    git rebase --abort; git checkout -qf pelican; git reset -q --hard HEAD~1
    git branch -qD side topic; git stash clear; git commit -q --amend -m rewritten; echo after >d.txt' >/dev/null 2>&1
  C diff >"$work/diff.out" 2>"$work/diff.err"; rc=$?
  [[ $rc -eq 0 ]] && grep -q '^+after$' "$work/diff.out" && ok "diff after Claude rewrote the sent commit" || { notok "diff after a rewrite (got $rc)"; diag "$(cat "$work/diff.err")"; }

  # Escape sequences: harmless on a terminal, byte for byte in a pipe.
  P 'printf "x \033[31mred\033]0;title\007\n" >/workspace/a.txt'
  C diff >"$work/diff.out" 2>&1
  grep -q "$(printf '\033\\[31m')" "$work/diff.out" && ok "piped diff keeps the exact bytes" || notok "piped diff changed the bytes"
  env PELICAN_BIN="$shim" PAGER=cat GIT_PAGER=cat script -qec "sh '$work/client.sh' diff" /dev/null </dev/null >"$work/tty.out" 2>&1
  grep -q 'red' "$work/tty.out" && ! grep -q "$(printf '[\033\007]')" "$work/tty.out" && ok "diff on a terminal shows no control characters" \
    || { notok "diff on a terminal"; diag "$(od -c "$work/tty.out" | grep -E '033|\\a' | head -3)"; }
  # A nested repository cannot be returned: say so, do not drop its files.
  P 'd=/workspace/$(printf "n\033[32mest"); git init -q "$d"; cd "$d"; echo n >f; git add f; git -c user.name=c -c user.email=c@c commit -qm n' >/dev/null 2>&1
  C diff >/dev/null 2>"$work/nest.err"; rc=$?
  [[ $rc -eq 1 && "$(cat "$work/nest.err")" == *"nested git repository"* ]] && ok "a nested repository in the peck is refused, not dropped" \
    || { notok "nested repository in the peck (got $rc)"; diag "$(cat "$work/nest.err")"; }
  ! grep -q "$(printf '\033')" "$work/nest.err" && ok "text from the peck is escaped in the message" || notok "a raw escape reached the terminal"
  C rm >/dev/null 2>&1

  # No identity of the user's own: a neutral one.
  rm -rf "$work/anon"; mkdir "$work/anon"; cd "$work/anon" || exit 1
  "$git_bin" init -q -b main .; echo a >a
  run_ok "run with no git identity"
  id="$(id_of .)"
  same "with no identity the peck commits as Pelican" "Pelican <pelican@localhost>" "$(P 'cd /workspace && echo "$(git config user.name) <$(git config user.email)>"' 2>&1)"
  C rm >/dev/null 2>&1
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- guards
refused() { # label, verb, id: exit 1 and a plain message
  local rc
  timeout 60 "$PELICAN" peck "$2" "$3" </dev/null >/dev/null 2>"$work/ref.err"; rc=$?
  [[ $rc -eq 1 ]] && ok "$1: peck $2 is refused" || { notok "$1: peck $2 (got $rc)"; diag "$(cat "$work/ref.err")"; }
}
guards() {
  mode=local
  local v id out set rc
  # An instance that only has the name is not a peck.
  "$PELICAN" spawn peck-legacy --image host >"$work/spawn.out" 2>&1 || diag "$(cat "$work/spawn.out")"
  for v in open get rm live; do refused "an unrelated peck-legacy" "$v" legacy; done
  [[ "$("$PELICAN" peck list --json)" != *legacy* ]] && ok "peck list --json leaves it out" || notok "peck list --json shows it"
  # Destroying it ourselves succeeds only if none of the above did.
  "$PELICAN" destroy peck-legacy >"$work/spawn.out" 2>&1 && ok "the unrelated instance was still there" || { notok "the unrelated instance was destroyed"; diag "$(cat "$work/spawn.out")"; }

  # Every peck has no network, whatever the server's default is.
  new_repo "$work/net"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  claude_idle; run_ok "run on a server with no network for sandboxes"
  id="$(id_of .)"
  cp "$cfg" "$work/cfg.net"
  for set in "security.network host" "security.network allow" "instance.network.mode host" "instance.network.mode isolated"; do
    cp "$work/cfg.net" "$cfg"
    # `config set` knows no [instance.network] key: that table goes in by hand.
    if [[ $set == instance.* ]]; then
      printf '\n[instance.network]\nmode = "%s"\n' "${set##* }" >>"$cfg"
    else
      # shellcheck disable=SC2086
      out="$("$PELICAN" config set $set 2>&1)" || diag "$out"
    fi
    out="$("$PELICAN" config reload 2>&1)" || diag "$out"
    refused "$set, new peck" open netcheck
    # The peck is made and then left: nothing ran in it, and `open` never
    # removes one, because another run may have filled it by then.
    [[ "$("$PELICAN" peck list --json)" == *netcheck* && -z "$(ls -A "$PELICAN_DATA_DIR/instances/peck-netcheck/workspace" 2>/dev/null)" ]] \
      && ok "$set: the new peck is left, and empty" || notok "$set: the new peck is gone, or something ran in it"
    refused "$set, that peck again" open netcheck
    refused "$set, existing peck" open "$id"
    refused "$set, existing peck" get "$id"
    cp "$work/cfg.net" "$cfg"; "$PELICAN" config reload >/dev/null 2>&1
    out="$(opened netcheck)"
    [[ $out == *'"new":true,'* ]] && ok "$set: the same peck opens once the setting is fixed" || { notok "$set: open after the fix"; diag "$out"; }
    "$PELICAN" peck rm netcheck >/dev/null 2>&1
  done
  # The same with the daemon restarted, as the refusal asks.
  "$PELICAN" config set security.network host >/dev/null 2>&1; "$PELICAN" config reload >/dev/null 2>&1
  timeout 60 "$PELICAN" peck open netboot </dev/null >/dev/null 2>"$work/ref.err"; rc=$?
  [[ $rc -eq 1 && "$(cat "$work/ref.err")" == *'set the default network to "deny"'*"restart pelican"* ]] \
    && ok "the refusal tells the user what to change and to restart" || { notok "the network refusal (got $rc)"; diag "$(cat "$work/ref.err")"; }
  cp "$work/cfg.net" "$cfg"
  kill -TERM "$daemon_pid"; wait "$daemon_pid" 2>/dev/null
  restart_daemon && ok "the daemon restarts on the fixed setting" || { notok "the daemon restarts on the fixed setting"; diag "$(tail -20 "$logf")"; }
  out="$(opened netboot)"
  [[ $out == *'"new":true,'* ]] && ok "the refused peck opens after the restart" || { notok "open after the restart"; diag "$out"; }
  "$PELICAN" peck rm netboot >/dev/null 2>&1
  # A peck program is refused at spawn on a shared network, so no peck is
  # ever left holding the host's.
  "$PELICAN" config set security.network host >/dev/null 2>&1; "$PELICAN" config reload >/dev/null 2>&1
  timeout 60 "$PELICAN" spawn peck-hosted --image host --agent claude -- sleep 600 >"$work/spawn.out" 2>&1; rc=$?
  [[ $rc -ne 0 ]] && grep -q 'a peck must have none' "$work/spawn.out" && ok "a peck program on the host network is refused" || { notok "host network spawn (got $rc)"; diag "$(cat "$work/spawn.out")"; }
  [[ "$("$PELICAN" peck list --json)" != *hosted* ]] && ok "and no peck was left behind" || { notok "peck-hosted was left behind"; "$PELICAN" destroy peck-hosted >/dev/null 2>&1; }
  cp "$work/cfg.net" "$cfg"; "$PELICAN" config reload >/dev/null 2>&1
  run_ok "run works again with the network off"
  C rm >/dev/null 2>&1
  cd "$work" || exit 1
}

# ---------------------------------------------------------------- stages B, C, D
if [[ $up -ne 1 ]]; then
  notrun "journeys: no daemon (needs root and the full rung)"
else
  [[ ! -e $PELICAN_DATA_DIR/images/host ]] && ok "no host image before the first peck" || notok "a host image already exists"
  echo "# stage B: the journey on the server"
  journey local
  echo "# stage B2: the public commands (the binary's embedded script)"
  mode=local
  new_repo "$work/embedded"; printf 'one\n' >a.txt; "$git_bin" add a.txt; "$git_bin" commit -qm one
  # No shim here: `run` sends the repo and opens the real Claude. Its stdin is
  # already at its end, so it detaches and Claude stays in the peck.
  "$PELICAN" run </dev/null >"$work/emb.out" 2>"$work/emb.err"; rc=$?
  id="$(id_of .)"
  [[ $rc -eq 0 && "$(P 'cat /workspace/a.txt')" == one ]] && grep -q 'Detached from Claude' "$work/emb.err" && ok "pelican run sends the repo, opens Claude and detaches" || { notok "pelican run (got $rc)"; diag "$(cat "$work/emb.err")"; }
  [[ "$("$PELICAN" proc ls "peck-$id" --json 2>&1)" == *'"claude"'* ]] && ok "Claude is still live after the detach" || notok "Claude is not running after the detach"
  P 'echo two >/workspace/a.txt'
  "$PELICAN" diff >"$work/emb.out" 2>&1 && grep -q '^+two$' "$work/emb.out" && ok "pelican diff" || { notok "pelican diff"; diag "$(cat "$work/emb.out")"; }
  "$PELICAN" apply >"$work/emb.out" 2>&1 && [[ "$(cat "$work/emb.out")" == "git switch pelican/$id" ]] && ok "pelican apply" || { notok "pelican apply"; diag "$(cat "$work/emb.out")"; }
  "$PELICAN" list >"$work/emb.out" 2>&1 && grep -q "$id" "$work/emb.out" && ok "pelican list" || { notok "pelican list"; diag "$(cat "$work/emb.out")"; }
  "$PELICAN" rm >"$work/emb.out" 2>&1 && grep -q '^removed peck ' "$work/emb.out" && ok "pelican rm" || { notok "pelican rm"; diag "$(cat "$work/emb.out")"; }
  cd "$work" || exit 1

  echo "# stage C: the journey from a laptop over real ssh"
  if ! have command -v sshd || ! have command -v ssh-keygen; then
    notok "sshd journey: no sshd or ssh-keygen on this host"
  elif ! start_sshd; then
    notok "a private sshd on 127.0.0.1 accepts the test key"
  else
    ok "a private sshd on 127.0.0.1 accepts the test key"
    mode=ssh
    C login '-oProxyCommand=true' >/dev/null 2>&1; rc=$?
    [[ $rc -eq 1 && ! -e $laptop/.config/pelican/host ]] && ok "login refuses an option as a destination" || notok "login refuses an option as a destination"
    out="$(C login pecks-test 2>"$work/login.err")"; rc=$?
    [[ $rc -eq 0 && $out == "logged in to pecks-test" ]] && ok "login checks the server and saves it" || { notok "login (got $rc)"; diag "$(cat "$work/login.err")"; }
    [[ "$(cat "$laptop/.config/pelican/host" 2>/dev/null)" == pecks-test && "$(stat -c %a "$laptop/.config/pelican/host" 2>/dev/null)" == 600 ]] \
      && ok "the saved login is 0600" || notok "the saved login is 0600"
    journey ssh
    grep -q "^pelican 'peck' 'put' " "$standin/log/ssh-commands" && ok "the laptop's work really went through sshd" || notok "nothing went through sshd"
    shapes ssh
    mode=ssh
    C logout >/dev/null 2>&1 && [[ ! -e $laptop/.config/pelican/host ]] && ok "logout removes the saved login" || notok "logout removes the saved login"
  fi

  echo "# stage D: repo shapes and a hostile peck"
  shapes local
  hostile
  echo "# stage E: what is copied, what comes back, and the guards"
  copies
  first_copy
  look
  first_look
  receipts
  overlaps
  forgetting
  work_of_claude
  guards
  wakes
  [[ "$(cat "$logf")" != *"$KEY"* ]] && ok "the daemon log holds no key" || notok "the daemon log holds no key"
fi

echo "1..$n"
if [[ $failed -ne 0 ]]; then echo "# FAILED $failed of $n"; exit 1; fi
echo "# all $n checks passed or are reported NOT RUN"
exit 0
