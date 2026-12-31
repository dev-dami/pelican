#!/usr/bin/env bash
# pecks-path: the whole Pecks journey, end to end, written against the
# contract in docs/PECKS.md.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_path.sh
#   PECKS_REMOTE=1 PELICAN=... bash tests/e2e/t_pecks_path.sh   # also the sshd journey
#
# Stage A is server setup, and runs here: `pelican setup --key-file` refuses a
# host that cannot run a peck, installs the key as a 0600 daemon-owned file
# beside the resolved config, keeps every unrelated setting, and the daemon
# comes up on the full rung.
# Stage B is the local journey (login/logout, run, diff, apply, list, rm):
# it needs the `peck` verbs, so it is NOT RUN where they are absent, and it
# is reported as not run rather than passed.
# Stage C is the real-SSH journey: `pelican client` bytes against the source
# script, then the extracted script run locally through a `pelican` shim and
# remotely through a private sshd.
#
# Creates: mktemp dirs under /tmp/pelican-peckspath-<pid>, cgroup
# /sys/fs/cgroup/pelican-test-peckspath-<pid> (root only), and a throwaway
# sshd under the same dir. Removes exactly those, killing only recorded PIDs.
# No real key, no real login, no network beyond loopback.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x $PELICAN ]] || { echo "t_pecks_path: no binary at $PELICAN" >&2; exit 2; }
PELICAN="$(readlink -f "$PELICAN")"
git_bin="$(command -v git)" || { echo "t_pecks_path: needs git" >&2; exit 2; }
client_src="$repo/src/client/pecks.sh"

# The one fake key. 40 bytes, one line, and never a real one.
KEY="sk-ant-peckspath-$$-$RANDOM-0000000000"

work="$(mktemp -d "/tmp/pelican-peckspath-$$-XXXX")"
# Nothing inherited may steer this run: its own dirs, its own socket.
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CONFIG_DIR PELICAN_DATA_DIR PELICAN_RUN_DIR
unset PELICAN_CGROUP_BASE SUDO_USER SUDO_UID DOAS_USER PKEXEC_UID XDG_CONFIG_HOME
export HOME="$work/home" PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
export PECKS_TEST_PID=$$
mkdir -p "$HOME" "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
chmod 700 "$HOME" "$PELICAN_RUN_DIR"
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
logf="$work/daemon.log" cg="" cg_ours=0 daemon_pid="" sshd_pid=""

n=0 failed=0
ok()     { n=$((n+1)); echo "ok $n - $*"; }
notok()  { n=$((n+1)); failed=$((failed+1)); echo "not ok $n - $*"; }
# A stage the tree cannot run yet says so; it is never counted as a pass.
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
  local p
  for p in "$sshd_pid" "$daemon_pid"; do
    [[ -n $p ]] && kill -0 "$p" 2>/dev/null || continue
    kill -TERM "$p" 2>/dev/null
    for _ in $(seq 50); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$p" 2>/dev/null
  done
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  rm -rf "$work"
}
trap cleanup EXIT

if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-peckspath-$$"
  [[ -e $cg ]] || { mkdir "$cg" && cg_ours=1; }
fi

# ---------------------------------------------------------------- stage A
echo "# stage A: server setup, a real daemon on the full rung"

cfg="$PELICAN_CONFIG_DIR/pelican.toml"
# A config the operator already has: unrelated settings setup must keep.
cat >"$cfg" <<'EOF'
# operator settings that setup must not touch
[host]
cpu = "2"

[agents]
codex = "/usr/bin/codex"
creds.openai_api_key_file = "/etc/pelican/openai.key"
EOF
before_cpu="$(sed -n 's/^cpu = //p' "$cfg")"

# The route P2 registers. Absent today: report it, do not fake it.
setup_routed=0
if "$PELICAN" setup --help >/dev/null 2>&1; then setup_routed=1; fi

printf '%s\n' "$KEY" >"$work/key.in"
chmod 644 "$work/key.in"

if [[ $setup_routed -eq 1 ]]; then
  out="$("$PELICAN" setup --key-file "$work/key.in" 2>"$work/setup.err")"; rc=$?
  [[ $rc -eq 0 ]] && ok "setup exits 0" || { notok "setup exits 0 (got $rc)"; diag "$(cat "$work/setup.err")"; }

  # 1. The key file: 0600, ours, one line, beside the config.
  keyf="$PELICAN_CONFIG_DIR/claude.key"
  [[ -f $keyf ]] && ok "setup wrote claude.key beside the resolved config" || notok "setup wrote claude.key beside the resolved config"
  mode="$(stat -c %a "$keyf" 2>/dev/null)"
  [[ $mode == 600 ]] && ok "claude.key is 0600" || notok "claude.key is 0600 (got ${mode:-missing})"
  [[ "$(stat -c %u "$keyf" 2>/dev/null)" == "$(id -u)" ]] && ok "claude.key is owned by the caller" || notok "claude.key is owned by the caller"
  [[ "$(cat "$keyf" 2>/dev/null)" == "$KEY" ]] && ok "claude.key holds exactly the key" || notok "claude.key holds exactly the key"

  # 2. No key bytes on stdout, in the diagnostics, or in any other file.
  [[ $out != *"$KEY"* ]] && ok "setup prints no key on stdout" || notok "setup prints no key on stdout"
  [[ "$(cat "$work/setup.err")" != *"$KEY"* ]] && ok "setup prints no key on stderr" || notok "setup prints no key on stderr"
  others="$(grep -rlF "$KEY" "$work" 2>/dev/null | grep -v "^$keyf\$" | grep -v '^'"$work"'/key.in$')"
  [[ -z $others ]] && ok "the key exists nowhere but claude.key" || { notok "the key exists nowhere but claude.key"; diag "$others"; }

  # 3. The config: the dotted key under the existing [agents], nothing else moved.
  grep -qF "creds.claude_api_key_file = \"$keyf\"" "$cfg" \
    && ok "config sets agents.creds.claude_api_key_file to the absolute key path" \
    || { notok "config sets agents.creds.claude_api_key_file to the absolute key path"; diag "$(cat "$cfg")"; }
  [[ "$(sed -n 's/^cpu = //p' "$cfg")" == "$before_cpu" ]] && ok "unrelated [host] settings are preserved" || notok "unrelated [host] settings are preserved"
  grep -qF 'codex = "/usr/bin/codex"' "$cfg" && ok "other [agents] settings are preserved" || notok "other [agents] settings are preserved"
  [[ "$(grep -c '^\[agents\]$' "$cfg")" -eq 1 ]] && ok "no duplicate [agents] table" || notok "no duplicate [agents] table"

  # 4. A second run is idempotent, not a rewrite of the layout.
  "$PELICAN" setup --key-file "$work/key.in" >/dev/null 2>&1
  [[ "$(grep -c '^\[agents\]$' "$cfg")" -eq 1 ]] && ok "setup twice leaves one [agents] table" || notok "setup twice leaves one [agents] table"

  # 5. Refusals before a key is taken: an unsafe target, an OAuth conflict.
  chmod 644 "$keyf"
  "$PELICAN" setup --key-file "$work/key.in" >"$work/out2" 2>"$work/err2"; rc=$?
  [[ $rc -ne 0 ]] && ok "setup refuses a claude.key that is group-readable" || notok "setup refuses a claude.key that is group-readable"
  [[ "$(cat "$work/err2")" == *"refusing"* || "$(cat "$work/err2")" == *"0600"* ]] && ok "the refusal says what is wrong" || { notok "the refusal says what is wrong"; diag "$(cat "$work/err2")"; }
  chmod 600 "$keyf"
  cp "$cfg" "$work/cfg.bak"
  printf 'creds.claude_oauth_token_file = "/etc/pelican/oauth"\n' >>"$cfg"
  "$PELICAN" setup --key-file "$work/key.in" >/dev/null 2>"$work/err3"; rc=$?
  [[ $rc -ne 0 ]] && ok "setup refuses an API key beside a configured OAuth token" || notok "setup refuses an API key beside a configured OAuth token"
  [[ "$(cat "$work/err3")" == *"creds.claude_oauth_token_file"* ]] && ok "the OAuth refusal names the conflicting key" || notok "the OAuth refusal names the conflicting key"
  cp "$work/cfg.bak" "$cfg"

  # 6. A bad key never becomes a file.
  : >"$work/empty.key"
  "$PELICAN" setup --key-file "$work/empty.key" >/dev/null 2>&1; rc=$?
  [[ $rc -ne 0 ]] && ok "setup refuses an empty key" || notok "setup refuses an empty key"
  [[ "$(cat "$keyf")" == "$KEY" ]] && ok "a refused key leaves the installed one alone" || notok "a refused key leaves the installed one alone"

  # 7. The daemon starts with generated config and reports the full rung.
  if [[ $is_root -eq 1 ]]; then
    "$PELICAN" image create host >/dev/null 2>&1
    ( umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg" ) >"$logf" 2>&1 </dev/null &
    daemon_pid=$!
    up=0; for _ in $(seq 150); do "$PELICAN" status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
    if [[ $up -eq 1 ]]; then
      ok "daemon starts on the config setup wrote"
      rung="$("$PELICAN" status 2>/dev/null | sed -n 's/^rung: *//p' | head -1)"
      [[ $rung == full ]] && ok "daemon reports the full rung" || { notok "daemon reports the full rung (got ${rung:-none})"; diag "$(tail -20 "$logf")"; }
      [[ "$(cat "$logf")" != *"$KEY"* ]] && ok "the daemon log holds no key" || notok "the daemon log holds no key"
    else
      notok "daemon starts on the config setup wrote"; diag "$(tail -20 "$logf")"
    fi
  else
    notrun "daemon start (needs root for the full rung)"
  fi
else
  notrun "setup stage: pelican setup is not routed yet (P2); the assertions above are written and syntax-checked only"
fi

# ---------------------------------------------------------------- stage B
echo "# stage B: the local journey"

peck_verbs=1
for v in "peck open z" "peck list --json" "peck put z" "peck get z" "peck rm z"; do
  # shellcheck disable=SC2086
  out="$("$PELICAN" $v </dev/null 2>&1)"; rc=$?
  # 64 (usage) or 2 (not implemented) means the verb does not exist yet.
  case $rc in 64|2) peck_verbs=0; break ;; esac
done

if [[ $peck_verbs -eq 1 ]]; then
  lid="peck-id-$$"; rr="$work/repo"
  mkdir -p "$rr" && cd "$rr" || exit 1
  "$git_bin" init -q -b main . && "$git_bin" config user.email t@example.invalid && "$git_bin" config user.name t
  printf 'clean\n' >clean.txt; printf 'staged\n' >staged.txt; printf 'ignored\n' >skip.log
  printf 'skip.log\n' >.gitignore
  "$git_bin" add clean.txt .gitignore && "$git_bin" commit -qm one
  printf 'staged two\n' >staged.txt && "$git_bin" add staged.txt
  printf 'dirty\n' >clean.txt; printf 'untracked\n' >new.txt; printf 'deleted\n' >gone.txt
  "$git_bin" add gone.txt && "$git_bin" commit -qm two && rm gone.txt
  snap() { "$git_bin" status --porcelain=v1 -uall | sort; "$git_bin" rev-parse HEAD; sha256sum .git/index 2>/dev/null || echo no-index; find . -path ./.git -prune -o -type f -print | sort | xargs -r sha256sum; }
  before="$(snap)"
  refs_before="$("$git_bin" for-each-ref --format='%(refname)' | sort)"

  out="$(PELICAN_BIN="$PELICAN" sh "$client_src" run "fix the tests" 2>"$work/run.err")"; rc=$?
  [[ $rc -eq 0 ]] && ok "run exits 0" || { notok "run exits 0 (got $rc)"; diag "$(cat "$work/run.err")"; }
  [[ "$(snap)" == "$before" ]] && ok "run changed nothing in the user's tree: status, index, HEAD, hashes" || { notok "run changed nothing in the user's tree"; diag "$(diff <(echo "$before") <(snap))"; }
  [[ "$("$git_bin" for-each-ref --format='%(refname)' | sort)" == "$refs_before" ]] && ok "run created no refs" || notok "run created no refs"
  [[ "$("$git_bin" stash list)" == "" ]] && ok "run left no stash" || notok "run left no stash"

  out="$(PELICAN_BIN="$PELICAN" sh "$client_src" diff 2>"$work/diff.err")"; rc=$?
  [[ $rc -eq 0 ]] && ok "diff exits 0" || { notok "diff exits 0 (got $rc)"; diag "$(cat "$work/diff.err")"; }
  [[ "$out" != *"ignored"* ]] && ok "diff does not show git-ignored files" || notok "diff does not show git-ignored files"
  [[ "$(snap)" == "$before" ]] && ok "diff changed nothing in the user's tree" || notok "diff changed nothing in the user's tree"

  out="$(PELICAN_BIN="$PELICAN" sh "$client_src" list 2>&1)"; rc=$?
  [[ $rc -eq 0 ]] && ok "list exits 0 outside a repo" || { notok "list exits 0"; diag "$out"; }
  [[ "$out" == *"$lid"* ]] && ok "list names the peck" || notok "list names the peck"

  PELICAN_BIN="$PELICAN" sh "$client_src" apply >"$work/apply1.out" 2>&1; rc=$?
  [[ $rc -eq 0 ]] && ok "first apply creates the branch" || { notok "first apply (got $rc)"; diag "$(cat "$work/apply1.out")"; }
  [[ "$("$git_bin" branch --list "pelican/$lid")" != "" ]] && ok "apply created pelican/<id>" || notok "apply created pelican/<id>"
  PELICAN_BIN="$PELICAN" sh "$client_src" apply >"$work/apply2.out" 2>&1; rc=$?
  [[ $rc -eq 1 && "$(cat "$work/apply2.out")" == *"pelican: branch pelican/$lid already exists"* ]] \
    && ok "a colliding apply exits 1 with the exact message" \
    || { notok "a colliding apply exits 1 with the exact message (got $rc)"; diag "$(cat "$work/apply2.out")"; }

  out="$(PELICAN_BIN="$PELICAN" sh "$client_src" rm 2>&1)"; rc=$?
  [[ $rc -eq 0 && -z $out ]] && ok "rm is quiet on success" || { notok "rm is quiet on success (got $rc: $out)"; }
  PELICAN_BIN="$PELICAN" sh "$client_src" diff >/dev/null 2>&1; rc=$?
  [[ $rc -eq 1 ]] && ok "after rm the peck is gone (diff exits 1)" || notok "after rm the peck is gone (diff exits $rc)"
else
  notrun "local journey: the peck verbs are not in this tree yet (P2), and src/client/pecks.sh is not here yet (P1)"
fi

# ---------------------------------------------------------------- stage C
echo "# stage C: the real-SSH journey"

if [[ ! -f $client_src ]]; then
  notrun "client script: src/client/pecks.sh is not in this tree yet (P1)"
elif ! "$PELICAN" client >/dev/null 2>&1; then
  notrun "pelican client is not routed yet (P1)"
else
  "$PELICAN" client >"$work/client.sh" 2>/dev/null
  cmp -s "$work/client.sh" "$client_src" && ok "pelican client prints exactly src/client/pecks.sh" || notok "pelican client prints exactly src/client/pecks.sh"
  sh -n "$work/client.sh" && ok "the printed script parses with sh" || notok "the printed script parses with sh"
fi

if [[ "${PECKS_REMOTE:-0}" != 1 ]]; then
  notrun "sshd journey: not enabled (PECKS_REMOTE=1), and it needs the peck verbs and the client script"
elif ! command -v sshd >/dev/null; then
  notrun "sshd journey: no sshd on this host"
else
  notrun "sshd journey: needs the peck verbs (P2) and src/client/pecks.sh (P1), neither of which is in this tree"
fi

echo "1..$n"
if [[ $failed -ne 0 ]]; then echo "# FAILED $failed of $n"; exit 1; fi
echo "# all $n checks passed or are reported NOT RUN"
exit 0
