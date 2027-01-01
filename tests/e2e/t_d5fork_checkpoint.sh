#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# d5-fork: checkpoints, restore and fork of agent instances, against the
# mock LLM (real claude / codex CLIs through the credential gateway).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_d5fork_checkpoint.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_d5fork_checkpoint.sh --rootless  # root re-runs it as temp user ptd5f<pid>: light rung
#
# Checks: turn, checkpoint, a turn that writes a file, restore -> the file
# is gone and the next turn resumes the checkpointed session (the mock sees
# the pre-checkpoint history, not the rolled-back prompt); fork -> both
# instances take turns independently with different sessions (the fork's
# first turn is a claude --fork-session) and, as root, different uids;
# fork --from a checkpoint; codex fork (codex exec fork); checkpoint list
# / rm and the status count; events instance.checkpointed/.restored/.forked;
# a checkpoint that would pass instance.storage_max is refused; destroy
# removes the checkpoints.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-d5fork-<pid>
# (root), users ptsb<pid> (sandbox) / ptd5f<pid> (--rootless); removes
# exactly those. No real API is called (fake keys, 127.0.0.1 only).
# SKIP (exit 0) when node, curl, claude or codex is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_d5fork: no binary at $PELICAN" >&2; exit 2; }
MOCK="${D5F_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"

find_bins() {
  command -v node >/dev/null && command -v curl >/dev/null || return 1
  CL="${D5F_CLAUDE:-}"; CX="${D5F_CODEX:-}"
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
  [[ $(id -u) -eq 0 ]] || { echo "t_d5fork: --rootless is run as root" >&2; exit 2; }
  find_bins || { echo "SKIP: needs node, curl, claude, codex"; exit 0; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="ptd5f$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-d5fork-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-d5fork-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_d5fork: could not remove $rl_cg" >&2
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
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" D5F_WORK_PARENT="$rl_work/home" \
    D5F_CLAUDE="$rl_work/bin/claude" D5F_CODEX="$rl_cx" D5F_MOCK="$rl_work/bin/mock.js" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

find_bins || { echo "SKIP: needs node, curl, claude, codex"; exit 0; }
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${D5F_WORK_PARENT:-/tmp}/pelican-d5fork-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon-d5fork.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid="" await_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-d5fork-$$"; [[ -e $cg ]] || cg_ours=1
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
  [[ -n $await_pid ]] && kill "$await_pid" 2>/dev/null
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
echo "# t_d5fork: uid=$(id -u) work=$work claude=$CL codex=$CX"

PORT=$((21000 + ($$ + 11) % 20000))
URLLOG="$work/urls.log" REQLOG="$reqlog" PORT=$PORT STREAM_SECS=1 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
urlenc() { node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$1"; }
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }
toolcmd() { mockset "/__set?cmd=$(urlenc "$1")"; }
mockset "/__set?always=1"

printf 'sk-ant-fake-%s\n' "$$" >"$work/etc/claude.key"; printf 'sk-fake-%s\n' "$$" >"$work/etc/openai.key"
chmod 600 "$work/etc/claude.key" "$work/etc/openai.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "256MiB"
memory_max = "256MiB"
storage_max = "64MiB"

[security]
network = "deny"
$([[ $is_root -eq 1 ]] && echo "sandbox_user = \"$sb\"")
# Root: a per-run uid range, so each full-rung instance has its own uid.
$([[ $is_root -eq 1 ]] && echo "uid_range = \"$((2100000000 + ($$ % 100000) * 64)):64\"")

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
rung="$(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"
diag "rung: $rung"

D="$PELICAN_DATA_DIR/instances"
# dx-env: the default session lives in sessions/default.json (harness_session);
# a v0.2 data dir still has agent.json (session).
meta_of() { if [[ -f $D/$1/sessions/default.json ]]; then echo "$D/$1/sessions/default.json"; else echo "$D/$1/agent.json"; fi; }
session_of() { sed -n 's/.*"\(harness_\)\{0,1\}session":"\([^"]*\)".*/\2/p' "$(meta_of "$1")" 2>/dev/null; }
# The last LLM request whose body carries marker $1 (one JSON line).
req_with() { grep -F -- "$1" "$reqlog" | tail -1; }

events="$work/events.txt"
P await 'instance.*' --count 3 --timeout 300s >"$events" 2>&1 &
await_pid=$!

# --- turn, checkpoint, turn that writes, restore -------------------------------
P spawn ca --agent claude >/dev/null 2>&1
toolcmd "true"
out="$(P turn ca "first-$$" 2>&1)"; rc=$?
check "ca: first turn exits 0" test $rc -eq 0 || { diag "${out:0:1500}"; diag "$(tail -20 "$logf")"; }
s1="$(session_of ca)"
check "ca: has a CLI session" test -n "$s1"
# A credential store in the agent home (as if someone logged in inside).
cred="$D/ca/agent/.claude/.credentials.json"
printf '{"claudeAiOauth":{"accessToken":"sk-test-%s"}}' "$$" >"$cred"
chown --reference="$D/ca/agent/.claude" "$cred" 2>/dev/null; chmod 0600 "$cred"
out="$(P checkpoint ca c1 2>&1)"; rc=$?
check "checkpoint ca c1" test $rc -eq 0 || diag "$out"
check "the checkpoint holds the agent home with the CLI session file" bash -c "find '$D/ca/checkpoints/c1/agent' -name '$s1.jsonl' | grep -q ."
check "the checkpoint holds no credential file" test ! -e "$D/ca/checkpoints/c1/agent/.claude/.credentials.json" -a ! -e "$D/ca/checkpoints/c1/agent/.codex/auth.json"
st="$(P status ca 2>&1)"
check "status ca shows the checkpoint count and bytes" grep -qE '^checkpoints: 1 \([0-9.]+[KMG]?i?B' <<<"$st" || diag "$st"
dst="$(P status 2>&1)"
check "daemon status has a checkpoints line" grep -q 'checkpoints: 1 ' <<<"$dst" || diag "$dst"

toolcmd "echo rolled-back > after.txt"
out="$(P turn ca "write-$$" 2>&1)"; rc=$?
check "ca: a turn that writes after.txt" test $rc -eq 0 -a "$(P read ca after.txt 2>/dev/null)" = "rolled-back" || diag "${out:0:1500}"
toolcmd "true"
# A stage a crash left before its marker: rolled back by the next restore.
mkdir -p "$D/ca/checkpoints/.restore/new-workspace" && echo junk >"$D/ca/checkpoints/.restore/new-workspace/junk"
chown -R --reference="$D/ca/checkpoints" "$D/ca/checkpoints/.restore" 2>/dev/null
out="$(P restore ca c1 2>&1)"; rc=$?
check "restore ca c1" test $rc -eq 0 || diag "$out"
check "restore: no stage left behind (the stale one rolled back, its own removed)" test ! -e "$D/ca/checkpoints/.restore"
check "restore keeps the live credential file" bash -c "grep -q 'sk-test-$$' '$cred'"
check "after restore after.txt is gone" bash -c "! timeout 30 '$PELICAN' read ca after.txt >/dev/null 2>&1"
check "after restore agent.json names the checkpointed session" test "$(session_of ca)" = "$s1"
out="$(P turn ca "after-restore-$$" --json 2>&1)"; rc=$?
check "ca: the next turn exits 0" test $rc -eq 0 || diag "${out:0:1500}"
check "ca: it resumed the checkpointed session (resumed: true, same id)" grep -q "\"session\":\"$s1\",\"resumed\":true" <<<"$out" || diag "$(grep -o '"session":"[^}]*' <<<"$out" | head -3)"
r="$(req_with "after-restore-$$")"
check "the mock saw the pre-checkpoint history and not the rolled-back turn" bash -c "grep -qF 'first-$$' <<<\"\$1\" && ! grep -qF 'write-$$' <<<\"\$1\"" _ "$r"

# --- fork from the current state ----------------------------------------------
echo marker | P write ca post.txt >/dev/null 2>&1
out="$(P fork ca cf 2>&1)"; rc=$?
check "fork ca cf" test $rc -eq 0 || diag "$out"
check "fork says the next turn forks the session" grep -q "fork-session" <<<"$out" || diag "$out"
check "cf has ca's files (post.txt)" test "$(P read cf post.txt 2>/dev/null)" = marker
check "cf inherits no credential file" test ! -e "$D/cf/agent/.claude/.credentials.json"
out="$(P turn cf "fork-first-$$" --json 2>&1)"; rc=$?
check "cf: first turn exits 0" test $rc -eq 0 || { diag "${out:0:1500}"; diag "$(tail -20 "$logf")"; }
sf="$(session_of cf)"
check "cf: a new session id (forked), not ca's" test -n "$sf" -a "$sf" != "$s1" || diag "sf=$sf s1=$s1"
check "cf: the fork kept ca's history" bash -c "grep -qF 'first-$$' <<<\"\$1\"" _ "$(req_with "fork-first-$$")"
check "cf: fork_session is cleared once the fork has its own session" bash -c "! grep -q '\"fork_session\":true' '$(meta_of cf)'"
out="$(P turn ca "ca-again-$$" --json 2>&1)"; rc=$?
check "ca: still takes turns on its own session" test $rc -eq 0 -a "$(session_of ca)" = "$s1" || diag "${out:0:800}"
check "ca: its request does not carry cf's turn" bash -c "! grep -qF 'fork-first-$$' <<<\"\$1\"" _ "$(req_with "ca-again-$$")"
out="$(P turn cf "cf-again-$$" --json 2>&1)"; rc=$?
check "cf: its second turn resumes its own session" test $rc -eq 0 -a "$(session_of cf)" = "$sf" || diag "${out:0:800}"
if [[ $is_root -eq 1 && $rung == full ]]; then
  ua="$(stat -c %u "$D/ca/agent/.claude")"; uf="$(stat -c %u "$D/cf/agent/.claude")"
  check "full rung: cf runs as its own uid ($uf), not ca's ($ua)" test -n "$uf" -a "$uf" != "$ua" -a "$uf" != 0
  check "full rung: cf's copied files are remapped to its uid" bash -c "! find '$D/cf/agent' '$D/cf/workspace' -uid '$ua' | grep -q ."
fi

# --- fork from a checkpoint; list; rm ---------------------------------------------
out="$(P fork ca cg --from c1 2>&1)"; rc=$?
check "fork ca cg --from c1" test $rc -eq 0 || diag "$out"
check "cg (from c1) lacks post.txt, written after c1" bash -c "! timeout 30 '$PELICAN' read cg post.txt >/dev/null 2>&1"
check "cg's session file names c1's session, to be forked" bash -c 'test "$1" = "$2" && grep -q "\"fork_session\":true" "$3"' _ "$(session_of cg)" "$s1" "$(meta_of cg)"
P checkpoint ca >/dev/null 2>&1
out="$(P checkpoint list ca 2>&1)"
check "checkpoint list ca shows c1 and the automatic c2" bash -c "grep -q '^c1 ' <<<\"\$1\" && grep -q '^c2 ' <<<\"\$1\"" _ "$out" || diag "$out"
out="$(P checkpoint rm ca c2 2>&1)"; rc=$?
check "checkpoint rm ca c2" test $rc -eq 0 -a ! -e "$D/ca/checkpoints/c2" || diag "$out"
out="$(P checkpoint create ca c3 2>&1)"; rc=$?
check "checkpoint create ca c3 (explicit form)" test $rc -eq 0 -a -e "$D/ca/checkpoints/c3/manifest.json" || diag "$out"
out="$(P checkpoint ls ca 2>&1)"
check "checkpoint ls ca shows c3" grep -q '^c3 ' <<<"$out" || diag "$out"
P checkpoint rm ca c3 >/dev/null 2>&1
out="$(P checkpoint ca c1 2>&1)"
check "a second checkpoint named c1 is refused (exists)" grep -q "already has a checkpoint 'c1'" <<<"$out" || diag "$out"

# --- codex: fork gives a new thread -------------------------------------------------
P spawn xa --agent codex --model gpt-5.1-codex >/dev/null 2>&1
out="$(P turn xa "codex-first-$$" 2>&1)"; rc=$?
check "codex xa: first turn exits 0" test $rc -eq 0 || diag "${out:0:1500}"
x1="$(session_of xa)"
out="$(P fork xa xb 2>&1)"; check "fork xa xb (codex)" test $? -eq 0 || diag "$out"
out="$(P turn xb "codex-fork-$$" 2>&1)"; rc=$?
x2="$(session_of xb)"
check "codex xb: first turn (codex exec fork) exits 0 with a new thread id" test $rc -eq 0 -a -n "$x2" -a "$x2" != "$x1" || { diag "x1=$x1 x2=$x2"; diag "${out:0:1500}"; }
out="$(P turn xa "codex-again-$$" 2>&1)"; rc=$?
check "codex xa: keeps its own thread" test $rc -eq 0 -a "$(session_of xa)" = "$x1" || diag "${out:0:800}"

# --- events ---------------------------------------------------------------------------
for _ in $(seq 50); do kill -0 "$await_pid" 2>/dev/null || break; sleep 0.1; done
check "events: instance.checkpointed, .restored, .forked" bash -c "grep -q '\"topic\":\"instance.checkpointed\"' '$events' && grep -q '\"topic\":\"instance.restored\"' '$events' && grep -q '\"topic\":\"instance.forked\"' '$events'" || diag "$(cat "$events")"

# --- storage_max ------------------------------------------------------------------------
head -c $((14 << 20)) /dev/urandom >"$work/chunk"
for _ in 1 2 3; do P write --append ca big.bin <"$work/chunk" >/dev/null 2>&1; done
out="$(P checkpoint ca big 2>&1)"; rc=$?
check "a checkpoint that would pass instance.storage_max is refused" test $rc -ne 0 -a -n "$(grep 'instance.storage_max' <<<"$out")" || diag "rc=$rc $out"
check "the refused checkpoint left nothing behind" test ! -e "$D/ca/checkpoints/big" -a -z "$(ls -A "$D/ca/checkpoints" | grep -v '^c1$')"

# --- destroy removes the checkpoints ------------------------------------------------------
P destroy ca >/dev/null 2>&1
check "destroy ca removes its checkpoints" test ! -e "$D/ca"
out="$(P checkpoint list ca 2>&1)"
check "checkpoint list of a destroyed instance: not found" grep -qi "not.found\|no instance\|not_found" <<<"$out" || diag "$out"

for i in cf cg xa xb; do P destroy "$i" >/dev/null 2>&1; done
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av "^ " "$logf" | tail -40)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
