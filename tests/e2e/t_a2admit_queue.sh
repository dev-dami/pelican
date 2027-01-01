#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# a2-admit: turn admission against a real daemon, real claude/codex CLIs and
# the local mock LLM (tests/e2e/a2_agent_mock.js holding each turn ~3 s).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2admit_queue.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2admit_queue.sh --rootless  # root re-runs it as temp user pta2a<pid>
#
# [governor] max_live_turns = 2. 8 turns across 4 instances (2 claude, 2
# codex), launched instance-major (a a b b c c d d): a sampler watching the
# instance cgroups never sees more than 2 populated at once; all 8 complete;
# the first 4 starts are 4 different instances (round-robin, not FIFO);
# `pelican status` shows live 2/2 and the queue; clients see `[queued]`.
# Then: a queued client that disconnects never starts; --detach survives
# its client; the queue bound refuses with limit_reached; a queue timeout
# fails with a clear error; turn.queued / turn.started reach awaiters; a
# queued turn whose instance is destroyed (and re-spawned) or hibernated is
# dropped with an error and never runs.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-a2admit-<pid>
# (root), users ptsb<pid> (sandbox) / pta2a<pid> (--rootless); removes
# exactly those. No real API is called (fake keys, 127.0.0.1 only).
# SKIP (exit 0) when node, claude or codex is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_a2admit: no binary at $PELICAN" >&2; exit 2; }
MOCK="${A2T_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"

find_bins() {
  command -v node >/dev/null || return 1
  CL="${A2T_CLAUDE:-}"; CX="${A2T_CODEX:-}"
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
  [[ $(id -u) -eq 0 ]] || { echo "t_a2admit: --rootless is run as root" >&2; exit 2; }
  find_bins || { echo "SKIP: needs node, claude, codex"; exit 0; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="pta2a$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-a2admit-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-a2admit-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      local d
      while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$rl_cg" -depth -type d)
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$rl_cg" -depth -type d)
      [[ -d $rl_cg ]] && echo "t_a2admit: could not remove $rl_cg" >&2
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
  mkdir "$rl_cg" && rl_cg_created=1 && echo 1G >"$rl_cg/memory.max"
  # Delegate the test cgroup to the user (the daemon builds its tree in it).
  chown "$rl_user:" "$rl_cg" "$rl_cg/cgroup.procs" "$rl_cg/cgroup.subtree_control" "$rl_cg/cgroup.threads"
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$rl_cg" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" A2T_WORK_PARENT="$rl_work/home" A2A_DELEGATED=1 \
    A2T_CLAUDE="$rl_work/bin/claude" A2T_CODEX="$rl_cx" A2T_MOCK="$rl_work/bin/mock.js" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

find_bins || { echo "SKIP: needs node, claude, codex"; exit 0; }
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
D=""
if [[ $is_root -eq 0 && ${A2A_DELEGATED:-} == 1 ]]; then
  # Rootless in a delegated cgroup D: this script (the client, the mock) sits
  # in D/cli (the daemon refuses clients inside its tree), the daemon starts
  # in D/dmn. Done first: D must hold no process when controllers go on.
  D="/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)"
  mkdir "$D/cli" "$D/dmn" && echo $$ >"$D/cli/cgroup.procs" && echo "+cpu +memory +pids" >"$D/cgroup.subtree_control" \
    || { echo "Bail out! set up cli/dmn under the delegated $D"; exit 1; }
fi
work="$(mktemp -d "${A2T_WORK_PARENT:-/tmp}/pelican-a2admit-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid="" sampler_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-a2admit-$$"; [[ -e $cg ]] || cg_ours=1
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
  [[ -n $sampler_pid ]] && kill "$sampler_pid" 2>/dev/null
  jobs -p | xargs -r kill 2>/dev/null
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  [[ -n ${A2A_LOG_COPY:-} ]] && cp "$logf" "$A2A_LOG_COPY" 2>/dev/null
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
P()     { timeout 180 "$PELICAN" "$@"; }
# greps "$1" for every extended regex after it.
has_all() { local s=$1; shift; local r; for r; do grep -Eq -- "$r" <<<"$s" || return 1; done; }
echo "# t_a2admit: uid=$(id -u) work=$work claude=$CL codex=$CX"

PORT=$((21000 + ($$ + 7919) % 20000))
REQLOG="$reqlog" PORT=$PORT STREAM_SECS=1.5 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }
mockset "/__set?cmd=true"

printf 'sk-ant-fake-%s-claudekey\n' "$$" >"$work/etc/claude.key"; printf 'sk-fake-%s-openaikey\n' "$$" >"$work/etc/openai.key"
chmod 600 "$work/etc/claude.key" "$work/etc/openai.key"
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

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"
openai_api_key_file = "$work/etc/openai.key"

[agents.gateway]
# a2-creds: the base URLs are the gateway's upstreams (plain http to loopback).
allow_http_loopback = true

[governor]
max_live_turns = 2
queue_timeout = "150s"
EOF

if [[ $is_root -eq 1 ]]; then
  out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
fi
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
if [[ -n $D ]]; then
  # shellcheck disable=SC2016
  (umask 022; exec bash -c 'echo $$ >"$1/cgroup.procs" && shift && exec "$@"' _ "$D/dmn" "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
else
  (umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
fi
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
# The instances' parent cgroup: the daemon runs in <base>/runtime.
base="/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$daemon_pid/cgroup")"; base="${base%/runtime}"
diag "cgroup base: $base"

out="$(P status 2>&1)"
check "status shows the turn admission line (live 0/2)" grep -q "turns: live 0/2" <<<"$out" || diag "$out"
check "status shows learned c_turn / m_live and PSI" has_all "$out" "c_turn .* m_live .* T_turn" "psi full avg10 cpu" || diag "$out"

for i in qa qb; do P spawn "$i" --agent claude >/dev/null 2>&1 || notok "spawn $i"; done
for i in qc qd; do P spawn "$i" --agent codex --model gpt-5.1-codex >/dev/null 2>&1 || notok "spawn $i"; done

# Sampler: populated instance cgroups, every 0.1 s.
# (cgroup files report size 0: read them, do not test -s.)
live_now() {
  local c=0 f
  while IFS= read -r f; do [[ -n $(head -c1 "$f" 2>/dev/null) ]] && c=$((c + 1)); done < <(find "$base" -path "*/i-*" -name cgroup.procs 2>/dev/null)
  echo $c
}
( while :; do live_now; sleep 0.1; done ) >"$work/live.txt" 2>/dev/null &
sampler_pid=$!

# Await the admission events (all instances' turn.* topics).
# (queued events repeat as positions change, jf2-author: one await each.)
P await 'qd.turn.queued' --count 1 --timeout 170s --json >"$work/await.jsonl" 2>&1 &
await_pid=$!
P await 'qd.turn.started' --count 1 --timeout 170s --json >"$work/await2.jsonl" 2>&1 &
await2_pid=$!
sleep 0.5

pids=()
k=0
for i in qa qa qb qb qc qc qd qd; do
  k=$((k + 1))
  P turn "$i" "fair-$k-$$" >"$work/t$k.out" 2>"$work/t$k.err" &
  pids+=($!)
  sleep 0.3
done
sleep 2
out="$(P status 2>&1)"
check "status while busy: live 2/2 and a queue" grep -Eq "turns: live 2/2 .*queued [1-9]" <<<"$out" || diag "$(grep turns: <<<"$out")"
out="$(P status --json 2>&1)"
check "status --json carries turns.queued and turns.limit 2" has_all "$out" '"limit":2' '"queued":[1-9]' || diag "$out"

rcs=0
for p in "${pids[@]}"; do wait "$p" || rcs=$((rcs + 1)); done
check "all 8 turns complete (exit 0)" test $rcs -eq 0 || { for k in 1 2 3 4 5 6 7 8; do diag "t$k: $(tail -3 "$work/t$k.err")"; done; }
kill "$sampler_pid" 2>/dev/null; sampler_pid=""
maxlive="$(sort -n "$work/live.txt" | tail -1)"
check "never more than 2 instance cgroups populated at once (max seen ${maxlive:-?})" test -n "$maxlive" -a "${maxlive:-9}" -le 2
check "and the slots were used (2 at once seen)" test "${maxlive:-0}" -eq 2
check "queued clients were told their place" grep -l '^\[queued\] position' "$work"/t*.err >/dev/null
starts="$(grep -ao 'turn on q[a-d]: [a-z]* started' "$logf" | awk '{print $3}' | tr -d ':' | tr '\n' ' ')"
diag "start order: $starts"
first4="$(awk '{print $1,$2,$3,$4}' <<<"$starts" | tr ' ' '\n' | sort -u | wc -l)"
check "fair: the first 4 starts are 4 different instances (round-robin)" test "$first4" -eq 4
check "all 8 started" test "$(wc -w <<<"$starts")" -eq 8
wait "$await_pid" "$await2_pid" 2>/dev/null
check "awaiters saw turn.queued events" grep -q '\.turn\.queued"' "$work/await.jsonl" || diag "$(head -5 "$work/await.jsonl")"
check "awaiters saw turn.started events" grep -q '\.turn\.started"' "$work/await2.jsonl"

# --- disconnect cancels a queued turn; --detach survives ---------------------
# Holds: fresh claude sessions, whose first turn runs the mock's tool call
# (a 6 s command), so they outlast what is tested whatever the rung.
for i in qe qf qg qh; do P spawn "$i" --agent claude >/dev/null 2>&1 || notok "spawn $i"; done
mockset "/__set?cmd=timeout%206%20tail%20-f%20%2Fdev%2Fnull%20-s%203$$"
P turn qe "hold-e-$$" >"$work/h1.out" 2>&1 &
h1=$!
P turn qf "hold-f-$$" >"$work/h2.out" 2>&1 &
h2=$!
sleep 1.5
# The client itself (not a subshell around it), so the kill closes its socket.
"$PELICAN" turn qa "cancel-me-$$" >/dev/null 2>"$work/cancel.err" &
cpid=$!
sleep 1
grep -q '^\[queued\]' "$work/cancel.err"; queued_rc=$?
kill "$cpid" 2>/dev/null; wait "$cpid" 2>/dev/null
out="$(P turn qb "detached-$$" --detach 2>&1)"; rc=$?
check "--detach answers at once: queued, detached" has_all "rc=$rc $out" "^rc=0 " "turn queued \(position" || diag "rc=$rc $out"
check "the cancelled client had been queued" test $queued_rc -eq 0 || diag "$(cat "$work/cancel.err")"
wait "$h1" "$h2"
for _ in $(seq 60); do grep -qF "detached-$$" "$reqlog" && break; sleep 0.5; done
check "the detached turn ran after its client exited" grep -qF "detached-$$" "$reqlog"
check "the disconnected queued turn never ran" bash -c "! grep -qF 'cancel-me-$$' '$reqlog'" || diag "h1: $(tail -3 "$work/h1.out") h2: $(tail -3 "$work/h2.out")"
for _ in $(seq 60); do [[ $(live_now) -eq 0 ]] && P status 2>/dev/null | grep -q "turns: live 0/2" && break; sleep 0.5; done

# --- queue bound and queue timeout --------------------------------------------
out="$(P config set governor.max_queued_turns=1 governor.queue_timeout=3s 2>&1)"; check "config set governor.* reloads" test $? -eq 0 || diag "$out"
P turn qg "b1-$$" >/dev/null 2>&1 &
b1=$!
P turn qh "b2-$$" >/dev/null 2>&1 &
b2=$!
sleep 1.5
P turn qa "q1-$$" >"$work/q1.out" 2>&1 &
q1=$!
sleep 0.5
out="$(P turn qb "q2-$$" 2>&1)"
check "past max_queued_turns a turn is refused (limit_reached)" has_all "$out" "limit_reached" "queue is full" || diag "$out"
wait "$q1"; rc=$?
out="$(cat "$work/q1.out")"
check "a turn queued past queue_timeout fails with a clear timeout error" has_all "rc=$rc $out" "^rc=[1-9]" "governor.queue_timeout" || diag "rc=$rc $out"
wait "$b1" "$b2"

# --- a queued turn belongs to its instance: destroy / hibernate drop it ------
out="$(P config set governor.max_queued_turns=10 governor.queue_timeout=150s 2>&1)"; check "config set restores the queue" test $? -eq 0 || diag "$out"
for i in qi qj; do P spawn "$i" --agent claude >/dev/null 2>&1 || notok "spawn $i"; done
P turn qi "r1-$$" >/dev/null 2>&1 &
r1=$!
P turn qj "r2-$$" >/dev/null 2>&1 &
r2=$!
sleep 1.5
P turn qa "replaced-$$" >"$work/repl.out" 2>&1 &
rq=$!
P await 'qb.turn.error' --timeout 60s --json >"$work/drop.jsonl" 2>&1 &
dw=$!
sleep 0.5
out="$(P turn qb "dropped-$$" --detach 2>&1)"; check "a detached turn queues" grep -q "turn queued" <<<"$out" || diag "$out"
sleep 0.5
P destroy qa >/dev/null 2>&1; P spawn qa --agent claude >/dev/null 2>&1
P hibernate qb >/dev/null 2>&1
wait "$rq"; rc=$?
out="$(cat "$work/repl.out")"
check "destroy + same-name respawn fails the queued turn (never runs on the new one)" has_all "rc=$rc $out" "^rc=[1-9]" "destroyed" || diag "rc=$rc $out"
wait "$dw"
check "hibernate drops a detached queued turn with turn.error" has_all "$(cat "$work/drop.jsonl")" "qb.turn.error" "hibernated" || diag "$(cat "$work/drop.jsonl")"
wait "$r1" "$r2"
check "neither dropped turn reached the model" bash -c "! grep -qE 'replaced-$$|dropped-$$' '$reqlog'"

for i in qa qb qc qd qe qf qg qh qi qj; do P destroy "$i" >/dev/null 2>&1; done
sleep 0.3
check "no agent process left in instance cgroups" test "$(live_now)" -eq 0
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av "^ " "$logf" | tail -40)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
