#!/usr/bin/env bash
# a2-e2e: the v0.2 density proof. N logical agents (half claude, half codex,
# the real CLIs) against the local mock LLM (tests/e2e/a2_agent_mock.js: a
# ~3 s streamed reply plus one Bash tool call per turn), through the real
# daemon, the credential gateway and turn admission.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2wave_density.sh             # root: full rung, N=200
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2wave_density.sh --rootless  # root re-runs it as temp user pta2w<pid>: light rung, N=50
#
# Phase A (auto K): spawn --agent xN, then a wave where every agent takes 2-3
# turns at random times over A2W_WINDOW seconds (default 480). Phase B
# (max_live_turns = 8): A2W_BURST agents (default 60) each submit three more
# turns at once, arriving within A2W_BURST_WINDOW (45 s), so a deep queue forms. Asserts: 0 failed turns;
# every turn after an agent's first resumed its saved session (session event
# resumed=true with the same id, and the mock saw the agent's first prompt in
# the history); no process in an instance between its turns; peak memory of
# the pelican cgroup (memory.peak) under host.memory with no OOM kill;
# no turn started above K (turn.started live/limit, status, sampler); the queue is fair (bounded
# max wait, round-robin across instances); the real keys reach the mock but never an
# instance (data dir, env dumps, live /proc/<pid>/environ, daemon log).
# Phase C (jf2-mem, the chaos judge's heavy-tool case): the daemon is
# restarted with host.memory = A2W_HEAVY_MEMORY (1GiB), auto K and no learned
# state (admission.json removed), then A2W_HEAVY_N agents (24, at most N,
# half claude, half codex) each submit one turn at once whose tool touches
# 120 MiB and sleeps 3 s. Asserts 0 failed and 0 timed-out turns, the pelican
# cgroup's sampled memory.current <= host.memory with no OOM kill, and that
# reservations grew. A2W_HEAVY_N=0 skips it.
# Prints a results table and writes it to tests/e2e/results/a2wave-<date>[-rootless].txt
# (A2W_RESULTS overrides; A2W_RESULTS=- skips the file).
# Under tests/e2e/run.sh it runs N=20 (wave 40 s, burst 12 agents x 3 turns in
# 15 s, each phase cut at window + 150 s) and writes no results file, unless PELICAN_DENSITY=1. Runtime at N=200: ~15 min.
# Knobs: A2W_BURST_WINDOW (s, default 45), A2W_SLACK (deadline = window + slack), A2W_KEEP (dir for turns.jsonl + status traces), A2W_TURN_TIMEOUT, A2W_PSI_MAX (both PSI gate maxima; default = product defaults, 0 = off), A2W_N, A2W_WINDOW, A2W_BURST, A2W_K (phase B limit), A2W_MEMORY (host.memory).
# Creates: mktemp dirs, cgroups /sys/fs/cgroup/pelican-test-a2wave-<pid>[-h]
# (root), users ptsb<pid> (sandbox) / pta2w<pid> (--rootless); removes
# exactly those. No real API is called (fake keys, 127.0.0.1 only).
# SKIP (exit 0) when node, claude or codex is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_a2wave: no binary at $PELICAN" >&2; exit 2; }
MOCK="${A2T_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"
DRIVER="${A2W_DRIVER:-$repo/tests/e2e/a2wave_driver.js}"
T_START=$(date +%s)
# Under tests/e2e/run.sh: a reduced rung (~3 min) unless PELICAN_DENSITY=1.
if [[ ${PELICAN_E2E_RUNNER:-} == 1 && ${PELICAN_DENSITY:-} != 1 ]]; then
  export A2W_N="${A2W_N:-20}" A2W_WINDOW="${A2W_WINDOW:-40}" A2W_BURST="${A2W_BURST:-12}" A2W_BURST_WINDOW="${A2W_BURST_WINDOW:-15}" \
    A2W_SLACK="${A2W_SLACK:-150}" A2W_RESULTS="${A2W_RESULTS:--}"
fi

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
# then re-run this script as that user inside a delegated test cgroup.
if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_a2wave: --rootless is run as root" >&2; exit 2; }
  find_bins || { echo "SKIP: needs node, claude, codex"; exit 0; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="pta2w$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-a2wave-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-a2wave-rl-XXXX)"
  [[ -n $rl_work && -d $rl_work && $rl_work == /tmp/pelican-a2wave-rl-* ]] || { echo "Bail out! mktemp failed ($rl_work)"; exit 1; }
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      local d
      while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$rl_cg" -depth -type d)
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$rl_cg" -depth -type d)
      [[ -d $rl_cg ]] && echo "t_a2wave: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then pkill -KILL -u "$rl_user" 2>/dev/null; sleep 0.2; userdel "$rl_user" 2>/dev/null; fi
    rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  mkdir -p "$rl_work/bin" "$rl_work/home" "$rl_work/out"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"; cp "$MOCK" "$rl_work/bin/mock.js"; cp "$DRIVER" "$rl_work/bin/driver.js"
  ln "$CL" "$rl_work/bin/claude" 2>/dev/null || cp "$CL" "$rl_work/bin/claude"
  cxpkg="$(dirname "$(dirname "$CX")")"
  if [[ -f $cxpkg/codex-package.json ]]; then
    cp -al "$cxpkg" "$rl_work/codexpkg" 2>/dev/null || cp -a "$cxpkg" "$rl_work/codexpkg"
    rl_cx="$rl_work/codexpkg/bin/codex"
  else
    ln "$CX" "$rl_work/bin/codex" 2>/dev/null || cp "$CX" "$rl_work/bin/codex"; rl_cx="$rl_work/bin/codex"
  fi
  chmod 755 "$rl_work" "$rl_work/bin"; chmod 644 "$rl_work/bin/mock.js" "$rl_work/bin/driver.js"
  chown "$rl_user:" "$rl_work/home" "$rl_work/out"
  mkdir "$rl_cg" && rl_cg_created=1 && echo "${A2W_RL_CAP:-1536M}" >"$rl_cg/memory.max"
  chown "$rl_user:" "$rl_cg" "$rl_cg/cgroup.procs" "$rl_cg/cgroup.subtree_control" "$rl_cg/cgroup.threads"
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$rl_cg" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" A2T_WORK_PARENT="$rl_work/home" A2W_DELEGATED=1 \
    A2T_CLAUDE="$rl_work/bin/claude" A2T_CODEX="$rl_cx" A2T_MOCK="$rl_work/bin/mock.js" A2W_DRIVER="$rl_work/bin/driver.js" \
    A2W_N="${A2W_N:-50}" A2W_WINDOW="${A2W_WINDOW:-240}" A2W_BURST="${A2W_BURST:-40}" A2W_K="${A2W_K:-8}" \
    A2W_MEMORY="${A2W_MEMORY:-1GiB}" A2W_RESULTS="$rl_work/out/results.txt" A2W_TAG=rootless \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  rc=$?
  if [[ ${A2W_RESULTS:-} != - && -s $rl_work/out/results.txt ]]; then
    res="${A2W_RESULTS:-$repo/tests/e2e/results/a2wave-$(date +%F)-rootless.txt}"
    mkdir -p "$(dirname "$res")" && cp "$rl_work/out/results.txt" "$res" && echo "# results written to $res"
  fi
  exit $rc
fi

find_bins || { echo "SKIP: needs node, claude, codex"; exit 0; }
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
N="${A2W_N:-200}" WINDOW="${A2W_WINDOW:-480}" BURST="${A2W_BURST:-60}" KB="${A2W_K:-8}" HOSTMEM="${A2W_MEMORY:-1200MiB}"
BWIN="${A2W_BURST_WINDOW:-45}" SLACK="${A2W_SLACK:-420}" BTURNS=3
D=""
if [[ $is_root -eq 0 && ${A2W_DELEGATED:-} == 1 ]]; then
  # Rootless in a delegated cgroup D: the client, mock and driver sit in
  # D/cli (the daemon refuses clients inside its tree), the daemon in D/dmn.
  D="/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)"
  mkdir "$D/cli" "$D/dmn" && echo $$ >"$D/cli/cgroup.procs" && echo "+cpu +memory +pids" >"$D/cgroup.subtree_control" \
    || { echo "Bail out! set up cli/dmn under the delegated $D"; exit 1; }
fi
work="" cg="" cg_ours=0 hc="" hc_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid="" logf="" reqlog=""
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  for _ in $(seq 30); do [[ -z $(cat "$1/cgroup.procs" 2>/dev/null) ]] && break; sleep 0.1; done
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
  [[ -d $1 ]] && echo "t_a2wave: could not remove $1" >&2
}
cleanup() {
  jobs -p | xargs -r kill 2>/dev/null
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  if [[ -n $work && -d $work && $work == /tmp/* && $work == */pelican-a2wave-* ]]; then
    [[ -n ${A2W_LOG_COPY:-} ]] && cp "$logf" "$A2W_LOG_COPY" 2>/dev/null
    # A2W_KEEP=<dir>: keep the per-turn records, status trace, driver summaries.
    [[ -n ${A2W_KEEP:-} ]] && mkdir -p "$A2W_KEEP" && cp "$work"/turns.jsonl "$work"/sum-* "$work"/driver-*.err "$A2W_KEEP"/ 2>/dev/null
    # Only mounts strictly under $work (mount point = field 5 of mountinfo).
    local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(awk -v w="$work/" 'index($5, w) == 1 {print $5}' /proc/self/mountinfo | sort -r)
    rm -rf "$work"
  fi
  if [[ $sb_created -eq 1 ]]; then pkill -KILL -u "$sb" 2>/dev/null; sleep 0.2; userdel "$sb" 2>/dev/null; fi
  if [[ $hc_ours -eq 1 ]]; then
    echo $$ >/sys/fs/cgroup/cgroup.procs 2>/dev/null
    kill_cgroup_tree "$hc"
  fi
}
# Installed before any user, cgroup or directory is created.
trap cleanup EXIT
work="$(mktemp -d "${A2T_WORK_PARENT:-/tmp}/pelican-a2wave-XXXX")"
[[ -n $work && -d $work && $work == /tmp/* && $work == */pelican-a2wave-* ]] || { echo "Bail out! mktemp failed or not under /tmp ($work)"; work=""; exit 1; }
chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon-a2wave.log"; reqlog="$work/requests-a2wave.jsonl"; : >"$reqlog"
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-a2wave-$$"; [[ -e $cg ]] || cg_ours=1
  # Helpers (mock, driver, clients) in their own capped test cgroup.
  hc="/sys/fs/cgroup/pelican-test-a2wave-$$-h"
  if [[ ! -e $hc ]] && mkdir "$hc"; then hc_ours=1; echo 512M >"$hc/memory.max"; echo $$ >"$hc/cgroup.procs"; fi
  sb="ptsb$$"; sb="${sb:0:31}"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
  sb_created=1
fi

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 180 "$PELICAN" "$@"; }
J()     { jq -r "$@"; }
# rr_bypass: stdin "<instance> start|end" in daemon dispatch order. After an
# instance's end its next turn is ready; until its next start, count each
# other instance's starts. Prints the max count and the number of closed
# windows (an instance's last end opens a window that never closes: ignored).
rr_bypass() {
  awk '{ if ($2=="end") { open[$1]=1; next }
         if ($1 in open) { for (k in cnt) { split(k, p, SUBSEP); if (p[1]==$1) { if (cnt[k]>mx) mx=cnt[k]; delete cnt[k] } } delete open[$1]; w++ }
         for (o in open) if (o != $1) cnt[o, $1]++ }
       END { print mx+0, w+0 }'
}
# The fairness check can fail: an unfair order (b passes a twice) reads 2.
[[ "$(printf '%s\n' "a start" "b start" "a end" "b end" "b start" "b end" "b start" "a start" | rr_bypass)" == "2 3" ]] \
  || { echo "Bail out! rr_bypass self-test (unfair order)"; exit 1; }
[[ "$(printf '%s\n' "a start" "b start" "a end" "b end" "b start" "a start" | rr_bypass)" == "1 2" ]] \
  || { echo "Bail out! rr_bypass self-test (fair order)"; exit 1; }
echo "# t_a2wave: uid=$(id -u) N=$N window=${WINDOW}s burst=$BURST K_b=$KB host.memory=$HOSTMEM work=$work"
echo "# claude=$CL codex=$CX"

PORT=$((21000 + ($$ + 4099) % 20000))
REQLOG="$reqlog" REQLOG_GREP='wave-[a-z0-9]+-[a-z]+-t[0-9]+' PORT=$PORT STREAM_SECS=3 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }
urlenc() { node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$1"; }
# Every turn (fresh or resumed) asks for one Bash tool call; the tool dumps
# the instance env into the workspace (scanned for the real key below).
mockset "/__set?always=1"
mockset "/__set?cmd=$(urlenc 'env > .wave-env.txt; ls -la > /dev/null; echo turn >> wave.txt')"

key_cl="sk-ant-REAL-$$-$RANDOM-wavekey"; key_cx="sk-REAL-$$-$RANDOM-wavekey"
printf '%s\n' "$key_cl" >"$work/etc/claude.key"; printf '%s\n' "$key_cx" >"$work/etc/openai.key"
chmod 600 "$work/etc/claude.key" "$work/etc/openai.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[host]
memory = "$HOSTMEM"

[instance]
memory_min = "8MiB"
memory_default = "256MiB"
memory_max = "256MiB"
storage_max = "64MiB"

[security]
# No network: the CLI reaches only the credential gateway on its loopback.
network = "${A2W_NETWORK:-deny}"
$([[ $is_root -eq 1 ]] && echo "sandbox_user = \"$sb\"")

[agents]
claude = "$CL"
codex = "$CX"
turn_timeout = "${A2W_TURN_TIMEOUT:-300s}"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"
openai_api_key_file = "$work/etc/openai.key"

[agents.gateway]
anthropic_upstream = "http://127.0.0.1:$PORT"
openai_upstream = "http://127.0.0.1:$PORT/v1"
allow_http_loopback = true

[governor]
max_live_turns = 0
queue_timeout = "15m"
# The PSI gate runs at the product defaults (cpu/memory "full" avg10 40 / 20;
# jf2-admit2: "some" was mostly the neighbours' load and held the queue at
# ~1 live turn). A2W_PSI_MAX=<n> sets both maxima (0 = off).
$([[ -n ${A2W_PSI_MAX:-} ]] && printf 'cpu_pressure_max = %s\nmemory_pressure_max = %s\n' "$A2W_PSI_MAX" "$A2W_PSI_MAX")
EOF

if [[ $is_root -eq 1 ]]; then
  out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
fi
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
start_daemon() { # appends to the daemon log
  if [[ -n $D ]]; then
    # shellcheck disable=SC2016
    (umask 022; exec bash -c 'echo $$ >"$1/cgroup.procs" && shift && exec "$@"' _ "$D/dmn" "$PELICAN" "${dargs[@]}") >>"$logf" 2>&1 </dev/null &
  else
    (umask 022; exec "$PELICAN" "${dargs[@]}") >>"$logf" 2>&1 </dev/null &
  fi
  daemon_pid=$!
  local up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
  [[ $up -eq 1 ]]
}
if start_daemon; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
base="/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$daemon_pid/cgroup")"; base="${base%/runtime}"
rung="$(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"
diag "cgroup base: $base; rung: $rung"
diag "$(P status 2>/dev/null | grep 'turns:')"

# --- spawn xN -------------------------------------------------------------------
agents=() names=()
for i in $(seq 1 "$N"); do
  nm="$(printf 'w%03d' "$i")"; names+=("$nm")
  if (( i % 2 )); then agents+=("$nm:claude"); else agents+=("$nm:codex"); fi
done
ts=$(date +%s%N)
spawn_one() { # name:kind
  local nm=${1%%:*} kind=${1##*:} model=()
  [[ $kind == codex ]] && model=(--model gpt-5.1-codex)
  "$PELICAN" spawn "$nm" --agent "$kind" "${model[@]}" >/dev/null 2>"$work/spawn-$nm.err" || echo "$nm"
}
export -f spawn_one; export PELICAN work
spawn_fail="$(printf '%s\n' "${agents[@]}" | xargs -P 8 -I{} bash -c 'spawn_one "$@"' _ {})"
spawn_ms=$(( ($(date +%s%N) - ts) / 1000000 ))
check "spawn --agent x$N (half claude, half codex) all succeed (${spawn_ms} ms)" test -z "$spawn_fail" || diag "failed: $spawn_fail $(cat "$work"/spawn-*.err | sort | uniq -c | head -5)"
list_n="$(P list --json 2>/dev/null | jq '[.. | objects | select(has("name"))] | length' 2>/dev/null)"
diag "list entries: $list_n"
live_now() {
  local c=0 f
  while IFS= read -r f; do grep -q 'populated 1' "$f" 2>/dev/null && c=$((c + 1)); done < <(find "$base" -maxdepth 3 -path "*/i-*" -name cgroup.events 2>/dev/null)
  echo $c
}
check "no process in any of the $N idle instances after spawn" test "$(live_now)" -eq 0

cpu_us() { sed -n 's/^usage_usec //p' "$1/cpu.stat" 2>/dev/null || echo 0; }
inst_cpu() { echo $(( $(cpu_us "$base") - $(cpu_us "$base/runtime") )); }
agents_csv="$(IFS=,; echo "${agents[*]}")"
run_driver() { # phase mode window agents_csv [extra env...]
  local phase=$1 mode=$2 win=$3 list=$4; shift 4
  env "$@" PELICAN="$PELICAN" AGENTS="$list" MODE="$mode" WINDOW_S="$win" PHASE="$phase" SEED=$(( $$ + ${#phase} )) BASE="$base" ROOT_CG="$base" \
    KEYS="$key_cl,$key_cx" OUT="$work/sum-$phase.json" TURNS_OUT="$work/turns.jsonl" DEADLINE_S=$((win + SLACK)) \
    node "$DRIVER" 2>"$work/driver-$phase.err"
}

# --- phase A: the wave, auto K ---------------------------------------------------
diag "phase A: $N agents x 2-3 turns over ${WINDOW}s, auto K"
cpu0=$(inst_cpu); ta=$(date +%s)
run_driver a wave "$WINDOW" "$agents_csv"
cpu1=$(inst_cpu); ta_end=$(date +%s)
sa="$work/sum-a.json"
check "phase A: driver finished" test -s "$sa" || diag "$(tail -5 "$work/driver-a.err")"
diag "$(P status 2>/dev/null | grep 'turns:')"
learned_a="$(P status --json 2>/dev/null | jq -c '.turns // .result.turns | {limit,k_memory,k_cpu,binding,c_turn_ms,m_live,t_turn_ms,learned_turns}')"

# --- phase B: burst, max_live_turns = KB -----------------------------------------
out="$(P config set "governor.max_live_turns=$KB" 2>&1)"; check "config set governor.max_live_turns=$KB" test $? -eq 0 || diag "$out"
burst_csv="$(printf '%s\n' "${agents[@]}" | awk -v b="$BURST" -v n="$N" 'BEGIN{s=int(n/b); if(s<1)s=1} (NR-1)%s==0 && c<b {print; c++}' | paste -sd,)"
diag "phase B: $(tr ',' '\n' <<<"$burst_csv" | wc -l) agents x $BTURNS turns (submitted together) arriving within ${BWIN} s, K=$KB"
cpu2=$(inst_cpu); tb=$(date +%s)
log_b0=$(wc -l <"$logf")
run_driver b burst "$BWIN" "$burst_csv" BURST_TURNS=$BTURNS
cpu3=$(inst_cpu); tb_end=$(date +%s)
sb_json="$work/sum-b.json"
check "phase B: driver finished" test -s "$sb_json" || diag "$(tail -5 "$work/driver-b.err")"
learned_b="$(P status --json 2>/dev/null | jq -c '.turns // .result.turns | {limit,c_turn_ms,m_live,t_turn_ms,learned_turns}')"

# --- assertions ------------------------------------------------------------------
T="$work/turns.jsonl"
for ph in a b; do
  s="$work/sum-$ph.json"; [[ -s $s ]] || continue
  nt="$(J .turns "$s")"; nf="$(J '.failed | length' "$s")"
  check "phase $ph: 0 failed turns ($nt turns, $(J .not_run "$s") not run before the deadline)" test "$nf" -eq 0 -a "$nt" -gt 0 -a "$(J .not_run "$s")" -eq 0 || diag "$(J -c '.failed[:5]' "$s")"
  check "phase $ph: no process in an idle instance between turns (cgroup sampler, $(J .samples "$s") samples)" test "$(J .idle_busy_n "$s")" -eq 0 || diag "$(J -c '.idle_busy' "$s")"
  # The K bound is judged from the daemon's own turn.started event (live
  # including this turn, and the limit then): every successful turn must
  # carry a complete one. K can drop while turns run (learning), so the
  # cgroup sampler and status samples are diagnostics only.
  nostart="$(jq -s --arg ph "$ph" '[.[] | select(.phase==$ph and .rc==0 and (.started == null or .live == null or .limit == null))] | length' "$T")"
  over_start="$(jq -s --arg ph "$ph" '[.[] | select(.phase==$ph and .live != null and .limit != null and .live > .limit)] | length' "$T")"
  check "phase $ph: every successful turn has a complete turn.started event ($nostart missing)" test "$nostart" -eq 0
  check "phase $ph: no turn started above K (turn.started live <= limit; $over_start over)" test "$over_start" -eq 0 \
    || diag "starts over K: $over_start"
  diag "phase $ph: sampler max live $(J .live_max "$s"), K $(J .limit_min "$s")..$(J .limit_max "$s"), status samples live>limit $(J .status_live_over_limit "$s"), sampler samples over the K of the last 6 s $(J .live_over_k "$s")"
  check "phase $ph: turns do not stall on memory (instances' memory.pressure full: $(J '.mem_stall_per_turn_s*100|round/100' "$s") s per turn <= 1 s)" \
    bash -c 'jq -e ".mem_stall_per_turn_s <= 1" "$1" >/dev/null' _ "$s"
  check "phase $ph: no real key in a live agent process's environ ($(J .environ_checked "$s") environs read, every pid of every live instance each second; $(J .environ_unreadable "$s") unreadable)" \
    test "$(J '.key_hits | length' "$s")" -eq 0 -a "$(J .environ_checked "$s")" -gt 0 -a "$(J .environ_unreadable "$s")" -eq 0
done
nb_ag="$(tr ',' '\n' <<<"$burst_csv" | wc -l)"
check "phase B: the limit was $KB and the sampler never saw more than $KB live" test "$(J .limit_max "$sb_json")" -eq "$KB" -a "$(J .live_max "$sb_json")" -le "$KB"
check "phase B: the $KB slots were used ($(J .live_max "$sb_json") live seen)" test "$(J .live_max "$sb_json")" -ge $((KB - 1))
check "all $N agents took a turn in phase A" test "$(jq -r 'select(.phase=="a") | .name' "$T" | sort -u | wc -l)" -eq "$N"

# Sessions: per agent, turns in time order; the first is fresh, every later
# one resumed the session the previous one saved.
sess_bad="$(jq -s -r 'group_by(.name)[] | sort_by(.submit) as $t
  | [range(0; $t|length) as $i | $t[$i] | select((($i==0) and (.resumed != false)) or (($i>0) and ((.resumed != true) or (.session != $t[$i-1].session) or (.session == null)))) | "\(.name) \(.phase)-t\(.k) resumed=\(.resumed) session=\(.session)"] | .[]' "$T")"
check "every turn after an agent's first resumed the saved session (session event: resumed, same id)" test -z "$sess_bad" || diag "$(head -10 <<<"$sess_bad")"
# Mock log: the last LLM request carrying a resumed turn's prompt also carries
# the agent's first prompt (the CLI sent the saved history).
hist_bad="$(jq -s -r --slurpfile R "$reqlog" '
  ($R | map(select(.m != null))) as $reqs
  | group_by(.name)[] | sort_by(.submit) as $t | ($t[0] | "wave-\(.name)-\(.phase)-t\(.k)") as $first
  | $t[1:][] | "wave-\(.name)-\(.phase)-t\(.k)" as $p
  | ([$reqs[] | select(.m | index($p))] | last) as $r
  | select(($r == null) or (($r.m | index($first)) == null)) | "\($p) first=\($first) req=\($r.m)"' "$T")"
nres="$(jq -s '[group_by(.name)[] | .[1:][]] | length' "$T")"
check "mock log: all $nres resumed turns sent the agent's earlier history" test -z "$hist_bad" -a "$nres" -gt 0 || diag "$(head -10 <<<"$hist_bad")"
# Per provider: Anthropic requests carry the real Anthropic key, OpenAI ones the real OpenAI key.
badkey="$(jq -r --arg a "$key_cl" --arg b "$key_cx" 'select((.url | test("/v1/messages")) and .key != $a or (.url | test("/responses")) and .key != $b or ((.url | test("/v1/messages|/responses")) | not)) | .url' "$reqlog" | sort | uniq -c)"
n_anth="$(grep -c '"url":"/v1/messages' "$reqlog")"; n_oai="$(grep -c '"url":"[^"]*/responses' "$reqlog")"
check "the mock received the REAL key of each provider ($n_anth Anthropic, $n_oai OpenAI requests; gateway swap)" test -z "$badkey" -a "$n_anth" -gt 0 -a "$n_oai" -gt 0 || diag "$badkey"

# Fairness under the K=$KB burst ($BTURNS turns per agent submitted together,
# so each instance has a FIFO): bounded max wait, a backlog really formed, and
# round-robin measured from the daemon's own dispatch order (its log): once an
# instance's turn k ends, its turn k+1 is ready (already queued); until it
# starts, no other instance may start more than one turn. A FIFO-by-arrival
# or unfair queue lets an instance with 3 queued turns pass twice.
read -r b_n b_wall_p50 b_wait_max < <(jq -s -r '[.[] | select(.phase=="b")] as $b
  | ($b | map(select(.started != null) | .end - .started) | sort) as $w
  | "\($b|length) \($w[(($w|length)/2|floor)]) \($b | map(.waited_ms) | max)"' "$T")
bound=$(( b_n * b_wall_p50 / KB * 3 / 2 + 30000 ))
check "phase B fair: max queue wait ${b_wait_max} ms <= 1.5 x drain time + 30 s (${bound} ms)" test "${b_wait_max:-999999999}" -le "$bound"
check "phase B: a backlog formed (status queued max $(J .queued_max "$sb_json") >= 2K)" test "$(J .queued_max "$sb_json")" -ge $((2 * KB))
read -r b_rr_max b_rr_windows < <(tail -n +"$((log_b0 + 1))" "$logf" | grep -aoE 'turn on [a-z0-9]+: ([a-z]+ started|done|timed out after)' \
  | awk '{n=$3; sub(":","",n); ev=($4=="done"||$4=="timed")?"end":"start"; print n, ev}' \
  | rr_bypass)
check "phase B fair: round-robin from daemon order, no instance started twice while another's next turn was ready (max ${b_rr_max}, ${b_rr_windows} windows)" \
  test "${b_rr_max:-9}" -le 1 -a "${b_rr_windows:-0}" -gt 0

# --- phase C (jf2-mem): heavy tool, cold learner after a restart ----------------
# The chaos judge's blocker: every turn's tool allocates and touches 120 MiB
# and sleeps 3 s, 24 turns submitted at once, right after a restart with
# nothing learned, in host.memory = 1 GiB. Before jf2-mem the turns sat at
# memory.high = their reservation (19 of 24 timed out at 300 s). Now: each
# live turn's reservation grows past its peak (new turns hold), live peaks
# teach m_live, and live turns grow before idle residents.
CN="${A2W_HEAVY_N:-24}"; CMEM="${A2W_HEAVY_MEMORY:-1GiB}"; (( CN > N )) && CN=$N
if [[ $CN -gt 0 ]]; then
  heavy_csv="$(printf '%s\n' "${agents[@]:0:$CN}" | paste -sd,)"
  mockset "/__set?cmd=$(urlenc 'python3 -c "import time; b=b\"\\x01\"*(120<<20); time.sleep(3)"; echo turn >> wave.txt')"
  kill -TERM "$daemon_pid"; for _ in $(seq 150); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  check "phase C: daemon stopped cleanly" bash -c '! kill -0 "$1" 2>/dev/null' _ "$daemon_pid"
  check "phase C: the learner was saved at stop ($PELICAN_DATA_DIR/admission.json)" test -s "$PELICAN_DATA_DIR/admission.json"
  rm -f "$PELICAN_DATA_DIR/admission.json" # cold: back to the priors
  sed -i -e "s/^memory = \"$HOSTMEM\"/memory = \"$CMEM\"/" -e 's/^max_live_turns = .*/max_live_turns = 0/' "$PELICAN_CONFIG_DIR/pelican.toml"
  log_c0=$(wc -l <"$logf")
  check "phase C: daemon restarted (host.memory $CMEM, auto K, nothing learned)" start_daemon || diag "$(tail -20 "$logf")"
  diag "$(P status 2>/dev/null | grep 'turns:')"
  oom_c0="$(sed -n 's/^oom_kill //p' "$base/memory.events" 2>/dev/null)"
  tc=$(date +%s)
  run_driver c burst 2 "$heavy_csv" BURST_TURNS=1
  tc_end=$(date +%s)
  sc="$work/sum-c.json"
  check "phase C: driver finished" test -s "$sc" || diag "$(tail -5 "$work/driver-c.err")"
  if [[ -s $sc ]]; then
    nt="$(J .turns "$sc")"; nf="$(J '.failed | length' "$sc")"
    nto="$(J '[.failed[] | select(.err | test("timed out"))] | length' "$sc")"
    check "phase C: $CN heavy-tool turns at once after a cold restart: 0 failed, 0 timed out ($nt turns in $((tc_end - tc)) s, $nf failed, $nto timed out)" \
      test "$nt" -eq "$CN" -a "$nf" -eq 0 -a "$(J .not_run "$sc")" -eq 0 || diag "$(J -c '.failed[:5]' "$sc")"
    cbud="$(numfmt --from=iec "${CMEM%iB}" 2>/dev/null || echo 0)"
    oom_c1="$(sed -n 's/^oom_kill //p' "$base/memory.events" 2>/dev/null)"
    check "phase C: memory of the pelican cgroup <= host.memory (max memory.current sampled $(( $(J .mem_max "$sc") >> 20 )) MiB, $CMEM; oom_kill ${oom_c0:-?} -> ${oom_c1:-?})" \
      test "$(J .mem_max "$sc")" -gt 0 -a "$(J .mem_max "$sc")" -le "$cbud" -a "${oom_c1:-1}" -eq "${oom_c0:-0}"
    grows="$(tail -n +"$((log_c0 + 1))" "$logf" | grep -ac 'reservation grown to')"
    stalls="$(tail -n +"$((log_c0 + 1))" "$logf" | grep -ac 'stalled for')"
    check "phase C: live turns grew their reservations past the cold priors ($grows growths; $stalls stall reports)" test "$grows" -gt 0
    diag "phase C: sampler max live $(J .live_max "$sc"), K $(J .limit_min "$sc")..$(J .limit_max "$sc"), memory stall per turn $(J '.mem_stall_per_turn_s*100|round/100' "$sc") s"
    learned_c="$(P status --json 2>/dev/null | jq -c '.turns // .result.turns | {limit,k_memory,k_cpu,binding,m_live,learned_turns}')"
    diag "phase C: learned after: $learned_c"
  fi
  # Phase C2 (r181): the same heavy burst after a restart WITH the learner
  # loaded from admission.json (warm: m_live learned from phase C, clamped
  # to what zero live turns leave, decayed for the seconds since).
  kill -TERM "$daemon_pid"; for _ in $(seq 150); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  check "phase C2: the learner was saved at stop" test -s "$PELICAN_DATA_DIR/admission.json"
  log_c2=$(wc -l <"$logf")
  check "phase C2: daemon restarted with the saved learner" start_daemon || diag "$(tail -20 "$logf")"
  check "phase C2: learned estimates loaded from admission.json" bash -c 'tail -n +"$(($2 + 1))" "$1" | grep -aq "learned estimates loaded from admission.json"' _ "$logf" "$log_c2" \
    || diag "$(tail -n +"$((log_c2 + 1))" "$logf" | grep -a admission | head -3)"
  diag "$(P status 2>/dev/null | grep 'turns:')"
  oom_c2="$(sed -n 's/^oom_kill //p' "$base/memory.events" 2>/dev/null)"
  tc2=$(date +%s)
  run_driver c2 burst 2 "$heavy_csv" BURST_TURNS=1
  sc2="$work/sum-c2.json"
  check "phase C2: driver finished" test -s "$sc2" || diag "$(tail -5 "$work/driver-c2.err")"
  if [[ -s $sc2 ]]; then
    nt="$(J .turns "$sc2")"; nf="$(J '.failed | length' "$sc2")"
    check "phase C2: $CN heavy-tool turns at once after a warm restart: 0 failed ($nt turns in $(( $(date +%s) - tc2 )) s, $nf failed)" \
      test "$nt" -eq "$CN" -a "$nf" -eq 0 -a "$(J .not_run "$sc2")" -eq 0 || diag "$(J -c '.failed[:5]' "$sc2")"
    oom_c3="$(sed -n 's/^oom_kill //p' "$base/memory.events" 2>/dev/null)"
    cbud="$(numfmt --from=iec "${CMEM%iB}" 2>/dev/null || echo 0)"
    check "phase C2: memory of the pelican cgroup <= host.memory (max sampled $(( $(J .mem_max "$sc2") >> 20 )) MiB; oom_kill ${oom_c2:-?} -> ${oom_c3:-?})" \
      test "$(J .mem_max "$sc2")" -gt 0 -a "$(J .mem_max "$sc2")" -le "$cbud" -a "${oom_c3:-1}" -eq "${oom_c2:-0}"
    diag "phase C2: sampler max live $(J .live_max "$sc2"), K $(J .limit_min "$sc2")..$(J .limit_max "$sc2")"
  fi
fi

# Memory and processes after the run.
peak="$(cat "$base/memory.peak" 2>/dev/null || echo 0)"; maxb="$(cat "$base/memory.max" 2>/dev/null)"
budget="$(numfmt --from=iec "${HOSTMEM%iB}" 2>/dev/null || echo 0)"
oom="$(sed -n 's/^oom_kill //p' "$base/memory.events" 2>/dev/null)"
check "peak memory of the pelican cgroup $((peak >> 20)) MiB < host.memory $HOSTMEM (memory.max $maxb), oom_kill ${oom:-?}" test "$peak" -gt 0 -a "$peak" -lt "$budget" -a "${oom:-1}" -eq 0
sleep 1
check "no process in any instance after the wave" test "$(live_now)" -eq 0

# The real key: never in the data dir (agent homes, sessions, workspaces with
# the tool's env dumps), never in the daemon log; the dumps hold the placeholder.
# grep: 1 = no match (what we want), 0 = a hit, 2 = an error (no proof): only 1 passes.
grep -rlF -e "$key_cl" -e "$key_cx" "$PELICAN_DATA_DIR" >"$work/keyhits.txt" 2>"$work/keyerr.txt"; grc=$?
nfiles="$(find "$PELICAN_DATA_DIR" -type f | wc -l)"
check "no real key anywhere in the data dir ($nfiles files, $(du -sh "$PELICAN_DATA_DIR" 2>/dev/null | cut -f1); grep rc $grc)" test "$grc" -eq 1 -a "$nfiles" -gt 0 || diag "$(head -5 "$work/keyhits.txt" "$work/keyerr.txt")"
grep -qF -e "$key_cl" -e "$key_cx" "$logf"; grc=$?
check "no real key in the daemon log (grep rc $grc)" test "$grc" -eq 1
envs_ok=0; envs_n=0
for nm in "${names[@]:0:5}" "${names[@]: -5}"; do
  envs_n=$((envs_n + 1)); e="$(P read "$nm" .wave-env.txt 2>/dev/null)"
  grep -qE '^(ANTHROPIC|OPENAI)_API_KEY=sk-pelican-gw-' <<<"$e" && ! grep -qF -e "$key_cl" -e "$key_cx" <<<"$e" && envs_ok=$((envs_ok + 1))
done
check "env dumps of a sample ($envs_ok/$envs_n): only the gateway placeholder token" test "$envs_ok" -eq "$envs_n"

# --- results table ------------------------------------------------------------------
disk_kb="$(du -sk "$PELICAN_DATA_DIR/instances" 2>/dev/null | cut -f1)"
pct() { jq -s -r --arg ph "$1" --argjson q "$2" --arg f "$3" '[.[] | select(.phase==$ph and .started != null) | (if $f=="wait" then .waited_ms else .end - .started end)] | sort | .[((length-1)*$q|floor)] / 1000 | . * 10 | round / 10' "$T"; }
row() { # phase dur cpu_us
  local ph=$1 dur=$2 cus=$3 nt; nt="$(jq -s --arg ph "$ph" '[.[] | select(.phase==$ph)] | length' "$T")"
  printf '| %s | %s | %s | %s s | %.1f | %s / %s s | %s / %s s | %s |\n' "$ph" "$nt" "$(jq -r '"\(.limit_min)..\(.limit_max)"' "$work/sum-$ph.json")" "$dur" \
    "$(bc -l <<<"$nt * 60 / ($dur + 0.001)")" "$(pct "$ph" 0.5 wait)" "$(pct "$ph" 0.95 wait)" "$(pct "$ph" 0.5 wall)" "$(pct "$ph" 0.95 wall)" \
    "$(bc -l <<<"scale=2; $cus / 1000000 / ($nt + 0.0001)")"
}
res="$work/results.txt"
{
  echo "# a2wave density run $(date -u +%FT%TZ) ($([[ $is_root -eq 1 ]] && echo root || echo rootless), rung: $rung)"
  echo "# host: $(nproc) CPUs, $(free -m | awk '/Mem:/{print $2}') MB RAM, load $(cut -d' ' -f1-3 /proc/loadavg) at end; kernel $(uname -r)"
  echo "# claude $("$CL" --version 2>/dev/null | head -1), codex $("$CX" --version 2>/dev/null | head -1); mock: 3 s stream + 1 Bash tool call per turn"
  echo "# N=$N agents (half claude, half codex), host.memory=$HOSTMEM, network=${A2W_NETWORK:-deny} via the credential gateway, PSI gate max ${A2W_PSI_MAX:-default: full avg10 cpu 40 / memory 20} (0 = off)"
  echo "# phase a: wave, each agent 2-3 turns at random times over ${WINDOW}s, auto K; phase b: $nb_ag agents x $BTURNS turns (submitted together) within ${BWIN} s, max_live_turns=$KB"
  echo
  echo "| phase | turns | K | duration | turns/min | queue wait p50 / p95 | turn wall p50 / p95 | CPU-s/turn measured |"
  echo "|---|---|---|---|---|---|---|---|"
  row a $((ta_end - ta)) $((cpu1 - cpu0))
  row b $((tb_end - tb)) $((cpu3 - cpu2))
  echo
  echo "| metric | value |"
  echo "|---|---|"
  echo "| failed turns | $(( $(J '.failed|length' "$sa") + $(J '.failed|length' "$sb_json") )) |"
  echo "| spawn --agent x$N | ${spawn_ms} ms ($(( spawn_ms / N )) ms each, 8 parallel clients) |"
  echo "| peak RAM, pelican cgroup (memory.peak) | $((peak >> 20)) MiB (max memory.current sampled: a $(( $(J .mem_max "$sa") >> 20 )) MiB, b $(( $(J .mem_max "$sb_json") >> 20 )) MiB) |"
  echo "| live turns max (sampler) | a $(J .live_max "$sa"), b $(J .live_max "$sb_json") |"
  echo "| auto K after phase a | $learned_a |"
  echo "| learned after phase b | $learned_b |"
  echo "| CPU-s/turn learned (c_turn) vs measured | $(jq -r '.c_turn_ms/1000' <<<"$learned_b") vs a $(bc -l <<<"scale=2; ($cpu1 - $cpu0) / 1000000 / $(J .turns "$sa")"), b $(bc -l <<<"scale=2; ($cpu3 - $cpu2) / 1000000 / $(J .turns "$sb_json")") (instances' cgroups, cpu.stat) |"
  echo "| memory stall (instances' memory.pressure full) per turn | a $(J '.mem_stall_per_turn_s*100|round/100' "$sa") s, b $(J '.mem_stall_per_turn_s*100|round/100' "$sb_json") s |"
  echo "| status samples with the PSI gate held | a $(J .gate_held "$sa")/$(J .status_n "$sa"), b $(J .gate_held "$sb_json")/$(J .status_n "$sb_json") |"
  echo "| phase b max wait / max turns one instance started while another's next turn was ready | ${b_wait_max} ms / ${b_rr_max} (${b_rr_windows} windows, daemon order) |"
  echo "| disk per agent | $(( disk_kb / N )) KiB (data/instances total $((disk_kb >> 10)) MiB) |"
  echo "| resumed turns checked (session + mock history) | $nres |"
  [[ -s ${sc:-} ]] && echo "| phase c (jf2-mem): $CN turns, 120 MiB tool, cold learner, host.memory $CMEM | $(J '.failed|length' "$sc") failed, $((tc_end - tc)) s, max memory.current $(( $(J .mem_max "$sc") >> 20 )) MiB, K $(J .limit_min "$sc")..$(J .limit_max "$sc"), learned $learned_c |"
} >"$res"
cat "$res"
if [[ ${A2W_RESULTS:-} != - ]]; then
  out_res="${A2W_RESULTS:-$repo/tests/e2e/results/a2wave-$(date +%F)${A2W_TAG:+-$A2W_TAG}.txt}"
  mkdir -p "$(dirname "$out_res")" && cp "$res" "$out_res" && diag "results written to $out_res"
fi

# --- clean up: destroy xN ----------------------------------------------------------
ts=$(date +%s%N)
destroy_fail="$(printf '%s\n' "${names[@]}" | xargs -P 8 -I{} sh -c '"$1" destroy "$2" >/dev/null 2>&1 || echo "$2"' _ "$PELICAN" {})"
check "destroy x$N ($(( ($(date +%s%N) - ts) / 1000000 )) ms)" test -z "$destroy_fail" || diag "$destroy_fail"
left="$(find "$base" -maxdepth 3 -type d -name 'i-*' 2>/dev/null | wc -l)"
check "no instance cgroup left ($left)" test "$left" -eq 0
diag "runtime: $(( $(date +%s) - T_START )) s"
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av "^ " "$logf" | tail -30)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
