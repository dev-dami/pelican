#!/usr/bin/env bash
# v0.4 soak: a long mixed-workload run against a real daemon (v0.4 tag gate).
#
#   PELICAN=<abs path> DURATION=7200 N=60 bash tests/soak/soak.sh
#   (env: CONC=4 parallel drivers, SAMPLE=60 s between samples, OUT=<dir>, SEED=<n>)
#
# Starts a temp root daemon (temp config/data/run dirs, temp sandbox user
# ptsoak<pid>, cgroup /sys/fs/cgroup/pelican-test-soak-<pid>, host.memory 1GiB)
# with [scheduler] policy "priority", two profiles (small/large), the
# lifecycle policies reactive (idle 60s) / persistent / ephemeral
# (max_lifetime 10m) / resident (x1) and [gc] interval 5m. It spawns N
# instances (mostly agent instances on the claude/codex CLIs against the local
# mock LLM tests/e2e/a2_agent_mock.js, never a real API; the rest plain envs
# with a named process `web`), then until DURATION drives random operations:
# turns (the mock's mood changes every ~40 s: short/long, with/without a tool
# call), exec, proc start/stop, hibernate/resume, destroy+respawn of
# ephemerals, `pelican gc`, `config reload`, and now and then a turn that is
# deliberately killed (destroy mid-turn; excluded from the verdict).
# Every SAMPLE seconds it appends a row to <OUT>/samples.csv. At the end:
#
#   PASS iff  0 failed turns (deliberate kills excepted)
#             0 OOM kills (cgroup memory.events + turns that report OOM)
#             0 leaked processes (in a destroyed instance's cgroup, and after
#               everything is destroyed anywhere in the tree)
#             daemon RSS growth < 20% from the baseline mark to the end
#             daemon fd count growth < 10% over the same span
#             the daemon never restarted (same pid, restarts counter 0)
#             no panic in the daemon log
#
# Baseline mark: the 600 s sample, or DURATION/3 when DURATION < 600. A run of
# exactly 600 s therefore compares the last sample with itself (growth 0);
# summary.txt also prints the growth from the first sample, informational.
# Writes <OUT>/{samples.csv,summary.txt,
# daemon.log,events.log}; OUT defaults to tests/soak/out/<timestamp>.
# Cleans up users, cgroups, mounts and temp dirs on exit and on SIGINT/SIGTERM.
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
DURATION="${DURATION:-7200}"; N="${N:-60}"; CONC="${CONC:-4}"; SAMPLE="${SAMPLE:-60}"
MOCK="${SOAK_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"
OUT="${OUT:-$repo/tests/soak/out/$(date +%Y%m%d-%H%M%S)}"
[[ -n "${SEED:-}" ]] && RANDOM=$SEED
[[ -x "$PELICAN" ]] || { echo "soak: no binary at $PELICAN" >&2; exit 2; }
[[ $PELICAN == /* ]] || { echo "soak: PELICAN must be an absolute path" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "soak: runs as root (temp sandbox user, cgroup)" >&2; exit 2; }
for t in node jq curl python3 claude codex; do command -v $t >/dev/null || { echo "soak: needs $t" >&2; exit 2; }; done
[[ $N -ge 12 ]] || { echo "soak: N must be >= 12" >&2; exit 2; }

CL="$(readlink -f "$(command -v claude)")"
js="$(readlink -f "$(command -v codex)")"
CX="$(dirname "$js")/../node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
[[ -x $CX ]] || CX="$js"; CX="$(readlink -f "$CX")"

work="$(mktemp -d /tmp/pelican-soak-XXXXXX)"; chmod 755 "$work"
mkdir -p "$OUT" "$work/etc" "$work/data" "$work/run" "$work/lock"; chmod 700 "$work/run"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
cg="/sys/fs/cgroup/pelican-test-soak-$$"; cg_ours=0; [[ -e $cg ]] || cg_ours=1
sb="ptsoak$$"; sb="${sb:0:31}"; sb_created=0
ev="$work/events.log"; : >"$ev"
logf="$work/daemon.log"
daemon_pid="" mock_pid="" finished=0 drv_pids=()
START=$(date +%s); END=$((START + DURATION))

kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.5
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
cleanup() {
  trap - EXIT INT TERM
  touch "$work/stop"
  [[ ${#drv_pids[@]} -gt 0 ]] && kill "${drv_pids[@]}" 2>/dev/null
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  cp "$logf" "$OUT/daemon.log" 2>/dev/null; cp "$ev" "$OUT/events.log" 2>/dev/null
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then pkill -KILL -u "$sb" 2>/dev/null; sleep 0.2; userdel "$sb" 2>/dev/null || echo "soak: could not delete user $sb" >&2; fi
}
trap cleanup EXIT
trap 'echo "soak: interrupted" >&2; exit 130' INT TERM

useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "soak: useradd $sb failed" >&2; exit 1; }
sb_created=1

P() { timeout "${PT:-240}" "$PELICAN" "$@"; }
log() { echo "$(date +%s) $*" >>"$ev"; }
say() { echo "[soak $(( $(date +%s) - START ))s] $*"; }

# ---- mock LLM ---------------------------------------------------------------
PORT=$((21000 + $$ % 20000))
STREAM_SECS=1 PORT=$PORT setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null) 2>/dev/null; }
echo "sk-ant-fake-soak-$$" >"$work/etc/claude.key"; echo "sk-fake-soak-$$" >"$work/etc/openai.key"
chmod 600 "$work/etc/"*.key

# ---- config -----------------------------------------------------------------
write_config() {
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
# soak (generated)
[host]
memory = "1GiB"

[runtime]
max_active_instances = 64

[instance]
memory_min = "16MiB"
memory_default = "64MiB"
memory_max = "256MiB"
storage_max = "64MiB"

[security]
network = "host"
sandbox_user = "$sb"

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
allow_http_loopback = true

[scheduler]
policy = "priority"

[profiles.small]
memory_min = "16MiB"
memory_max = "192MiB"
priority = 0

[profiles.large]
memory_min = "32MiB"
memory_max = "256MiB"
priority = 50

[lifecycle.react]
mode = "reactive"
idle_timeout = "60s"

[lifecycle.pers]
mode = "persistent"

[lifecycle.eph10]
mode = "ephemeral"
max_lifetime = "10m"

[lifecycle.res]
mode = "resident"

[gc]
interval = "5m"
EOF
  chmod 600 "$PELICAN_CONFIG_DIR/pelican.toml"
}
write_config

P image create host >/dev/null 2>&1 || { echo "soak: image create host failed" >&2; exit 1; }
(umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do PT=10 P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
[[ $up -eq 1 ]] || { echo "soak: daemon did not come up"; tail -n 20 "$logf"; exit 1; }
say "daemon up pid=$daemon_pid cg=$cg work=$work claude=$CL codex=$CX"

# ---- the fleet --------------------------------------------------------------
# name kind(claude|codex|env) lifecycle profile
declare -A K LC PR
names=()
for ((i = 0; i < N; i++)); do
  nm="s$i"; names+=("$nm"); r=$((i % 10))
  if   [[ $i -eq 1 ]]; then K[$nm]=claude; LC[$nm]=res;  PR[$nm]=large
  elif [[ $r -eq 0 ]]; then K[$nm]=$([[ $((i % 20)) -eq 0 ]] && echo claude || echo env); LC[$nm]=$([[ ${K[$nm]} == env ]] && echo eph10 || echo ephemeral); PR[$nm]=small
  elif [[ $r -le 3 ]]; then K[$nm]=$([[ $((i % 2)) -eq 0 ]] && echo claude || echo codex); LC[$nm]=react; PR[$nm]=$([[ $((i % 3)) -eq 0 ]] && echo large || echo small)
  elif [[ $r -le 6 ]]; then K[$nm]=$([[ $((i % 2)) -eq 0 ]] && echo codex || echo claude); LC[$nm]=pers;  PR[$nm]=$([[ $((i % 3)) -eq 0 ]] && echo large || echo small)
  else K[$nm]=env; LC[$nm]=$([[ $((i % 2)) -eq 0 ]] && echo react || echo pers); PR[$nm]=small
  fi
done

start_web() { # name
  local p=$((22000 + RANDOM % 9000))
  P proc start "$1" web -- /usr/bin/python3 -m http.server "$p" --bind 127.0.0.1 >/dev/null 2>&1
}
spawn_inst() { # name -> 0 ok, 1 refused/failed
  local nm=$1 k=${K[$1]} out rc mem
  local prof=${PR[$nm]}; mem=192MiB; [[ $prof == large ]] && mem=256MiB
  case $k in
    claude) out="$(P spawn "$nm" --agent claude --profile "$prof" --lifecycle "${LC[$nm]}" --memory $mem 2>&1)"; rc=$? ;;
    codex)  out="$(P spawn "$nm" --agent codex --model gpt-5.1-codex --profile "$prof" --lifecycle "${LC[$nm]}" --memory $mem 2>&1)"; rc=$? ;;
    env)    out="$(P spawn "$nm" --profile "$prof" --lifecycle "${LC[$nm]}" --memory 64MiB -- /usr/bin/tail -f /dev/null 2>&1)"; rc=$?
            [[ $rc -eq 0 ]] && start_web "$nm" ;;
  esac
  if [[ $rc -ne 0 ]]; then log "spawn_refused $nm $(tr '\n' ' ' <<<"$out" | cut -c1-160)"; return 1; fi
  log "spawn_ok $nm"; return 0
}
state_of() { P status "$1" 2>/dev/null | sed -n 's/^state: *//p' | awk '{print $1}'; }
exists() { P status "$1" >/dev/null 2>&1; }
is_hib() { case "$(state_of "$1")" in evicted|hibernated) return 0 ;; esac; return 1; }

for nm in "${names[@]}"; do
  spawn_inst "$nm" || { sleep 1; spawn_inst "$nm" || true; }
done
say "spawned: $(grep -c '^[0-9]* spawn_ok' "$ev") ok, $(grep -c 'spawn_refused' "$ev") refused of $N"

# ---- drivers ----------------------------------------------------------------
running() { [[ ! -e $work/stop && $(date +%s) -lt $END ]]; }
lock() { mkdir "$work/lock/$1" 2>/dev/null; }
unlock() { rmdir "$work/lock/$1" 2>/dev/null; }
pick() { local tries=0 nm; while [[ $tries -lt 20 ]]; do nm=${names[RANDOM % N]}; lock "$nm" && { echo "$nm"; return 0; }; tries=$((tries + 1)); done; return 1; }

ensure_alive() { # respawn what the lifecycle (ephemeral) or a refusal removed
  local nm=$1
  exists "$nm" && return 0
  [[ ${LC[$nm]} == ephemeral || ${LC[$nm]} == eph10 ]] || log "vanished $nm (${LC[$nm]})"
  spawn_inst "$nm"
}
wake() { is_hib "$1" && P resume "$1" >/dev/null 2>&1; return 0; }

op_turn() {
  local nm=$1 out rc
  [[ ${K[$nm]} == env ]] && { op_exec "$nm"; return 0; }
  ensure_alive "$nm" || return 0
  wake "$nm"
  out="$(P turn "$nm" "soak turn $RANDOM" 2>&1)"; rc=$?
  if [[ $rc -eq 0 ]]; then log "turn_ok $nm"; return 0; fi
  if grep -q "resume it first\|no instance named" <<<"$out"; then
    # lifecycle moved the instance between our check and the turn: retry once
    if ensure_alive "$nm"; then wake "$nm"; out="$(P turn "$nm" "soak retry $RANDOM" 2>&1)"; rc=$?; fi
    if [[ $rc -eq 0 ]]; then log "turn_ok $nm"; log "turn_race $nm"; return 0; fi
    grep -q "no instance named" <<<"$out" && [[ ${LC[$nm]} == ephemeral || ${LC[$nm]} == eph10 ]] && { log "turn_race $nm ephemeral gone"; return 0; }
  fi
  if grep -q "out of memory" <<<"$out"; then log "oom_report $nm"; fi
  log "turn_fail $nm rc=$rc $(tr '\n' ' ' <<<"$out" | tail -c 220)"
}
op_exec() {
  local nm=$1 out
  ensure_alive "$nm" || return 0
  [[ ${K[$nm]} == env ]] || return 0
  wake "$nm"
  out="$(P exec "$nm" -- /bin/echo soak 2>&1)" && { log "exec_ok $nm"; return 0; }
  grep -q "no instance named\|resume" <<<"$out" && { log "exec_race $nm"; return 0; }
  log "op_fail exec $nm $(tr '\n' ' ' <<<"$out" | tail -c 160)"
}
op_proc() {
  local nm=$1
  ensure_alive "$nm" || return 0
  [[ ${K[$nm]} == env ]] || return 0
  wake "$nm"
  P proc kill "$nm" web >/dev/null 2>&1
  sleep 1
  if start_web "$nm"; then log "proc_ok $nm"; else log "op_fail proc_start $nm"; fi
  P proc ls "$nm" >/dev/null 2>&1
}
op_hib() {
  local nm=$1
  ensure_alive "$nm" || return 0
  [[ ${LC[$nm]} == res || ${LC[$nm]} == ephemeral ]] && return 0
  wake "$nm"
  if P hibernate "$nm" >/dev/null 2>&1; then
    sleep $((1 + RANDOM % 3))
    P resume "$nm" >/dev/null 2>&1 && log "hib_ok $nm" || log "op_fail resume $nm"
  else log "hib_skip $nm"; fi
}
op_respawn() {
  local nm=$1
  [[ ${LC[$nm]} == ephemeral || ${LC[$nm]} == eph10 ]] || return 0
  P destroy "$nm" >/dev/null 2>&1
  spawn_inst "$nm" && log "respawn_ok $nm"
}
op_gc() { P gc >/dev/null 2>&1 && log "gc_ok" || log "op_fail gc"; }
op_reload() {
  write_config
  P config reload >/dev/null 2>&1; local rc=$?
  [[ $rc -eq 0 || $rc -eq 3 ]] && log "reload_ok" || log "op_fail reload rc=$rc"
}
op_kill() { # a turn that is deliberately killed (excluded from the verdict)
  local nm="victim$RANDOM"
  mockset "/__set?secs=8"
  P spawn "$nm" --agent claude --profile small --lifecycle persistent --memory 192MiB >/dev/null 2>&1 || return 0
  P turn "$nm" "soak victim" >/dev/null 2>&1 &
  local tp=$!
  sleep 2
  P destroy "$nm" >/dev/null 2>&1
  wait "$tp" 2>/dev/null
  P destroy "$nm" >/dev/null 2>&1
  log "killed_turn $nm"
}

mood() {
  local s=(1 1 2 5) c=("ls -la" "echo soak > soak.txt" "ls /; uname -a" "git status --short 2>&1 | head -3")
  mockset "/__set?secs=${s[RANDOM % 4]}"
  mockset "/__set?always=$((RANDOM % 2))"
  mockset "/__set?cmd=$(printf '%s' "${c[RANDOM % 4]}" | jq -sRr @uri)"
}

driver() { # id
  local id=$1 nm r now last_mood=0 last_gc last_reload
  last_gc=$(date +%s); last_reload=$last_gc
  while running; do
    if [[ $id -eq 0 && $(date +%s) -ge $((last_mood + 40)) ]]; then mood; last_mood=$(date +%s); fi
    if [[ $id -eq 0 ]]; then
      now=$(date +%s)
      if   [[ $now -ge $((last_gc + 150)) ]]; then last_gc=$now; op_gc; continue
      elif [[ $now -ge $((last_reload + 200)) ]]; then last_reload=$now; op_reload; continue
      elif [[ $((RANDOM % 100)) -lt 4 ]]; then op_kill; continue
      fi
    fi
    nm="$(pick)" || { sleep 1; continue; }
    r=$((RANDOM % 100))
    if   [[ $r -lt 55 ]]; then op_turn "$nm"
    elif [[ $r -lt 70 ]]; then op_exec "$nm"
    elif [[ $r -lt 80 ]]; then op_proc "$nm"
    elif [[ $r -lt 92 ]]; then op_hib "$nm"
    else op_respawn "$nm"
    fi
    unlock "$nm"
    sleep $((RANDOM % 3))
  done
}
for ((d = 0; d < CONC; d++)); do driver "$d" & drv_pids+=($!); done

# ---- samples ------------------------------------------------------------------
csv="$OUT/samples.csv"
echo "ts,elapsed_s,daemon_rss_kb,daemon_fds,daemon_threads,pool_mem_bytes,inst_live,inst_hibernated,inst_total,queue_len,turns_ok_daemon,turns_bad_daemon,turns_ok_driver,turns_fail_driver,oom_kills,leaked_procs,mem_avail_kb,daemon_restarts,daemon_alive" >"$csv"
leaked_max=0
count() { local p; p="$(echo $1)"; grep -cE " $p( |\$)" "$ev" 2>/dev/null || true; }
mval() { awk -v k="$1" '$1==k {print $2; exit}' <<<"$2"; }
leak_scan() { # processes inside a cgroup dir of an instance that no longer exists
  local live d nm n=0 f
  live="$(P list --json 2>/dev/null | jq -r '.instances[].name' 2>/dev/null)"
  for d in "$cg"/i-*; do
    [[ -d $d ]] || continue; nm="${d##*/i-}"
    grep -qx -- "$nm" <<<"$live" && continue
    n=$((n + $(grep -c . "$d/cgroup.procs" 2>/dev/null || echo 0)))
  done
  echo "$n"
}
leaks() { local a b; a=$(leak_scan); [[ $a -gt 0 ]] && { sleep 3; b=$(leak_scan); [[ $b -lt $a ]] && a=$b; }; echo "$a"; }
sample() {
  local now el rss fds thr pool live hib tot q okd bad m oomc lk avail rst alive=1 lj
  now=$(date +%s); el=$((now - START))
  if ! kill -0 "$daemon_pid" 2>/dev/null; then alive=0; fi
  rss=$(awk '/VmRSS/ {print $2}' /proc/$daemon_pid/status 2>/dev/null); rss=${rss:-0}
  thr=$(awk '/Threads/ {print $2}' /proc/$daemon_pid/status 2>/dev/null); thr=${thr:-0}
  fds=$(ls /proc/$daemon_pid/fd 2>/dev/null | wc -l)
  pool=$(cat "$cg/memory.current" 2>/dev/null || echo 0)
  m="$(PT=20 P metrics 2>/dev/null)"
  lj="$(PT=20 P list --json 2>/dev/null)"
  tot=$(jq '.instances|length' <<<"$lj" 2>/dev/null || echo 0)
  hib=$(jq '[.instances[]|select(.state=="evicted" or .state=="hibernated")]|length' <<<"$lj" 2>/dev/null || echo 0)
  live=$((tot - hib))
  q=$(awk '$1=="pelican_turn_queue_depth" {print $2}' <<<"$m"); q=${q:-0}
  okd=$(awk '/^pelican_turns_total\{.*result="ok"\}/ {s+=$NF} END {print s+0}' <<<"$m")
  bad=$(awk '/^pelican_turns_total\{.*result="(failed|error|timeout)"\}/ {s+=$NF} END {print s+0}' <<<"$m")
  rst=$(awk '/^pelican_daemon_restarts_total/ {print $NF; exit}' <<<"$m"); rst=${rst:-0}
  oomc=$(awk '$1=="oom_kill" {print $2}' "$cg/memory.events" 2>/dev/null); oomc=${oomc:-0}
  oomc=$((oomc + $(count oom_report)))
  lk=$(leaks); [[ $lk -gt $leaked_max ]] && leaked_max=$lk
  avail=$(awk '/MemAvailable/ {print $2}' /proc/meminfo)
  echo "$now,$el,$rss,$fds,$thr,$pool,$live,$hib,$tot,$q,$okd,$bad,$(count ' turn_ok '),$(count ' turn_fail '),$oomc,$lk,$avail,$rst,$alive" >>"$csv"
  say "rss=${rss}kB fds=$fds thr=$thr pool=$((pool / 1048576))MiB live=$live hib=$hib q=$q turns ok/fail=$(count ' turn_ok ')/$(count ' turn_fail ') oom=$oomc leaked=$lk avail=$((avail / 1024))MiB"
}

next=$((START + SAMPLE))
while running; do
  now=$(date +%s)
  if [[ $now -ge $next ]]; then sample; next=$((next + SAMPLE)); fi
  kill -0 "$daemon_pid" 2>/dev/null || { say "DAEMON DIED"; break; }
  sleep 2
done
sample
touch "$work/stop"
say "stopping drivers"
kill "${drv_pids[@]}" 2>/dev/null
wait "${drv_pids[@]}" 2>/dev/null
# the drivers are gone; a turn or two may still be running in the daemon
for _ in $(seq 60); do [[ "$(PT=10 P metrics 2>/dev/null | awk '$1=="pelican_turns_live" {print $2}')" == 0 ]] && break; sleep 1; done

# ---- teardown checks ------------------------------------------------------------
dead_before=0; kill -0 "$daemon_pid" 2>/dev/null || dead_before=1
status_pid="$(PT=10 P status --json 2>/dev/null | jq -r '.daemon.pid' 2>/dev/null)"
for nm in $(P list --json 2>/dev/null | jq -r '.instances[].name'); do P destroy "$nm" >/dev/null 2>&1; done
sleep 2
final_leak=0
if [[ $dead_before -eq 0 ]]; then
  final_leak=$(find "$cg" -name cgroup.procs -path "*/i-*" -exec cat {} + 2>/dev/null | grep -c .)
  [[ $final_leak -gt 0 ]] && { sleep 3; final_leak=$(find "$cg" -name cgroup.procs -path "*/i-*" -exec cat {} + 2>/dev/null | grep -c .); }
fi
panic=$(grep -ciE 'panic|segmentation fault|reached unreachable|stack trace|thread [0-9]+ .*(crash|panic)' "$logf" 2>/dev/null); panic=${panic:-0}
cp "$logf" "$OUT/daemon.log" 2>/dev/null

# ---- verdict --------------------------------------------------------------------
base_t=600; [[ $DURATION -lt 600 ]] && base_t=$((DURATION / 3))
read -r b_rss b_fd e_rss e_fd max_oom max_restart min_alive < <(awk -F, -v bt="$base_t" '
  NR > 1 { if (!got && $2 >= bt) { b_rss = $3; b_fd = $4; got = 1 }
           e_rss = $3; e_fd = $4; if ($15 > o) o = $15; if ($18 > r) r = $18; if (m == "" || $19 < m) m = $19 }
  END { if (!got) { b_rss = e_rss; b_fd = e_fd } print b_rss+0, b_fd+0, e_rss+0, e_fd+0, o+0, r+0, m+0 }' "$csv")
rss_g=$(awk -v b="$b_rss" -v e="$e_rss" 'BEGIN { printf "%.1f", (b > 0) ? (e - b) * 100 / b : 0 }')
fd_g=$(awk -v b="$b_fd" -v e="$e_fd" 'BEGIN { printf "%.1f", (b > 0) ? (e - b) * 100 / b : 0 }')
[[ -n $rss_g && -n $fd_g ]] || { rss_g=999; fd_g=999; }
t_ok=$(count ' turn_ok '); t_fail=$(count ' turn_fail '); t_kill=$(count ' killed_turn ')
d_bad=$(awk -F, 'END {print $12+0}' "$csv"); oom_total=$max_oom
verdict=PASS; why=()
f() { verdict=FAIL; why+=("$*"); }
[[ $t_fail -eq 0 ]] || f "$t_fail failed turn(s)"
awk -v b="$d_bad" -v k="$t_kill" 'BEGIN { exit !(b <= k) }' || f "daemon counted $d_bad failed/error/timeout turns, only $t_kill deliberate kills"
[[ $oom_total -eq 0 ]] || f "$oom_total OOM kill(s)"
[[ $leaked_max -eq 0 && $final_leak -eq 0 ]] || f "leaked processes (max during run $leaked_max, after teardown $final_leak)"
awk -v g="$rss_g" 'BEGIN { exit !(g < 20) }' || f "daemon RSS grew ${rss_g}%"
awk -v g="$fd_g" 'BEGIN { exit !(g < 10) }' || f "daemon fd count grew ${fd_g}%"
[[ $dead_before -eq 0 && $min_alive -eq 1 && $max_restart -eq 0 && ( -z $status_pid || $status_pid == "$daemon_pid" ) ]] || f "daemon restarted or died"
[[ $panic -eq 0 ]] || f "panic text in the daemon log ($panic line(s))"
nsamp=$(($(wc -l <"$csv") - 1))
{
  echo "soak verdict: $verdict"
  [[ ${#why[@]} -gt 0 ]] && printf '  - %s\n' "${why[@]}"
  echo "duration: $(( $(date +%s) - START ))s of ${DURATION}s, N=$N, CONC=$CONC, samples=$nsamp (every ${SAMPLE}s)"
  echo "turns: ok=$t_ok failed=$t_fail races_retried=$(count ' turn_race ') deliberate_kills=$t_kill daemon_bad=$d_bad"
  echo "ops: exec=$(count ' exec_ok ') proc=$(count ' proc_ok ') hibernate_resume=$(count ' hib_ok ') respawn=$(count ' respawn_ok ') gc=$(count ' gc_ok ') reload=$(count ' reload_ok ') spawn_refused=$(count ' spawn_refused ') op_fail=$(count ' op_fail ') vanished=$(count ' vanished ')"
  echo "daemon rss kB: baseline@${base_t}s=$b_rss end=$e_rss growth=${rss_g}%   fds: $b_fd -> $e_fd growth=${fd_g}%"
  awk -F, 'NR == 2 { f = $3; ff = $4 } NR > 2 { e = $3; ef = $4 } END { printf "informational, from the first sample: rss %d -> %d kB (%.1f%%), fds %d -> %d\n", f, e, (f > 0) ? (e - f) * 100 / f : 0, ff, ef }' "$csv"
  echo "oom kills: $oom_total   leaked: max=$leaked_max final=$final_leak   restarts: $max_restart   panics: $panic"
  awk -F, 'NR > 1 { if (rmax < $3) rmax = $3; if (pmax < $6) pmax = $6; if (lmax < $7) lmax = $7; if (hmax < $8) hmax = $8; if (qmax < $10) qmax = $10; if (av == "" || $17 < av) av = $17; if (tmax < $5) tmax = $5 }
    END { printf "max: rss=%d kB pool=%d MiB live=%d hibernated=%d queue=%d threads=%d; min host MemAvailable=%d MiB\n", rmax, pmax / 1048576, lmax, hmax, qmax, tmax, av / 1024 }' "$csv"
  grep -E ' (op_fail|vanished|turn_fail) ' "$ev" | head -n 10 | sed 's/^[0-9]* /first problems: /'
} >"$OUT/summary.txt"
cat "$OUT/summary.txt"
finished=1
[[ $verdict == PASS ]]
