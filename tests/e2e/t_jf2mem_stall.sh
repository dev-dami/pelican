#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# jf2-mem (r181): a turn the POOL starves is reported, then failed, and its
# reservation goes to the next queued turn. Real daemon, real codex CLI, the
# local mock LLM (tests/e2e/a2_agent_mock.js), root only. Turn 1 runs on claude
# (its Bash tool timeout set to 600 s: codex's own tool timer fired first),
# turn 2 on codex.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_jf2mem_stall.sh
#
# host.memory 640 MiB = instance memory_max, max_live_turns 1, two
# instances (claude h1, codex h2). Turn 1's tool grows until the kernel throttles it at its
# memory.high (the pool: lend_reserve and the daemon's share keep its high
# under memory_max and under its memory.max), then keeps allocating and
# freeing a 16 MiB chunk over the high: it presses on memory.high with
# almost no CPU progress, and no idle resident or older turn can give it
# room. Expected: `<inst>.turn.stalled` after 20 s, the turn fails "turn
# stalled" at 120 s (well before turn_timeout 400 s), nothing is
# OOM-killed, its reservation is released, and the queued turn 2 (on the
# other instance, whose tool is a no-op by then) is admitted and completes.
# ~3 min. Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-jf2mem-
# stall-<pid>, user ptsb<pid> (sandbox); removes exactly those. No real API
# is called (fake keys, 127.0.0.1 only). SKIP (exit 0) when not root or
# node / codex / python3 is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_jf2mem_stall: no binary at $PELICAN" >&2; exit 2; }
MOCK="${A2T_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"
[[ $(id -u) -eq 0 ]] || { echo "SKIP: root only (the rootless rung has no memory.high per instance here)"; exit 0; }
command -v node >/dev/null && command -v claude >/dev/null && command -v codex >/dev/null && command -v python3 >/dev/null || { echo "SKIP: needs node, claude, codex, python3"; exit 0; }
CL="${A2T_CLAUDE:-$(readlink -f "$(command -v claude)")}"
CX="${A2T_CODEX:-}"
if [[ -z $CX ]]; then
  js="$(readlink -f "$(command -v codex)")"
  CX="$(dirname "$js")/../node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
  [[ -x $CX ]] || CX="$js"
  CX="$(readlink -f "$CX")"
fi

work="$(mktemp -d /tmp/pelican-jf2mem-stall-XXXX)"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon-jf2mem-stall.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="/sys/fs/cgroup/pelican-test-jf2mem-stall-$$" cg_ours=0 daemon_pid="" mock_pid=""
[[ -e $cg ]] || cg_ours=1
sb="ptsb$$"; sb="${sb:0:31}"
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
sb_created=1
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
cleanup() {
  jobs -p | xargs -r kill 2>/dev/null
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  [[ -n ${JF2_LOG_COPY:-} ]] && cp "$logf" "$JF2_LOG_COPY" 2>/dev/null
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
P()     { timeout 480 "$PELICAN" "$@"; }
echo "# t_jf2mem_stall: work=$work codex=$CX"

PORT=$((21000 + ($$ + 5003) % 20000))
REQLOG="$reqlog" PORT=$PORT STREAM_SECS=1 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }
urlenc() { node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$1"; }
# The hog: grow in 4 MiB steps until one step is throttled (> 0.3 s: the
# kernel holds it at memory.high), then allocate and free 16 MiB over it
# for ever (mmap/munmap: every round charges fresh pages).
hog='import mmap, time
def touch(n):
    m = mmap.mmap(-1, n, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    for i in range(0, n, 4096):
        m[i] = 1
    return m
keep = []
while True:
    t = time.time()
    keep.append(touch(4 << 20))
    if time.time() - t > 0.3:
        break
while True:
    touch(16 << 20).close()'
mockset "/__set?always=1"
mockset "/__set?bash_timeout=600000"
mockset "/__set?cmd=$(urlenc "python3 -c '$hog'")"

printf 'sk-ant-fake-%s-claudekey\n' "$$" >"$work/etc/claude.key"; printf 'sk-fake-%s-openaikey\n' "$$" >"$work/etc/openai.key"
chmod 600 "$work/etc/claude.key" "$work/etc/openai.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[host]
memory = "640MiB"

[instance]
memory_min = "8MiB"
memory_default = "640MiB"
memory_max = "640MiB"
storage_max = "64MiB"

[security]
network = "host"
sandbox_user = "$sb"

[agents]
claude = "$CL"
codex = "$CX"
claude_base_url = "http://127.0.0.1:$PORT"
codex_base_url = "http://127.0.0.1:$PORT/v1"
turn_timeout = "400s"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"
openai_api_key_file = "$work/etc/openai.key"

[agents.gateway]
allow_http_loopback = true

[governor]
max_live_turns = 1
queue_timeout = "10m"
EOF

out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
(umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
base="/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$daemon_pid/cgroup")"; base="${base%/runtime}"
oom0="$(sed -n 's/^oom_kill //p' "$base/memory.events" 2>/dev/null)"
P spawn h1 --agent claude >/dev/null 2>&1 || notok "spawn h1"
P spawn h2 --agent codex --model gpt-5.1-codex >/dev/null 2>&1 || notok "spawn h2"
P await 'h1.turn.stalled' --count 1 --timeout 300s --json >"$work/await-stalled.jsonl" 2>&1 &
await_pid=$!
sleep 0.3

t0=$(date +%s)
P turn h1 "stall-1-$$" >"$work/t1.out" 2>"$work/t1.err" &
t1_pid=$!
sleep 2
P turn h2 "stall-2-$$" >"$work/t2.out" 2>"$work/t2.err" &
t2_pid=$!
# Wait for the stall report, then make the next tool call a no-op (turn 2
# reaches the mock only once turn 1 has ended).
for _ in $(seq 120); do grep -aq 'stalled for' "$logf" && break; sleep 1; done
t_rep=$(( $(date +%s) - t0 ))
check "turn 1 is reported stalled (log 'stalled for', after ${t_rep} s)" grep -aq 'turn on h1: stalled for' "$logf" || diag "$(grep -a 'h1' "$logf" | tail -8)"
mockset "/__set?cmd=$(urlenc 'echo ok')"
wait "$await_pid"
check "h1.turn.stalled reached an awaiter" grep -q 'turn.stalled' "$work/await-stalled.jsonl" || diag "$(head -c 400 "$work/await-stalled.jsonl")"
i1="$base/i-h1/memory.high"; i1v="$(cat "$i1" 2>/dev/null)"
wait "$t1_pid"; rc1=$?
t_fail=$(( $(date +%s) - t0 ))
check "turn 1 fails 'turn stalled' (rc $rc1, after ${t_fail} s, before turn_timeout)" bash -c '[[ $1 -ne 0 ]] && grep -aq "turn stalled" "$2" && [[ $3 -lt 380 ]]' _ "$rc1" "$work/t1.err" "$t_fail" \
  || diag "$(tail -3 "$work/t1.err") $(grep -a 'h1' "$logf" | tail -5)"
wait "$t2_pid"; rc2=$?
check "the queued turn 2 was admitted after the stall released the slot, and completed (rc $rc2)" test "$rc2" -eq 0 || diag "$(tail -3 "$work/t2.err")"
oom1="$(sed -n 's/^oom_kill //p' "$base/memory.events" 2>/dev/null)"
check "nothing was OOM-killed (parent oom_kill ${oom0:-?} -> ${oom1:-?})" test "${oom1:-1}" -eq "${oom0:-0}"
out="$(P status 2>&1)"
check "reservation released: status live 0 after both turns" grep -q "turns: live 0/1" <<<"$out" || diag "$(grep turns: <<<"$out")"
check "turn 1's failure carries the stall reason" grep -aq 'out of memory headroom' "$work/t1.err" || diag "$(tail -2 "$work/t1.err")"
diag "instance h1 memory.high during the stall: ${i1v:-?}"
diag "$(grep -a 'stalled for\|reservation grown' "$logf" | head -3)"
# Only hogs in this test's own cgroup count: another user's mmap hog on the
# shared host must not fail it (a scan over the whole host did).
pg=""
for hp in $(mark_pids 'mmap.mmap'); do
  grep -q "pelican-test-jf2mem-stall-$$" "/proc/$hp/cgroup" 2>/dev/null && pg="$pg $hp"
done
check "no hog process left in $cg (${pg:-none})" test -z "$pg"
echo "1..$n"
[[ $failed -eq 0 ]]
