#!/usr/bin/env bash
# dx-limits: configurable protocol limits within operator ceilings (ADR 0002
# §7), against a real daemon (root, full rung) and the local mock LLM with
# real claude.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_limits.sh
#
# Checks: hello.limits asks are clamped to [limits] ceilings (raised and
# lowered, live after config reload) and the exec cap follows the ask; a
# v0.2 exec is unchanged; an inline prompt over limits.max_prompt is refused
# with the upload hint; a 1 MiB prompt sent by upload reaches the agent (on
# stdin) and the turn succeeds; a 64 MiB streamed upload interrupted
# mid-chunk resumes at the daemon's offset and commits byte-identical, no
# temp left; an upload past the instance's storage limit stops mid-stream;
# auto-wake resumes a hibernated instance for an exec that asks; a durable
# exec survives its client's disconnect and is re-attached (replay from 0
# and from an offset).
# Creates: mktemp dir, cgroup /sys/fs/cgroup/pelican-test-dxlimits-<pid>,
# user ptsb<pid>; removes exactly those. No real API is called.
# SKIP (exit 0) when not root or node, claude or python3 is missing.
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_dx_limits: no binary at $PELICAN" >&2; exit 2; }
MOCK="$repo/tests/e2e/a2_agent_mock.js"
CLIENT="$repo/tests/e2e/dx_limits_client.py"
[[ $(id -u) -eq 0 ]] || { echo "1..0 # SKIP needs root"; exit 0; }
command -v node >/dev/null && command -v claude >/dev/null && command -v python3 >/dev/null || { echo "1..0 # SKIP needs node, claude, python3"; exit 0; }
CL="$(readlink -f "$(command -v claude)")"

work="$(mktemp -d /tmp/pelican-dxlimits-XXXX)"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
SOCK="$PELICAN_RUN_DIR/pelican.sock"
logf="$work/daemon-dxlimits.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="/sys/fs/cgroup/pelican-test-dxlimits-$$" cg_ours=0; [[ -e $cg ]] || cg_ours=1
sb="ptsb$$"; sb="${sb:0:31}"; sb_created=0 daemon_pid="" mock_pid=""
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
sb_created=1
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
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then pkill -KILL -u "$sb" 2>/dev/null; sleep 0.2; userdel "$sb" 2>/dev/null; fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
has_all() { local s="$1"; shift; local p; for p in "$@"; do grep -Eq -- "$p" <<<"$s" || return 1; done; }
P()     { timeout 120 "$PELICAN" "$@"; }
D()     { timeout 180 python3 -I "$CLIENT" "$SOCK" "$@"; }
J()     { python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); print(eval(sys.argv[2], {"d": d}))' "$1" "$2" 2>/dev/null; }
echo "# t_dx_limits: work=$work claude=$CL"

PORT=$((22000 + $$ % 20000))
REQLOG="$reqlog" PORT=$PORT STREAM_SECS=1 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
printf 'sk-ant-fake-%s-dxlimits\n' "$$" >"$work/etc/claude.key"; chmod 600 "$work/etc/claude.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "256MiB"
memory_max = "256MiB"
storage_max = "100MiB"

[security]
network = "host"
sandbox_user = "$sb"

[agents]
claude = "$CL"
claude_base_url = "http://127.0.0.1:$PORT"
turn_timeout = "120s"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"

[agents.gateway]
allow_http_loopback = true

[limits]
max_execs_per_connection = 24
max_upload = "128MiB"
proc_ring = "64KiB"
EOF
out="$(P image create host 2>&1)" || { echo "Bail out! image create host: $out"; exit 1; }
(umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi

# --- 1. negotiation: defaults, raised, clamped --------------------------------
h="$(D hello '{}')"
check "hello: features listed; no ask = v0.2 values (max_execs 16, max_prompt 126976, turn_timeout 120s alias)" \
  test "$(J "$h" 'sorted(d["result"]["features"])==["durable","limits","uploads","wake"] and d["result"]["limits"]["max_execs"]==16 and d["result"]["limits"]["max_prompt"]==126976 and d["result"]["limits"]["turn_timeout_ms"]==120000')" = True || diag "$h"
h="$(D hello '{"max_execs":20}')"
check "hello: an ask under the ceiling is granted (20 of 24)" test "$(J "$h" 'd["result"]["limits"]["max_execs"]')" = 20 || diag "$h"
h="$(D hello '{"max_execs":1000,"turn_timeout_ms":99999999999}')"
check "hello: asks over the ceiling are clamped (max_execs 24, turn_timeout 6h)" test "$(J "$h" '(d["result"]["limits"]["max_execs"], d["result"]["limits"]["turn_timeout_ms"])')" = "(24, 21600000)" || diag "$h"
st="$(P status --json 2>&1)"
check "status --json shows the ceilings and features" has_all "$st" '"max_execs_per_connection":24' '"max_upload":134217728' '"features":\[' || diag "${st:0:600}"

P spawn p1 -- sleep infinity >/dev/null 2>&1
out="$(P exec p1 -- echo v02-exec 2>&1)"
check "a v0.2 exec (no hello limits) is unchanged" test "$out" = v02-exec || diag "$out"
r="$(D execs p1 20 '{"max_execs":20}')"
check "20 concurrent execs run on a connection that asked for 20 (v0.2 cap was 16)" test "$(J "$r" '(d["started"], d["refused"])')" = "(20, 0)" || diag "$r"
r="$(D execs p1 22 '{"max_execs":20}')"
check "the 21st and 22nd are refused, naming the cap and the ceiling" has_all "$(J "$r" 'd["refused"]') $(J "$r" 'd["msg"]')" '^2 ' 'max 20' 'max_execs_per_connection = 24' || diag "$r"
out="$(P config set limits.max_execs_per_connection=8 2>&1)"
h="$(D hello '{"max_execs":1000}')"
check "config set lowers the ceiling live: an ask of 1000 now gets 8" test "$(J "$h" 'd["result"]["limits"]["max_execs"]')" = 8 || diag "$out $h"

# --- 2. prompts beyond 124 KiB -------------------------------------------------
P spawn c1 --agent claude >/dev/null 2>&1
head -c 130000 /dev/zero | tr '\0' 'a' >"$work/big-inline.txt"
out="$(P turn c1 "$(cat "$work/big-inline.txt")" 2>&1)"
check "an inline prompt over limits.max_prompt is refused with the upload hint" has_all "$out" 'limits.max_prompt' 'upload' || diag "${out:0:400}"
{ head -c $((1024 * 1024 - 64)) /dev/zero | tr '\0' 'p'; printf '\nMARKER-END-%s\n' "$$"; } >"$work/prompt.txt"
r="$(D prompt c1 "$work/prompt.txt")"
check "a 1 MiB prompt by upload: the turn succeeds" test "$(J "$r" 'd.get("result",{}).get("ok")')" = True || diag "${r:0:800}"
check "a 1 MiB prompt by upload: its last line reached the model (delivered on stdin)" grep -q "MARKER-END-$$" "$reqlog" || diag "$(tail -c 300 "$reqlog")"

# --- 3. streamed upload, resume, quota -----------------------------------------
head -c $((64 * 1024 * 1024)) /dev/urandom >"$work/big.bin"
r="$(D upload p1 data/big.bin "$work/big.bin" $((4 * 1024 * 1024)) 5)"
up="$(J "$r" 'd["upload"]')"
check "a 64 MiB upload: the client vanishes mid-chunk after 20 MiB" test -n "$up" || diag "$r"
r="$(D resume "$up" p1 data/big.bin "$work/big.bin" $((4 * 1024 * 1024)))"
check "resume from a new connection continues at the daemon's offset (20 MiB) and commits" test "$(J "$r" '(d["resumed_at"], d["result"]["size"])')" = "(20971520, 67108864)" || diag "$r"
ws="$PELICAN_DATA_DIR/instances/p1/workspace"
check "the committed file is byte-identical" test "$(sha256sum <"$ws/data/big.bin")" = "$(sha256sum <"$work/big.bin")"
check "no upload temp file is left" test -z "$(find "$ws" -name '.pelican-upload-*')"
r="$(D upload p1 data/big2.bin "$work/big.bin" $((4 * 1024 * 1024)))"
check "a second 64 MiB upload stops mid-stream at the storage limit (limit_reached), temp removed" \
  has_all "$(J "$r" 'd["error"]["code"]') $(J "$r" 'd["error"]["message"]') $(find "$ws" -name '.pelican-upload-*' | wc -l)" '^limit_reached ' 'stopped and removed' ' 0$' || diag "$r"
rm -f "$ws/data/big.bin"

# --- 4. auto-wake ------------------------------------------------------------------
P spawn w1 -- sleep infinity >/dev/null 2>&1
P hibernate w1 >/dev/null 2>&1
r="$(D exec w1 false echo woke)"
check "exec on a hibernated instance without wake: refused as in v0.2" has_all "$(J "$r" 'd["final"]["error"]["message"]')" 'hibernated' || diag "$r"
r="$(D exec w1 true echo woke)"
check "exec with wake: true resumes it and runs" test "$(J "$r" 'd["out"].strip()')" = woke || diag "$r"

# --- 5. durable exec handles ---------------------------------------------------------
r="$(D detach p1 job1 sh -c 'for i in 1 2 3 4 5 6; do echo line$i; sleep 0.4; done')"
check "exec detach answers at once with {instance, proc}" test "$(J "$r" 'd["result"]["proc"]')" = job1 || diag "$r"
sleep 1
r="$(D attach p1 job1 0)"
check "the process survived its client's disconnect; re-attach replays from 0, streams the rest, ends with exit 0" \
  test "$(J "$r" '(d["out"].split(), d["final"]["result"]["exit_code"])')" = "(['line1', 'line2', 'line3', 'line4', 'line5', 'line6'], 0)" || diag "$r"
D detach p1 job2 sh -c 'echo a; sleep 1; echo b' >/dev/null
sleep 2
r="$(D attach p1 job2 2)"
check "re-attach after it ended, from offset 2: only the rest, then its exit status" test "$(J "$r" '(d["out"], d["final"]["result"]["exit_code"])')" = "('b\\n', 0)" || diag "$r"
r="$(D attach p1 job2 0)"
check "an ended process re-attached once is gone (not_found)" test "$(J "$r" 'd["final"]["error"]["code"]')" = not_found || diag "$r"

kill -TERM "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
check "daemon stopped cleanly" bash -c "! kill -0 $daemon_pid 2>/dev/null"
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av '^ ' "$logf" | tail -30)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
