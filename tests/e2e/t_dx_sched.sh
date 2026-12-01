#!/usr/bin/env bash
# dx-sched: [scheduler] policies against a real daemon (root, full rung).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_sched.sh
#
# A /bin/sh text agent (no LLM) that sleeps and prints a nanosecond clock.
# [governor] max_live_turns = 1, so turns queue:
#   1. priority: a blocker turn runs; a priority-0 turn is queued, then a
#      priority-50 one (profile priority); the high one starts first.
#   2. reserved: [scheduler.reserved.team] profile "res" memory 160MiB; an
#      idle program instance of that profile keeps memory.high >= 160MiB
#      while an unreserved idle neighbour is cut toward its floor.
#   3. external: a proposer on a unix socket reverses the turn order (the
#      later turn starts first); then a garbage proposer: status reports
#      garbage, fair-share decides and the turns still run.
# status / metrics name the active policy.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-dxsched-<pid>,
# user ptdxssb<pid> (sandbox); removes exactly those.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_dx_sched: no binary at $PELICAN" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "SKIP: t_dx_sched runs as root"; exit 0; }
command -v python3 >/dev/null || { echo "SKIP: needs python3"; exit 0; }

work="$(mktemp -d /tmp/pelican-dxsched-XXXX)"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon-dxsched.log"
cg="/sys/fs/cgroup/pelican-test-dxsched-$$" cg_ours=0; [[ -e $cg ]] || cg_ours=1
sb="ptdxssb$$"; sb="${sb:0:31}"; sb_created=0 daemon_pid="" prop_pid=""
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
  [[ -n $prop_pid ]] && kill "$prop_pid" 2>/dev/null
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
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
P()     { timeout 40 "$PELICAN" "$@"; }
echo "# t_dx_sched: work=$work"

SOCK="$work/run/sched.sock"
write_config() { # $1 = [scheduler] body, $2 = extra tables
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[host]
memory = "1GiB"

[runtime]
max_active_instances = 16

[instance]
memory_min = "32MiB"
memory_default = "256MiB"
memory_max = "256MiB"
storage_max = "64MiB"

[security]
network = "deny"
sandbox_user = "$sb"

[agents]
turn_timeout = "60s"

[agents.sleeper]
command = "/bin/sh"
args = ["-c", "case \"\$1\" in blocker*) sleep 5;; *) sleep 2;; esac; echo stamp=\$(date +%s%N) \"\$1\"", "sh", "{prompt}"]
protocol = "text"
result = "exit-code"
session_id = "none"

[governor]
max_live_turns = 1
queue_timeout = "120s"

[scheduler]
cooldown = "0s"
$1

[profiles.lo]
priority = 0

[profiles.hi]
priority = 50

[profiles.res]
memory_min = "32MiB"
$2
EOF
}
write_config 'policy = "priority"' ""

out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
(umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi

reload() { write_config "$1" "$2"; P config reload >/dev/null 2>&1 || P reload >/dev/null 2>&1; }
stamp() { sed -n 's/.*stamp=\([0-9]*\).*/\1/p' "$1" | head -1; }

# ---- 1. priority -------------------------------------------------------------
out="$(P status --json 2>&1)"
check "status reports scheduler policy priority" grep -q '"policy":"priority"' <<<"$(tr -d ' \n' <<<"$out")" || diag "$out"
P spawn blk --agent sleeper --profile lo >/dev/null 2>&1 || notok "spawn blk"
P spawn plo --agent sleeper --profile lo >/dev/null 2>&1 || notok "spawn plo"
P spawn phi --agent sleeper --profile hi >/dev/null 2>&1 || notok "spawn phi"
P turn blk "blocker" >"$work/blk.out" 2>&1 & t1=$!
sleep 0.7
P turn plo "low" >"$work/plo.out" 2>&1 & t2=$!
sleep 0.3
P turn phi "high" >"$work/phi.out" 2>&1 & t3=$!
wait "$t1" "$t2" "$t3"
lo=$(stamp "$work/plo.out"); hi=$(stamp "$work/phi.out")
if [[ -n $lo && -n $hi ]]; then
  check "priority: the priority-50 turn queued later ran before the priority-0 one" test "$hi" -lt "$lo" || diag "hi=$hi lo=$lo"
else
  notok "priority: both queued turns ran"; diag "$(cat "$work/plo.out" "$work/phi.out")"; diag "$(tail -15 "$logf")"
fi
out="$(P metrics 2>/dev/null)"
check "metrics name the active policy" grep -q 'pelican_scheduler_policy{policy="priority"} 1' <<<"$out" || diag "$(head -c 600 <<<"$out")"

# ---- 2. reserved -------------------------------------------------------------
reload 'policy = "reserved"' $'[scheduler.reserved.team]\nprofile = "res"\nmemory = "160MiB"'
out="$(P status 2>&1)"
check "status: scheduler policy reserved after a reload" grep -q "scheduler: policy reserved" <<<"$out" || diag "$out"
P spawn rsv --profile res -- /bin/sleep 600 >/dev/null 2>&1 || notok "spawn rsv"
P spawn oth --profile lo -- /bin/sleep 600 >/dev/null 2>&1 || notok "spawn oth"
base="/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$daemon_pid/cgroup")"; base="${base%/runtime}"
high_of() { local f; f="$(find "$base" -path "*/i-$1/memory.high" 2>/dev/null | head -1)"; [[ -n $f ]] && cat "$f"; }
rh="" oh=""
for _ in $(seq 40); do
  rh="$(high_of rsv)"; oh="$(high_of oth)"
  [[ $rh =~ ^[0-9]+$ && $oh =~ ^[0-9]+$ ]] && (( rh >= 160 << 20 && oh < rh )) && break
  sleep 0.5
done
check "reserved: the reserved instance's memory.high holds its 160MiB floor" test "${rh:-0}" -ge $((160 << 20)) 2>/dev/null || diag "rsv high=$rh"
check "reserved: an unreserved idle neighbour gets less than the reserved one" test "${oh:-max}" != max -a "${oh:-0}" -lt "${rh:-0}" 2>/dev/null || diag "oth high=$oh rsv high=$rh"
P destroy rsv >/dev/null 2>&1; P destroy oth >/dev/null 2>&1

# ---- 3. external -------------------------------------------------------------
cat >"$work/proposer.py" <<'PY'
import json, os, socket, sys
path, mode = sys.argv[1], sys.argv[2]
try: os.unlink(path)
except FileNotFoundError: pass
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(path); os.chmod(path, 0o600); s.listen(8)
while True:
    c, _ = s.accept()
    buf = b""
    while b"\n" not in buf:
        d = c.recv(65536)
        if not d: break
        buf += d
    try:
        snap = json.loads(buf.split(b"\n")[0])
        if mode == "garbage":
            c.sendall(b"{\"t\":\"sched.propose\",\"epoch\":\"many\"}\n")
        else:
            # Reverse the queue: the most recent turn first.
            q = sorted(snap["queue"], key=lambda t: t["waited_ms"])
            order = [t["instance"] for t in q]
            c.sendall((json.dumps({"t": "sched.propose", "epoch": snap["epoch"], "turn_order": order,
                                   "weights": {i["id"]: 99999 for i in snap["instances"]}}) + "\n").encode())
    except Exception:
        pass
    c.close()
PY
python3 "$work/proposer.py" "$SOCK" reverse >"$work/prop.log" 2>&1 &
prop_pid=$!
for _ in $(seq 50); do [[ -S $SOCK ]] && break; sleep 0.1; done
reload 'policy = "external"' $'[scheduler.external]\nsocket = "'"$SOCK"$'"\ntimeout = "300ms"'
for _ in $(seq 30); do out="$(P status 2>&1)"; grep -q "external ok" <<<"$out" && break; sleep 0.3; done
check "external: status shows policy external and an accepted proposal" grep -q "scheduler: policy external; external ok" <<<"$out" || diag "$out"
P spawn ex1 --agent sleeper >/dev/null 2>&1 || notok "spawn ex1"
P spawn ex2 --agent sleeper >/dev/null 2>&1 || notok "spawn ex2"
P turn blk "blocker2" >"$work/blk2.out" 2>&1 & t1=$!
sleep 0.7
P turn ex1 "first-queued" >"$work/ex1.out" 2>&1 & t2=$!
sleep 1
P turn ex2 "second-queued" >"$work/ex2.out" 2>&1 & t3=$!
wait "$t1" "$t2" "$t3"
e1=$(stamp "$work/ex1.out"); e2=$(stamp "$work/ex2.out")
if [[ -n $e1 && -n $e2 ]]; then
  check "external: the proposer's order ran the later turn first" test "$e2" -lt "$e1" || diag "e1=$e1 e2=$e2"
else
  notok "external: both turns ran"; diag "$(cat "$work/ex1.out" "$work/ex2.out")"
fi
kill "$prop_pid" 2>/dev/null; wait "$prop_pid" 2>/dev/null
python3 "$work/proposer.py" "$SOCK" garbage >"$work/prop2.log" 2>&1 &
prop_pid=$!
for _ in $(seq 30); do out="$(P status 2>&1)"; grep -q "external garbage" <<<"$out" && break; sleep 0.3; done
check "external: a garbage proposal is refused and fair-share decides" grep -q "external garbage .*fair-share decides" <<<"$out" || diag "$out"
P turn ex1 "after-garbage" >"$work/ex3.out" 2>&1; rc=$?
check "external: turns still run under the fallback" test $rc -eq 0 -a -n "$(stamp "$work/ex3.out")" || diag "$(cat "$work/ex3.out")"
kill "$prop_pid" 2>/dev/null; wait "$prop_pid" 2>/dev/null; prop_pid=""
for _ in $(seq 20); do out="$(P status 2>&1)"; grep -q "external unreachable" <<<"$out" && break; sleep 0.3; done
check "external: a vanished proposer shows unreachable" grep -q "external unreachable" <<<"$out" || diag "$out"
check "daemon still alive" kill -0 "$daemon_pid"

echo "1..$n"
[[ $failed -eq 0 ]]
