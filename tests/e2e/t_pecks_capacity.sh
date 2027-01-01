#!/bin/bash
# The capacity check: hard per-peck memory caps and a full-server refusal.
# One slot: the second peck's first process is refused at once, the first
# peck still takes a second process, and a freed slot is usable. A process
# allocating past the cap is OOM-killed by the kernel; the daemon and the
# files survive. A restart with a lower host.memory kills nothing.
# Needs root and a writable cgroup2; else SKIP.
set -u
cd "$(dirname "$0")/../.." || exit 1
. tests/e2e/safe.sh

skip() {
    echo "SKIP: $*"
    exit 0
}
[ "$(id -u)" = 0 ] || skip "needs root"
[ -w /sys/fs/cgroup/cgroup.procs ] || skip "needs a writable cgroup2"
BIN=${PELICAN_BIN:-$PWD/zig-out/bin/pelican}
[ -x "$BIN" ] || skip "build first: zig build"

work=$(mktemp -d /tmp/pelican-capacity.XXXXXX) || exit 1
cg=/sys/fs/cgroup/pelican-test-capacity-$$
export PELICAN_CONFIG_DIR=$work/config PELICAN_DATA_DIR=$work/data PELICAN_RUN_DIR=$work/run
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
printf 'sk-ant-mock-capacity\n' >"$work/key"
chmod 600 "$work/key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[runtime]
max_active_instances = 1

[host]
memory = "1GiB"
swap = "0"

[instance]
memory_default = "128MiB"
memory_max = "256MiB"

[agents]
creds.anthropic_api_key_file = "$work/key"
EOF

daemon=
fails=0
check() { # check <what> <command...>
    local what=$1
    shift
    if "$@"; then echo "ok: $what"; else
        echo "FAIL: $what"
        fails=$((fails + 1))
    fi
}
cleanup() {
    if [ -n "$daemon" ]; then
        kill "$daemon" 2>/dev/null
        wait "$daemon" 2>/dev/null
    fi
    if [ -d "$cg" ]; then
        echo 1 >"$cg/cgroup.kill" 2>/dev/null
        sleep 0.5
        find "$cg" -depth -type d -exec rmdir {} \; 2>/dev/null
    fi
    rm -rf "$work"
}
trap cleanup EXIT

P() { timeout 60 "$BIN" "$@" 2>&1; }
start_daemon() {
    "$BIN" daemon --foreground --cgroup-root "$cg" >>"$work/daemon.log" 2>&1 &
    daemon=$!
    for _ in $(seq 100); do
        P status >/dev/null && break
        sleep 0.1
    done
    P status >/dev/null || {
        echo "FAIL: daemon did not start"
        tail -20 "$work/daemon.log"
        exit 1
    }
}
start_daemon

has() { case $1 in *"$2"*) return 0 ;; *)
    echo "    got: $1"
    return 1
    ;;
esac }
full="This server is full. Stop a running peck or wait for one to finish, then try again."

check "build the minimal image" eval 'P image create minimal >/dev/null'
check "spawn two empty pecks (no slot used)" eval 'P spawn a >/dev/null && P spawn b >/dev/null'
check "first process in a" eval 'P proc start a one -- sleep 600 >/dev/null'
r=$(P proc start b one -- sleep 600)
check "b's first process is refused at once" has "$r" "$full"
check "a takes a second process" eval 'P proc start a two -- sleep 600 >/dev/null'
check "a's cap is enforced" test "$(cat "$cg"/i-a/memory.max 2>/dev/null)" = $((128 << 20))
P proc kill a one >/dev/null
P proc kill a two >/dev/null
ok=
for _ in $(seq 50); do
    r=$(P proc start b one -- sleep 600) && { ok=1; break; }
    sleep 0.2
done
check "the freed slot is usable" test -n "$ok" || echo "    got: $r"
P proc kill b one >/dev/null
sleep 2

# Bounded allocation past the cap (at most 300 MiB, cap 128 MiB, no swap).
check "write a file into a" eval 'echo keep | P write a keep.txt >/dev/null'
before=$(awk '$1=="oom_kill"{print $2}' "$cg/memory.events")
P await a.failed --count 1 --timeout 40s --json >"$work/failed.jsonl" 2>&1 &
waiter=$!
sleep 0.5
check "start a process that allocates past the cap" eval \
    'P proc start a hog -- sh -c "x=\$(head -c 300000000 /dev/zero | tr \"\\0\" a); sleep 60" >/dev/null'
wait "$waiter"
after=$(awk '$1=="oom_kill"{print $2}' "$cg/memory.events")
check "the kernel counted an oom_kill ($before -> $after)" test "${after:-0}" -gt "${before:-0}"
r=$(cat "$work/failed.jsonl")
check "the peck is reported as out of memory" has "$r" "This peck reached its memory limit of 128 MiB and stopped."
check "the daemon survived" eval 'P status >/dev/null'
r=$(P read a keep.txt)
check "the workspace file is kept" has "$r" keep

# A daemon killed and restarted with a lower host.memory while a peck runs:
# the peck goes on, nothing new starts, and the lower limit waits until it fits.
r=$(P peck open restart)
check "open a peck" has "$r" '"id":"restart"'
r=$(P proc start peck-restart hold -- sh -c 'x=$(head -c 60000000 /dev/zero | tr "\0" a); sleep 600')
check "a program in it holds about 57 MiB" has "$r" running
used() { cat "$cg/i-peck-restart/memory.current"; }
for _ in $(seq 100); do [ "$(used)" -gt $((55 << 20)) ] && break; sleep 0.2; done
sleep 1
held=$(cat "$cg"/i-peck-restart/p-hold/cgroup.procs)
check "it holds more than the new host.memory ($(used))" test "$(used)" -gt $((48 << 20))
kill -9 "$daemon"
wait "$daemon" 2>/dev/null
sed -i -e 's/^memory = "1GiB"/memory = "48MiB"/' -e 's/^memory_default = .*/memory_default = "32MiB"/' \
    -e 's/^memory_max = .*/memory_max = "40MiB"/' "$PELICAN_CONFIG_DIR/pelican.toml"
start_daemon
check "the peck's processes are the ones that ran before" test "$(cat "$cg"/i-peck-restart/p-hold/cgroup.procs 2>/dev/null)" = "$held"
check "none was OOM-killed" test "$(awk '$1=="oom_kill"{print $2}' "$cg/i-peck-restart/memory.events")" = 0
check "the parent's limit is not lowered under it" test "$(cat "$cg/memory.max")" = $((1 << 30))
r=$(grep 'capacity:' "$work/daemon.log")
check "the daemon says which setting is too low" has "$r" "host.memory"
check "and by how much" has "$r" "MiB more than"
r=$(P status)
check "status says so too" has "$r" "nothing new starts until this fits"
check "an empty peck can still be made" eval 'P spawn c >/dev/null'
r=$(P proc start c one -- sleep 600)
check "nothing new starts" has "$r" "host.memory"
check "stop the peck" eval 'P proc kill peck-restart hold >/dev/null'
ok=
for _ in $(seq 50); do
    r=$(P proc start c one -- sleep 600) && { ok=1; break; }
    sleep 0.2
done
check "then a new process starts" test -n "$ok" || echo "    got: $r"
check "and the new host.memory is in force" test "$(cat "$cg/memory.max")" = $((48 << 20))

if [ "$fails" != 0 ]; then
    echo "--- daemon log"
    tail -30 "$work/daemon.log"
    echo "FAIL: $fails check(s)"
    exit 1
fi
echo "PASS: t_pecks_capacity"
