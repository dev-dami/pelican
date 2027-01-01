#!/bin/bash
# Refusals that come before anything is touched, against a real daemon:
# resume on a full server leaves the peck asleep with its saved services, and
# an old peck's service still running after a daemon restart is left alone.
# No Claude and no API call. Needs root and a writable cgroup2; else SKIP.
set -u
cd "$(dirname "$0")/../.." || exit 1
. tests/e2e/safe.sh

skip() {
    echo "SKIP: $*"
    exit 0
}
[ "$(id -u)" = 0 ] || skip "needs root"
[ -w /sys/fs/cgroup/cgroup.procs ] || skip "needs a writable cgroup2"
BIN=${PELICAN:-$PWD/zig-out/bin/pelican}
[ -x "$BIN" ] || skip "build first: zig build"

work=$(mktemp -d /tmp/pelican-late.XXXXXX) || exit 1
chmod 755 "$work"
cg=/sys/fs/cgroup/pelican-test-late-$$
export PELICAN_CONFIG_DIR=$work/config PELICAN_DATA_DIR=$work/data PELICAN_RUN_DIR=$work/run
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[runtime]
max_active_instances = 1

[host]
memory = "1GiB"
swap = "0"

[instance]
memory_default = "128MiB"
memory_max = "256MiB"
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
    "$BIN" daemon --foreground --cgroup-root "$cg" >>"$work/daemon.log" 2>&1 </dev/null &
    daemon=$!
    for _ in $(seq 100); do
        P status >/dev/null && return 0
        sleep 0.1
    done
    echo "FAIL: daemon did not start"
    tail -20 "$work/daemon.log"
    exit 1
}
has() { case $1 in *"$2"*) return 0 ;; *)
    echo "    got: $1"
    return 1
    ;;
esac }
state() { P list | awk -v n="$1" '$1==n'; }
full="This server is full."

start_daemon
inst=$PELICAN_DATA_DIR/instances/a
saved=$inst/procs/_resume.json
check "build the minimal image" eval 'P image create minimal >/dev/null'
check "spawn two pecks" eval 'P spawn a --agent claude --image minimal >/dev/null && P spawn b --agent claude --image minimal >/dev/null'
check "a runs a service" eval 'P proc start a web --restart always -- sleep 600 >/dev/null'
check "a is put to sleep" eval 'P hibernate a >/dev/null'
check "its service is saved" test -s "$saved"
before=$(cat "$saved" 2>/dev/null)
check "b takes the only slot" eval 'P proc start b one -- sleep 600 >/dev/null'

r=$(P resume a)
rc=$?
check "resume on a full server fails" test "$rc" != 0
check "and says the server is full" has "$r" "$full"
check "a is still asleep" has "$(state a)" evicted
check "the user's hold stays" test -e "$inst/agent.hibernated"
check "the saved service stays, unchanged" test "$(cat "$saved" 2>/dev/null)" = "$before"

# The same through the command `pelican run` uses to wake a peck.
P proc kill b one >/dev/null
sleep 2
check "a peck for the client verbs" eval 'P peck open late1 >/dev/null && P proc start peck-late1 web --restart always -- sleep 600 >/dev/null'
check "it is put to sleep" eval 'P hibernate peck-late1 >/dev/null'
check "b takes the slot again" eval 'P proc start b one -- sleep 600 >/dev/null'
r=$(P peck open late1)
rc=$?
check "peck open on a full server fails" test "$rc" != 0
check "and says why, not just that it is asleep" has "$r" "$full"

P proc kill b one >/dev/null
sleep 2
check "with room, resume works" eval 'P resume a >/dev/null'
pid=$(head -n 1 "$cg/i-a/p-web/cgroup.procs" 2>/dev/null)
check "and the saved service is back" test -n "$pid"
check "the hold is gone" test ! -e "$inst/agent.hibernated"

# The daemon dies; the peck's record now holds something removed, as one made
# by an older Pelican would.
kill -KILL "$daemon"
wait "$daemon" 2>/dev/null
daemon=
old='{"v":2,"session":"default","agent":"claude","hooks":"{}"}'
mkdir -p "$inst/sessions"
printf '%s' "$old" >"$inst/sessions/default.json"
start_daemon
check "the old peck's service still runs, same pid" eval \
    '[ -n "$pid" ] && grep -qx "$pid" "$cg/i-a/p-web/cgroup.procs"'
check "it is not re-adopted" eval '! P proc ls a | grep -q "web"'
check "the log names the peck and what to do" eval \
    'grep -q "left running, not re-adopted: peck .a.: .*pelican rm" "$work/daemon.log"'
check "its record is unchanged" test "$(cat "$inst/sessions/default.json")" = "$old"
check "rm removes it" eval 'P rm a >/dev/null || P destroy a >/dev/null'
check "and stops the service" eval '! kill -0 "$pid" 2>/dev/null'

# A turn for a removed named session, with a fine default one: refused before
# the sleeping peck is woken. A clean daemon stop puts it to sleep (no hold).
inst=$PELICAN_DATA_DIR/instances/n
saved=$inst/procs/_resume.json
check "spawn a peck with a service" eval 'P spawn n --agent claude --image minimal >/dev/null && P proc start n web --restart always -- sleep 600 >/dev/null'
kill "$daemon"
wait "$daemon" 2>/dev/null
daemon=
mkdir -p "$inst/sessions"
printf '%s' '{"v":2,"session":"review","agent":"claude","hooks":"{}"}' >"$inst/sessions/review.json"
start_daemon
before=$(cat "$saved" 2>/dev/null)
check "it is asleep with its service saved" eval 'has "$(state n)" evicted && [ -s "$saved" ]'
r=$(P turn n --session review --wake hi)
rc=$?
check "a turn for the removed session is refused" eval '[ "$rc" != 0 ] && has "$r" "hooks, which were removed"'
check "the peck is still asleep" has "$(state n)" evicted
check "its saved service is unchanged and not started" eval \
    '[ "$(cat "$saved" 2>/dev/null)" = "$before" ] && [ -z "$(cat "$cg/i-n/p-web/cgroup.procs" 2>/dev/null)" ]'

if [ "$fails" != 0 ]; then
    echo "--- daemon log"
    tail -30 "$work/daemon.log"
    echo "FAIL: $fails check(s)"
    exit 1
fi
echo "PASS: t_pecks_late"
