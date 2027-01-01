#!/usr/bin/env bash
# c6: daemon + client end to end.
# Root: start the daemon in the background with a temp data dir, check
# status/list/emit/await, socket mode, SIGHUP, SIGTERM cleanup.
# Rootless: as uid 65534 (setpriv) with XDG temp dirs: starts, status works.
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }

if [[ $(id -u) -ne 0 ]]; then
  echo "skip: needs root (runs a rootless leg via setpriv)"; exit 0
fi

work="$(mktemp -d /tmp/pelican-c6-e2e.XXXXXX)"
cg="/sys/fs/cgroup/pelican-test-c6-$$"
rl_pid="" root_pid="" cg_created=0
cleanup() {
  [[ -n "$root_pid" ]] && kill "$root_pid" 2>/dev/null || true
  [[ -n "$rl_pid" ]] && kill "$rl_pid" 2>/dev/null || true
  sleep 0.2
  if [[ $cg_created -eq 1 && -d "$cg" ]]; then
    find "$cg" -depth -type d -exec rmdir {} \; 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# ---------------- root ----------------
export PELICAN_RUN_DIR="$work/root/run" PELICAN_DATA_DIR="$work/root/data" PELICAN_CONFIG_DIR="$work/root/etc"
# Keep any cgroup work away from the real /sys/fs/cgroup/pelican.
# The daemon creates $cg itself (--cgroup-root); recorded only if absent now.
[[ ! -e "$cg" ]] && cg_created=1

out="$("$PELICAN" status 2>&1)" && fail "status should fail with no daemon"
[[ "$out" == *"daemon is not running"* ]] || fail "unfriendly message: $out"

"$PELICAN" daemon --cgroup-root "$cg" >"$work/start.out" 2>&1 || { cat "$work/start.out" "$PELICAN_RUN_DIR/pelican.log" 2>/dev/null; fail "daemon start"; }
root_pid="$(cat "$PELICAN_RUN_DIR/pelican.pid")"
[[ -S "$PELICAN_RUN_DIR/pelican.sock" ]] || fail "no socket"
mode="$(stat -c %a "$PELICAN_RUN_DIR/pelican.sock")"
# security.socket_group is opt-in and this config leaves the key out, so the
# socket is the owner's alone. A group named pelican on the host does not
# change that: it only matters if this daemon's config names it.
want=600
[[ "$mode" == "$want" ]] || fail "socket mode $mode, want $want"

st="$("$PELICAN" status)" || fail "status: $st"
echo "$st"
[[ "$st" == *"daemon:  running (pid $root_pid"* ]] || fail "status daemon line"
[[ "$st" == *"mode:    root"* ]] || fail "status mode"
for k in "rung:" "budget:" "used:" "active:"; do [[ "$st" == *"$k"* ]] || fail "status lacks $k"; done
"$PELICAN" status --json | grep -q '"mode":"root"' || fail "status --json"

# list: a table once the instance registry exists, else a clear not_implemented (exit 2).
set +e; ls_out="$("$PELICAN" list 2>&1)"; ls_rc=$?; set -e
echo "$ls_out"
if [[ $ls_rc -eq 0 ]]; then
  [[ "$ls_out" == NAME*STATE*MEM*"LAST ACTIVE"* ]] || fail "list header: $ls_out"
else
  [[ $ls_rc -eq 2 && "$ls_out" == *"instance:"*"not implemented"* ]] || fail "list error unclear (rc $ls_rc): $ls_out"
fi

# emit -> await round trip through the daemon.
"$PELICAN" await 'e2e.*' --timeout 5s >"$work/await.out" 2>&1 &
aw=$!
sleep 0.3
"$PELICAN" emit e2e.done '{"ok":true}' | grep -q "delivered=1" || fail "emit not delivered"
wait "$aw" || fail "await rc"
grep -q '"topic":"e2e.done"' "$work/await.out" || fail "await output: $(cat "$work/await.out")"
set +e; "$PELICAN" await nothing --timeout 100ms 2>/dev/null; rc=$?; set -e
[[ $rc -eq 124 ]] || fail "await timeout rc $rc"

# Second start refuses.
set +e; again="$("$PELICAN" daemon --cgroup-root "$cg" 2>&1)"; rc=$?; set -e
[[ $rc -ne 0 && "$again" == *"already running"* ]] || fail "second daemon: $again"

# SIGHUP changes nothing (logged, daemon stays up).
kill -HUP "$root_pid"; sleep 0.3
grep -q "Config changes need a daemon restart" "$PELICAN_RUN_DIR/pelican.log" || fail "SIGHUP not handled"
"$PELICAN" status >/dev/null || fail "daemon died on SIGHUP"

# SIGTERM = graceful stop, socket and pid file removed.
kill -TERM "$root_pid"
for _ in $(seq 50); do kill -0 "$root_pid" 2>/dev/null || break; sleep 0.1; done
kill -0 "$root_pid" 2>/dev/null && fail "daemon still running after SIGTERM"
root_pid=""
[[ ! -e "$PELICAN_RUN_DIR/pelican.sock" && ! -e "$PELICAN_RUN_DIR/pelican.pid" ]] || fail "stale socket/pid after stop"
grep -q "stopped" "$PELICAN_RUN_DIR/pelican.log" || fail "no graceful stop in log"

stop_root() {
  kill -TERM "$root_pid"
  for _ in $(seq 50); do kill -0 "$root_pid" 2>/dev/null || break; sleep 0.1; done
  kill -0 "$root_pid" 2>/dev/null && fail "daemon still running after SIGTERM"
  root_pid=""
}

# Startup race: two concurrent starts give exactly one daemon (flock).
set +e
"$PELICAN" daemon --cgroup-root "$cg" >"$work/race1.out" 2>&1 & r1=$!
"$PELICAN" daemon --cgroup-root "$cg" >"$work/race2.out" 2>&1 & r2=$!
wait $r1; rc1=$?; wait $r2; rc2=$?
set -e
root_pid="$(cat "$PELICAN_RUN_DIR/pelican.pid")"
(( (rc1 == 0) + (rc2 == 0) == 1 )) || fail "race: rc1=$rc1 rc2=$rc2 $(cat "$work"/race*.out)"
cat "$work"/race*.out | grep -q "already running" || fail "race: loser did not say already running"
"$PELICAN" status >/dev/null || fail "race: winner not serving"

# Cleanup removes only the inode it bound: a file swapped in survives.
mv "$PELICAN_RUN_DIR/pelican.sock" "$work/moved.sock"
echo keep >"$PELICAN_RUN_DIR/pelican.sock"
stop_root
[[ "$(cat "$PELICAN_RUN_DIR/pelican.sock")" == keep ]] || fail "daemon unlinked a socket path it did not create"

# A non-socket at the socket path is refused, not removed.
set +e; ns="$("$PELICAN" daemon --cgroup-root "$cg" 2>&1)"; rc=$?; set -e
[[ $rc -ne 0 ]] || { root_pid="$(cat "$PELICAN_RUN_DIR/pelican.pid")"; fail "started over a regular file"; }
grep -q "not a socket" "$PELICAN_RUN_DIR/pelican.log" || fail "no 'not a socket' message: $ns"
[[ -f "$PELICAN_RUN_DIR/pelican.sock" ]] || fail "regular file at socket path was removed"
rm -f "$PELICAN_RUN_DIR/pelican.sock" "$work/moved.sock"

# ---------------- rootless ----------------
if ! command -v setpriv >/dev/null; then echo "skip rootless: no setpriv"; exit 0; fi
rl="$work/rl"
mkdir -p "$rl/run" "$rl/home"
cp "$PELICAN" "$rl/pelican"
chmod 755 "$work" "$rl" "$rl/pelican"
chown -R 65534:65534 "$rl/run" "$rl/home"
chmod 700 "$rl/run"
as_nobody() {
  env -i PATH=/usr/bin:/bin HOME="$rl/home" XDG_RUNTIME_DIR="$rl/run" \
    XDG_DATA_HOME="$rl/home/data" XDG_CONFIG_HOME="$rl/home/config" \
    setpriv --reuid 65534 --regid 65534 --clear-groups "$@"
}
as_nobody "$rl/pelican" daemon >"$work/rl.out" 2>&1 || { cat "$work/rl.out" "$rl/run/pelican/pelican.log" 2>/dev/null; fail "rootless daemon start"; }
rl_pid="$(cat "$rl/run/pelican/pelican.pid")"
[[ "$(stat -c %u "$rl/run/pelican/pelican.sock")" == 65534 ]] || fail "rootless socket owner"
[[ "$(stat -c %a "$rl/run/pelican/pelican.sock")" == 600 ]] || fail "rootless socket mode"
st="$(as_nobody "$rl/pelican" status)" || fail "rootless status: $st"
echo "$st"
[[ "$st" == *"mode:    rootless"* ]] || fail "rootless mode"
as_nobody "$rl/pelican" emit rl.ok | grep -q "seq=" || fail "rootless emit"
# The client trusts only a daemon running as root or as itself: root refuses
# to talk to a daemon owned by uid 65534 (SO_PEERCRED, before any request).
set +e; ur="$(PELICAN_SOCKET="$rl/run/pelican/pelican.sock" "$PELICAN" status 2>&1)"; rc=$?; set -e
[[ $rc -ne 0 && "$ur" == *"runs as another user"* ]] || fail "root client trusted a uid-65534 daemon: $ur"
kill -TERM "$rl_pid"
for _ in $(seq 50); do kill -0 "$rl_pid" 2>/dev/null || break; sleep 0.1; done
kill -0 "$rl_pid" 2>/dev/null && fail "rootless daemon still running"
rl_pid=""
[[ ! -e "$rl/run/pelican/pelican.sock" ]] || fail "rootless stale socket"
echo "ok"
