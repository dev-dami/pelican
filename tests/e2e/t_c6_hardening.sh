#!/usr/bin/env bash
# c6 hardening, end to end (root): a live socket is never replaced, a stale
# one is; untrusted run-dir ancestors and a symlinked log are refused; exec
# fails closed (nothing runs on the host without the opt-in); a duplicate id
# and a silent client are cut off. Rootless leg: exec refused the same way.
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }

if [[ $(id -u) -ne 0 ]]; then
  echo "skip: needs root (runs a rootless leg via setpriv)"; exit 0
fi

work="$(mktemp -d /tmp/pelican-c6-hard.XXXXXX)"
chmod 755 "$work"
dpid="" lpid=""
cleanup() {
  [[ -n "$dpid" ]] && kill -TERM "$dpid" 2>/dev/null || true
  [[ -n "$lpid" ]] && kill -KILL "$lpid" 2>/dev/null || true
  sleep 0.3
  [[ -n "$dpid" ]] && kill -KILL "$dpid" 2>/dev/null || true
  if [[ ${cg_created:-0} -eq 1 && -d "${cg:-}" ]]; then
    find "$cg" -depth -type d -exec rmdir {} \; 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

export PELICAN_RUN_DIR="$work/run" PELICAN_DATA_DIR="$work/data" PELICAN_CONFIG_DIR="$work/etc"
unset PELICAN_CGROUP_BASE
# Never the real pelican cgroup: a test root this run owns (created by the daemon).
cg="/sys/fs/cgroup/pelican-test-c6h-$$"; cg_created=0; [[ ! -e "$cg" ]] && cg_created=1

stop() {
  kill -TERM "$dpid"
  for _ in $(seq 50); do kill -0 "$dpid" 2>/dev/null || break; sleep 0.1; done
  kill -0 "$dpid" 2>/dev/null && fail "daemon still running after SIGTERM"
  dpid=""
}

# 1. A live listener at the socket path (a daemon that lost its lock) is
#    never replaced.
mkdir -m 700 "$work/run"
python3 -c 'import socket,sys,time
s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(); time.sleep(60)' "$work/run/pelican.sock" &
lpid=$!
for _ in $(seq 50); do [[ -S "$work/run/pelican.sock" ]] && break; sleep 0.05; done
set +e; out="$("$PELICAN" daemon --foreground --cgroup-root "$cg" 2>&1)"; rc=$?; set -e
[[ $rc -ne 0 && "$out" == *"another daemon is running"* ]] || fail "live socket: rc=$rc $out"
ino_live="$(stat -c %i "$work/run/pelican.sock")"
kill -KILL "$lpid"; wait "$lpid" 2>/dev/null || true; lpid=""

# 2. The same path, now stale (nobody listens): replaced.
"$PELICAN" daemon --cgroup-root "$cg" >"$work/start.out" 2>&1 || { cat "$work/start.out" "$work/run/pelican.log"; fail "start over stale socket"; }
dpid="$(cat "$work/run/pelican.pid")"
[[ "$(stat -c %i "$work/run/pelican.sock")" != "$ino_live" ]] || fail "stale socket not replaced"
"$PELICAN" status >/dev/null || fail "status after replacing stale socket"

# 3. exec fails closed: never on the host without the opt-in. With the
#    rung unknown or limits_only it is refused outright; on an isolated rung
#    it needs a running instance (none here). Either way nothing runs.
set +e; ex="$("$PELICAN" exec web -- /bin/sh -c "touch $work/ran" 2>&1)"; rc=$?; set -e
rung="$("$PELICAN" status --json | sed -n 's/.*"rung":"\([a-z_]*\)".*/\1/p')"
case "$rung" in
  unknown|limits_only) [[ $rc -ne 0 && "$ex" == *"exec refused"* ]] || fail "exec not refused (rung $rung): rc=$rc $ex" ;;
  *) [[ $rc -ne 0 ]] || fail "exec succeeded with no instance (rung $rung): $ex" ;;
esac
[[ ! -e "$work/ran" ]] || fail "exec ran on the host"

# 4. Protocol: a duplicate in-flight id gets an id-0 error and the
#    connection closes; a silent client is cut off after the handshake
#    deadline (5 s).
py_dup='import socket,sys,json
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(5)
f=s.makefile("rwb")
def send(o): f.write((json.dumps(o)+"\n").encode()); f.flush()
send({"v":1,"id":1,"method":"hello","params":{"version":1}}); f.readline()
send({"v":1,"id":7,"method":"await","params":{"topic":"never","timeout_ms":10000}})
send({"v":1,"id":7,"method":"await","params":{"topic":"never2"}})
r=json.loads(f.readline()); assert r["id"]==0 and "in flight" in r["error"]["message"], r
assert f.readline()==b"", "connection not closed"
print("dup-ok")'
python3 -c "$py_dup" "$work/run/pelican.sock" | grep -q dup-ok || fail "duplicate id handling"
py_silent='import socket,sys,json,time
s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(10)
t=time.time(); f=s.makefile("rb"); r=json.loads(f.readline())
assert r["id"]==0 and r["error"]["code"]=="timeout", r
assert f.readline()==b""; assert time.time()-t < 9
print("silent-ok")'
python3 -c "$py_silent" "$work/run/pelican.sock" | grep -q silent-ok || fail "silent client not cut off"
"$PELICAN" status >/dev/null || fail "daemon unhealthy after protocol abuse"
stop

# 5. Readiness/startup refusals: symlinked log, untrusted ancestor.
rm -f "$work/run/pelican.log"
ln -s "$work/victim" "$work/run/pelican.log"
set +e; out="$("$PELICAN" daemon --cgroup-root "$cg" 2>&1)"; rc=$?; set -e
[[ $rc -ne 0 ]] || { dpid="$(cat "$work/run/pelican.pid")"; fail "started with a symlinked log"; }
[[ ! -e "$work/victim" ]] || fail "log symlink was followed"
rm -f "$work/run/pelican.log"
mkdir -m 777 "$work/open"
set +e; out="$(PELICAN_RUN_DIR="$work/open/run" "$PELICAN" daemon --foreground --cgroup-root "$cg" 2>&1)"; rc=$?; set -e
[[ $rc -ne 0 && "$out" == *"writable by other users"* ]] || fail "untrusted ancestor accepted: $out"
[[ ! -e "$work/open/run" ]] || fail "created a dir under an untrusted ancestor"

# 6. Rootless: exec refused the same way.
if command -v setpriv >/dev/null; then
  rl="$work/rl"; mkdir -p "$rl/run" "$rl/home"; cp "$PELICAN" "$rl/pelican"; chmod 755 "$rl" "$rl/pelican"
  chown -R 65534:65534 "$rl/run" "$rl/home"; chmod 700 "$rl/run"
  as_nobody() {
    env -i PATH=/usr/bin:/bin HOME="$rl/home" XDG_RUNTIME_DIR="$rl/run" \
      XDG_DATA_HOME="$rl/home/data" XDG_CONFIG_HOME="$rl/home/config" \
      setpriv --reuid 65534 --regid 65534 --clear-groups "$@"
  }
  as_nobody "$rl/pelican" daemon >"$work/rl.out" 2>&1 || { cat "$work/rl.out"; fail "rootless start"; }
  dpid="$(cat "$rl/run/pelican/pelican.pid")"
  set +e; ex="$(as_nobody "$rl/pelican" exec web -- /bin/true 2>&1)"; rc=$?; set -e
  [[ $rc -ne 0 ]] || fail "rootless exec ran: $ex"
  stop
fi
echo ok
