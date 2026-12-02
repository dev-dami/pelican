#!/usr/bin/env bash
# p6-iso: [isolation] backend = "extension:<name>" against a real root daemon
# (ADR 0002 §9). The example backend (tests/e2e/p6_iso_setsid.sh) runs each
# process with plain setsid in the cgroup the daemon gave it.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_p6_iso.sh   # root only (TAP skip otherwise)
#
# Checks: status and doctor name the backend and its caps; spawn, exec and
# destroy go through the helper; every process (setsid escapes included)
# lands in the instance cgroup as the sandbox user; destroy (cgroup.kill)
# leaves nothing; no own netns -> seccomp denies sockets and a network with
# mode "isolated" is refused; a helper claiming a netns it does not have is
# not believed; a helper refusal refuses the spawn and leaves the cgroup empty.
# r207 (p6-iso-r1): no migration out of the helper's cgroup, the workload env
# reaches only the workload, a leaked fd 3 is dead, and a rootless daemon
# refuses the backend.
# r213 (p6-iso-r2): every helper is the sandbox user with no capabilities
# (privileged = true is refused at load), unix_sockets is refused, a helper
# that does not ack the env with env_ok is refused and its leaf killed.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_p6_iso: no binary at $PELICAN" >&2; exit 2; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

n=0 failed=0
ok() { n=$((n + 1)); echo "ok $n - $*"; }
nok() { n=$((n + 1)); failed=1; echo "not ok $n - $*"; }
skip() { n=$((n + 1)); echo "ok $n - # SKIP $*"; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else nok "$what"; fi; }
P() { timeout 60 "$PELICAN" "$@"; }

if [[ $(id -u) -ne 0 ]]; then
  skip "needs root (a cgroup tree and a sandbox user)"
  echo "1..$n"; exit 0
fi

mark="p6isomark-$$"
O="/sys/fs/cgroup/pelican-test-p6-iso-$$"
sb="ptp6iso$$"; sb="${sb:0:31}"
W="" H="" DUMP="" DP="" sb_created=0 O_created=0

start_daemon() {
  "$PELICAN" daemon --foreground --cgroup-root "$O/base" >>"$W/daemon.log" 2>&1 &
  DP=$!
  for _ in $(seq 100); do "$PELICAN" status >/dev/null 2>&1 && return 0; kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done
  echo "# daemon did not come up:"; tail -n 20 "$W/daemon.log" | sed 's/^/#   /'
  return 1
}
stop_daemon() {
  [[ -n "$DP" ]] && { kill "$DP" 2>/dev/null; for _ in $(seq 100); do kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done; kill -9 "$DP" 2>/dev/null; wait "$DP" 2>/dev/null; }
  DP=""
}
cleanup() {
  stop_daemon
  pkill -KILL -f "$mark" 2>/dev/null
  if [[ $O_created -eq 1 ]]; then
    find "$O" -depth -type d -exec sh -c 'echo 1 > "$1/cgroup.kill" 2>/dev/null; rmdir "$1" 2>/dev/null' _ {} \; 2>/dev/null
    rmdir "$O" 2>/dev/null
  fi
  if [[ $sb_created -eq 1 ]]; then
    pkill -KILL -u "$sb" 2>/dev/null; sleep 0.2
    userdel "$sb" 2>/dev/null || echo "# t_p6_iso: could not delete user $sb" >&2
  fi
  [[ -n "$W" ]] && rm -rf "$W"
  [[ -n "$H" ]] && rm -rf "$H"
  [[ -n "$DUMP" ]] && rm -rf "$DUMP"
}
trap cleanup EXIT

useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" 2>/dev/null && sb_created=1
[[ $sb_created -eq 1 ]] || { nok "useradd $sb"; echo "1..$n"; exit 1; }
mkdir "$O" 2>/dev/null && O_created=1
[[ $O_created -eq 1 ]] || { skip "cannot create $O"; echo "1..$n"; exit 0; }
echo "+cpu +memory +pids" >"$O/cgroup.subtree_control"
echo 256M >"$O/memory.max" 2>/dev/null

W="$(mktemp -d /tmp/pelican-p6iso-XXXXXX)"
H="$(mktemp -d /tmp/pelican-p6iso-helper-XXXXXX)"
chmod 755 "$H"
DUMP="$(mktemp -d /tmp/pelican-p6iso-dump-XXXXXX)"; chmod 1777 "$DUMP"
install -m 755 "$here/p6_iso_setsid.sh" "$H/iso-setsid"
export PELICAN_CONFIG_DIR="$W/c" PELICAN_DATA_DIR="$W/d" PELICAN_RUN_DIR="$W/r"
mkdir -p "$W/c/extensions.d" "$W/d" "$W/r"; chmod 700 "$W" "$W/d" "$W/r"; chmod 755 "$W/c" "$W/c/extensions.d"

write_config() { # $1 = extra [extensions.setsid] lines
  cat >"$W/c/pelican.toml" <<EOF
# p6-iso e2e
[host]
memory = "512MiB"

[runtime]
max_active_instances = 4

[instance]
memory_default = "64MiB"
memory_min = "16MiB"
memory_max = "128MiB"

[security]
sandbox_user = "$sb"
network = "deny"

[isolation]
backend = "extension:setsid"

[networks.open]
mode = "isolated"

[networks.unix]
mode = "deny"
unix_sockets = true
EOF
  chmod 644 "$W/c/pelican.toml"
  printf '[extensions.setsid]\ncommand = ["%s"]\ntimeout = "3s"\n%s\n' "$H/iso-setsid" "${1:-}" >"$W/c/extensions.d/setsid.toml"
  chmod 644 "$W/c/extensions.d/setsid.toml"
}

procs_of() { find "$1" -name cgroup.procs -exec cat {} + 2>/dev/null; }

# ---- run 1: the honest setsid backend -----------------------------------------
write_config "env = { ISO_DUMP_ENV = \"$DUMP/pre.env\", ISO_KEEP_FD3 = \"1\" }"
if ! start_daemon; then
  nok "daemon starts with [isolation] backend = extension:setsid"
  echo "1..$n"; exit 1
fi
ok "daemon starts with [isolation] backend = extension:setsid"
st="$(P status 2>&1)"
check "status: isolation backend extension:setsid, caps none" grep -q "isolation backend: extension:setsid: caps none" <<<"$st"
grep "isolation backend" <<<"$st" | sed 's/^/# /'
doc="$(P doctor 2>&1)"
check "doctor: reports the backend and its caps" grep -q "extension:setsid: caps none" <<<"$doc"

out="$(P spawn a1 -- /bin/sh -c "sleep 1000 & sleep 1000; : $mark" 2>&1)"; rc=$?
check "spawn a1 through the helper" [ $rc -eq 0 ]
[[ $rc -eq 0 ]] || echo "$out" | sed 's/^/# /'
sleep 0.5
G="$O/base/i-a1"
pids="$(procs_of "$G")"
check "a1: processes are in the instance cgroup $G" [ -n "$pids" ]
allin=1; allsb=1; uid="$(id -u "$sb")"
for p in $pids; do
  grep -q "pelican-test-p6-iso-$$/base/i-a1" "/proc/$p/cgroup" 2>/dev/null || allin=0
  [[ "$(awk '/^Uid:/{print $2}' "/proc/$p/status" 2>/dev/null)" == "$uid" ]] || allsb=0
done
check "a1: every process's /proc/<pid>/cgroup is under i-a1" [ $allin -eq 1 ]
check "a1: every process runs as the sandbox user ($sb)" [ $allsb -eq 1 ]
helper_left=0
for p in $pids; do tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null | grep -q iso-setsid && helper_left=1; done
check "a1: the helper exec'd the workload (no helper shell left)" [ $helper_left -eq 0 ]

out="$(P exec a1 -- id -u 2>&1)"
check "exec a1 -- id -u runs as the sandbox user" [ "$(tr -d '\r\n' <<<"$out")" = "$uid" ]
[[ "$(tr -d '\r\n' <<<"$out")" = "$uid" ]] || echo "$out" | sed 's/^/# /'
out="$(P exec a1 -- cat /proc/self/cgroup 2>&1)"
check "exec a1: cgroup namespace rooted at the exec's own leaf (0::/)" grep -qx "0::/" <<<"$out"
# r207 #1: nothing inside can migrate out (cgroupns + nsdelegate, sandbox uid).
out="$(P exec a1 -- sh -c "if (echo \$\$ > $G/cgroup.procs) 2>/dev/null; then echo MOVED; else echo STAYED; fi" 2>&1)"
check "exec a1: writing its pid to the instance's cgroup.procs fails" grep -qx STAYED <<<"$out"
out="$(P exec a1 -- sh -c "if (echo \$\$ > $O/base/cgroup.procs) 2>/dev/null; then echo MOVED; else echo STAYED; fi" 2>&1)"
check "exec a1: writing its pid to the base's cgroup.procs fails" grep -qx STAYED <<<"$out"
check "the sandbox user owns nothing in cgroupfs" bash -c '[ -z "$(find "$1" -user "$2" 2>/dev/null | head -n 1)" ]' _ "$O" "$sb"
# r207 #2: the client's env reaches the workload only (after go).
out="$(P exec a1 -- printenv HOME 2>&1)"
check "exec a1: the workload gets its env (HOME=/workspace) after go" grep -qx /workspace <<<"$out"
check "the helper's own env never had the workload env (HOME=/workspace)" bash -c '[ -s "$1.join" ] && ! grep -q "^HOME=/workspace" "$1.launch" "$1.join"' _ "$DUMP/pre.env"
# r207 #7: this helper leaks fd 3 into the workload (ISO_KEEP_FD3): it is dead.
# The helper execs the workload right after its env_ok; the daemon shuts the
# socket down once it has read that ack, so give it a moment before probing.
out="$(P exec a1 -- sh -c 'sleep 1; [ -e /proc/self/fd/3 ] && echo has3; (echo x >&3) 2>/dev/null; echo "w=$?"; timeout 2 cat <&3; echo "r=$?"' 2>&1)"
echo "$out" | sed 's/^/# /'
check "a leaked fd 3 is dead: writes fail" bash -c 'grep -qx has3 <<<"$1" && ! grep -qx "w=0" <<<"$1"' _ "$out"
check "a leaked fd 3 is dead: reads see EOF at once" grep -qx "r=0" <<<"$out"
out="$(P exec a1 -- pwd 2>&1)"
check "exec a1: cwd is the instance workspace" grep -q "instances/a1/workspace" <<<"$out"
if command -v python3 >/dev/null; then
  out="$(P exec a1 -- python3 -c "import socket
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM); print('INET-OK')
except OSError as e: print('INET-DENIED', e.errno)
try:
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); print('UNIX-OK')
except OSError as e: print('UNIX-DENIED', e.errno)
a, b = socket.socketpair(); print('PAIR-OK')" 2>&1)"
  echo "$out" | sed 's/^/# /'
  check "no own netns: seccomp denies inet sockets (EPERM)" grep -q "INET-DENIED 1" <<<"$out"
  check "no own netns: seccomp denies unix sockets (EPERM)" grep -q "UNIX-DENIED 1" <<<"$out"
  check "socketpair still works" grep -q "PAIR-OK" <<<"$out"
else
  skip "python3 missing: socket checks"
fi
# A setsid'ed, double-forked escapee: still charged to (and killed with) a1.
P exec a1 -- setsid /bin/sh -c "sleep 1000 & : $mark-esc" >/dev/null 2>&1
sleep 0.3
esc="$(pgrep -f "sleep 1000" | while read -r p; do grep -l "base/i-a1" "/proc/$p/cgroup" 2>/dev/null; done | wc -l)"
check "a setsid escapee is still in a1's cgroup tree" [ "$esc" -ge 2 ]

out="$(P spawn b1 --network open -- /bin/sh -c "sleep 1000; : $mark" 2>&1)"; rc=$?
check "network mode isolated refused: not wired into extension backends" bash -c '[ "$1" -ne 0 ] && grep -q "is not wired into extension isolation backends" <<<"$2"' _ "$rc" "$out"
echo "$out" | sed 's/^/# /'
check "b1: refused launch leaves no process behind" bash -c '[ -z "$(find "$1" -path "*i-b1*" -name cgroup.procs -exec cat {} + 2>/dev/null)" ]' _ "$O/base"

out="$(P destroy a1 2>&1)"; rc=$?
check "destroy a1" [ $rc -eq 0 ]
sleep 0.3
check "destroy: nothing of a1 left running (cgroup.kill)" bash -c '! pgrep -f "$1" >/dev/null' _ "[p]${mark:1}"
check "destroy: a1's cgroup is gone or empty" bash -c '[ ! -d "$1" ] || [ -z "$(find "$1" -name cgroup.procs -exec cat {} + 2>/dev/null)" ]' _ "$G"
stop_daemon

# ---- run 2: a helper that claims a netns it does not have, then refuses ------
write_config 'env = { ISO_CLAIM_NETNS = "true", ISO_REFUSE = "no capacity here" }'
if start_daemon; then
  ok "daemon starts with the lying helper"
  st="$(P status 2>&1)"
  grep "isolation backend" <<<"$st" | sed 's/^/# /'
  check "status: claimed netns shown as unverified (not used)" grep -q "own net ns (claimed, unverified: not used)" <<<"$st"
  out="$(P spawn c1 --network open -- /bin/sh -c "sleep 1000; : $mark" 2>&1)"; rc=$?
  check "claimed-but-unverified netns: mode isolated still refused" bash -c '[ "$1" -ne 0 ] && grep -q "not wired into extension isolation backends" <<<"$2"' _ "$rc" "$out"
  out="$(P spawn c2 -- /bin/sh -c "sleep 1000; : $mark" 2>&1)"; rc=$?
  echo "$out" | sed 's/^/# /'
  check "helper refusal refuses the spawn with its reason" bash -c '[ "$1" -ne 0 ] && grep -q "the helper refused: no capacity here" <<<"$2"' _ "$rc" "$out"
  check "helper refusal leaves nothing running" bash -c '! pgrep -f "$1" >/dev/null' _ "[p]${mark:1}"
else
  nok "daemon starts with the lying helper"
fi
stop_daemon

# ---- run 2b: the helper is the sandbox user with no capabilities (r213 #1) ----
write_config "env = { ISO_REPORT = \"$DUMP/rep\", ISO_PARENT = \"$O/base\" }"
if start_daemon; then
  ok "daemon starts for the helper report run"
  out="$(P spawn p1 -- /bin/sleep 1000 2>&1)"; rc=$?
  check "spawn p1 through the reporting helper" [ $rc -eq 0 ]
  [[ $rc -eq 0 ]] || echo "$out" | sed 's/^/# /'
  sleep 0.3
  rep="$(cat "$DUMP/rep.launch" 2>/dev/null)"; echo "$rep" | sed 's/^/# /'
  check "helper runs as the sandbox user" grep -qx "uid $(id -u "$sb")" <<<"$rep"
  check "helper holds no effective capability" grep -qx "CapEff:	0000000000000000" <<<"$rep"
  check "helper holds no permitted capability" grep -qx "CapPrm:	0000000000000000" <<<"$rep"
  check "helper cannot migrate out of its cgroup" grep -qx "migrate REFUSED" <<<"$rep"
  P exec p1 -- /bin/true >/dev/null 2>&1
  rep="$(cat "$DUMP/rep.join" 2>/dev/null)"
  check "join helper: sandbox user, no capabilities, no migration" bash -c 'grep -qx "uid $1" <<<"$2" && grep -qx "CapEff:	0000000000000000" <<<"$2" && grep -qx "migrate REFUSED" <<<"$2"' _ "$(id -u "$sb")" "$rep"
  # r213 #3: unix_sockets cannot be honoured: the mount boundary is unverified.
  out="$(P spawn u1 --network unix -- /bin/sleep 1000 2>&1)"; rc=$?
  echo "$out" | sed 's/^/# /'
  check "unix_sockets = true is refused on an extension backend, saying why" bash -c '[ "$1" -ne 0 ] && grep -q "unix_sockets = true is refused on extension isolation backends" <<<"$2"' _ "$rc" "$out"
  P destroy p1 >/dev/null 2>&1
else
  nok "daemon starts for the helper report run"
fi
stop_daemon

# ---- run 2c: a helper that never acknowledges the env (r213 #7) --------------
write_config 'env = { ISO_NO_ACK = "1" }'
if start_daemon; then
  ok "daemon starts with the no-ack helper"
  out="$(P spawn n1 -- /bin/sh -c "sleep 1000; : $mark" 2>&1)"; rc=$?
  echo "$out" | sed 's/^/# /'
  check "no env_ok: the launch is refused naming env_ok" bash -c '[ "$1" -ne 0 ] && grep -q "env_ok" <<<"$2"' _ "$rc" "$out"
  sleep 0.3
  check "no env_ok: the workload was killed with the leaf" bash -c '! pgrep -f "$1" >/dev/null' _ "[p]${mark:1}"
else
  nok "daemon starts with the no-ack helper"
fi
stop_daemon

# ---- run 2d: privileged = true is refused at load (r213 #1) -------------------
write_config ""
rm -f "$W/c/extensions.d/setsid.toml"
printf '\n[extensions.setsid]\ncommand = ["%s"]\ntimeout = "3s"\nprivileged = true\n' "$H/iso-setsid" >>"$W/c/pelican.toml"
"$PELICAN" daemon --foreground --cgroup-root "$O/base" >"$W/priv.log" 2>&1 &
PP=$!
for _ in $(seq 60); do kill -0 "$PP" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$PP" 2>/dev/null; then
  kill -9 "$PP" 2>/dev/null; wait "$PP" 2>/dev/null
  nok "a privileged isolation helper refuses to start the daemon"
else
  wait "$PP" 2>/dev/null; prc=$?
  tail -n 3 "$W/priv.log" | sed 's/^/# /'
  check "a privileged isolation helper refuses to start the daemon, saying why" bash -c '[ "$1" -ne 0 ] && grep -q "privileged isolation helpers were removed in v0.6: a helper runs as the sandbox user with no capabilities" "$2"' _ "$prc" "$W/priv.log"
fi

# ---- run 3: a missing extension: every launch refused, clearly --------------
write_config ""
rm -f "$W/c/extensions.d/setsid.toml"
if start_daemon; then
  out="$(P spawn d1 -- /bin/sh -c "sleep 1000; : $mark" 2>&1)"; rc=$?
  check "no [extensions.setsid]: spawn refused naming it" bash -c '[ "$1" -ne 0 ] && grep -q "no \[extensions.setsid\]" <<<"$2"' _ "$rc" "$out"
  echo "$out" | sed 's/^/# /'
else
  nok "daemon starts without the extension (degraded)"
fi
stop_daemon

# ---- run 4: a rootless daemon refuses an extension backend (r207 #1) -------
write_config ""
R="$(mktemp -d /tmp/pelican-p6iso-rl-XXXXXX)"
mkdir -p "$R/c/extensions.d" "$R/d" "$R/r"
cp "$W/c/pelican.toml" "$R/c/"; cp "$W/c/extensions.d/setsid.toml" "$R/c/extensions.d/"
chown -R "$sb" "$R"; chmod 700 "$R/d" "$R/r"
out="$(cd / && timeout 20 runuser -u "$sb" -- env PELICAN_CONFIG_DIR="$R/c" PELICAN_DATA_DIR="$R/d" PELICAN_RUN_DIR="$R/r" XDG_RUNTIME_DIR="$R/r" "$PELICAN" daemon --foreground 2>&1)"; rc=$?
echo "$out" | tail -n 3 | sed 's/^/# /'
check "rootless daemon with an extension backend refuses to start, saying why" bash -c '[ "$1" -ne 0 ] && [ "$1" -ne 124 ] && grep -q "needs a root daemon" <<<"$2"' _ "$rc" "$out"
rm -rf "$R"

echo "1..$n"
exit $failed
