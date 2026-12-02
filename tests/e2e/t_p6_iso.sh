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
W="" H="" DP="" sb_created=0 O_created=0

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
EOF
  chmod 644 "$W/c/pelican.toml"
  printf '[extensions.setsid]\ncommand = ["%s"]\ntimeout = "3s"\n%s\n' "$H/iso-setsid" "${1:-}" >"$W/c/extensions.d/setsid.toml"
  chmod 644 "$W/c/extensions.d/setsid.toml"
}

procs_of() { find "$1" -name cgroup.procs -exec cat {} + 2>/dev/null; }

# ---- run 1: the honest setsid backend -----------------------------------------
write_config ""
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
check "exec a1: the joined process is inside i-a1" grep -q "/base/i-a1" <<<"$out"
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
check "network mode isolated refused: backend gives no own netns" bash -c '[ "$1" -ne 0 ] && grep -q "needs the instance.s own network namespace, which isolation backend extension:setsid does not give" <<<"$2"' _ "$rc" "$out"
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
  check "claimed-but-unverified netns: mode isolated still refused" bash -c '[ "$1" -ne 0 ] && grep -q "own network namespace" <<<"$2"' _ "$rc" "$out"
  out="$(P spawn c2 -- /bin/sh -c "sleep 1000; : $mark" 2>&1)"; rc=$?
  echo "$out" | sed 's/^/# /'
  check "helper refusal refuses the spawn with its reason" bash -c '[ "$1" -ne 0 ] && grep -q "the helper refused: no capacity here" <<<"$2"' _ "$rc" "$out"
  check "helper refusal leaves nothing running" bash -c '! pgrep -f "$1" >/dev/null' _ "[p]${mark:1}"
else
  nok "daemon starts with the lying helper"
fi
stop_daemon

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

echo "1..$n"
exit $failed
