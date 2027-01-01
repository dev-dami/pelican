#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# f-inotify: each full-rung instance of a root daemon gets its own host
# uid/gid from security.uid_range. That uid is the instance root's map
# target and the owner of its user namespace, so the kernel charges the
# instance's ucounts (inotify, nested user namespaces, ...) to it, never to
# host root or a shared account, and no other host process holds caps in
# the namespace (skips when not root).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_finotify_owner.sh
#
# Checks (TAP; exit 1 if any fail):
#   owner     NS_GET_OWNER_UID of n1 and n2 are two different uids of the
#             range, neither the shared sandbox user (was 0: the daemon).
#   charge    n1 holding K inotify instances lowers n1's uid headroom
#             (fs.inotify.max_user_instances) by K and leaves n2's alone.
#   alone     no host process outside n1's cgroup runs as n1's uid.
#   setns     neither n2's uid nor the shared sandbox user (light's
#             identity) can setns into n1's user namespace (EPERM).
#   adopt     kill -9 of the daemon and restart re-adopts n1 (same pids,
#             same owner); hibernate + resume keeps the uid.
#   reuse     destroy frees the slot (a new spawn gets it); after a daemon
#             kill -9 a new spawn never gets a uid a record holds.
#   legacy    no range and no subuid entry: one shared uid, warned.
#             PELICAN_LEGACY_BIN=<older pelican>: n1 starts under that
#             binary (root-owned namespace); the re-adopt by $PELICAN is
#             checked instead.
# Never changes sysctls, /etc/subuid or /etc/subgid. Cleans up its temp
# dir, test cgroup and temp user.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PELICAN="${PELICAN:-$(cd "$here/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_finotify_owner: no binary at $PELICAN" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "skip: t_finotify_owner needs root (the uid pool is the root daemon's)"; exit 0; }
[[ -w /sys/fs/cgroup ]] || { echo "skip: no writable cgroup v2"; exit 0; }
command -v zig >/dev/null || { echo "skip: zig not on PATH (builds the inotify helper)"; exit 0; }
command -v python3 >/dev/null || { echo "skip: needs python3 (NS_GET_OWNER_UID ioctl, setns)"; exit 0; }

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }

work="" cg="" cg_ours=0 daemon_pid="" mark="finotify-$$-$RANDOM"
K=24
# A range no account, group or subordinate range uses on a normal host.
RSTART=2100000000 RCOUNT=16

kill_cgroup_tree() {
  local d
  [[ -d "$1" ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null || true; done < <(find "$1" -depth -type d 2>/dev/null)
  sleep 0.2
  while IFS= read -r d; do
    for _ in $(seq 30); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done
    for _ in $(seq 20); do rmdir "$d" 2>/dev/null && break; sleep 0.1; done
  done < <(find "$1" -depth -type d 2>/dev/null)
}

dstop() {
  if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null
  fi
  daemon_pid=""
}

sb_own=""
if [[ -z "${PELICAN_TEST_SANDBOX_USER:-}" ]]; then
  sb_own="ptfinotify$$"; sb_own="${sb_own:0:31}"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb_own" || { echo "Bail out! useradd $sb_own failed"; exit 1; }
  export PELICAN_TEST_SANDBOX_USER="$sb_own"
fi
SBUID="$(id -u "$PELICAN_TEST_SANDBOX_USER")"
SBGID="$(id -g "$PELICAN_TEST_SANDBOX_USER")"
if awk -F: -v s=$RSTART -v c=$RCOUNT '$3>=s && $3<s+c{f=1} END{exit !f}' /etc/passwd /etc/group; then
  echo "skip: an account uses ids $RSTART..$((RSTART + RCOUNT - 1))"; exit 0
fi

teardown() {
  dstop
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  kill_mark "$mark" "$sb_own"
  if [[ -n "$work" ]]; then
    local m
    while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
    rm -rf "$work"
  fi
  work="" cg_ours=0
}
finish() {
  teardown
  rm -rf "$tools"
  if [[ -n "$sb_own" ]]; then kill_uid "$sb_own"; sleep 0.2; userdel "$sb_own" 2>/dev/null || echo "t_finotify_owner: could not delete user $sb_own" >&2; fi
}
trap finish EXIT
trap 'exit 143' TERM INT

P() { timeout 30 "$PELICAN" "$@"; }

# Static helper: `inot hold N` opens N inotify instances (one watch each),
# prints how many, then waits; `inot probe` opens until refused and prints
# the count (the caller's headroom under max_user_instances).
tools="$(mktemp -d /tmp/pelican-finotify-tools-XXXX)"
chmod 755 "$tools"
cat >"$tools/inot.c" <<'EOF'
#include <sys/inotify.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
int main(int argc, char **argv) {
  int hold = argc > 2 && strcmp(argv[1], "hold") == 0;
  int want = hold ? atoi(argv[2]) : 1 << 20, k = 0;
  for (; k < want; k++) {
    int fd = inotify_init1(IN_CLOEXEC);
    if (fd < 0) { if (!hold) break; fprintf(stderr, "inotify_init1: %s\n", strerror(errno)); break; }
    inotify_add_watch(fd, "/", IN_CREATE);
  }
  printf("%d\n", k);
  fflush(stdout);
  if (hold) for (;;) pause();
  return 0;
}
EOF
if ! (cd "$tools" && zig cc -target x86_64-linux-musl -static -O2 -o "$tools/inot" inot.c) 2>"$tools/cc.log"; then
  echo "Bail out! build inotify helper: $(tail -n 5 "$tools/cc.log")"; exit 1
fi
chmod 755 "$tools/inot"

# as UID CMD...: run on the host as that uid/gid with no groups.
as() { local u="$1"; shift; setpriv --reuid "$u" --regid "$u" --clear-groups "$@"; }
headroom() { as "$1" "$tools/inot" probe 2>/dev/null; }

owner_of() {
  python3 -I - "$1" <<'EOF'
import fcntl, os, struct, sys
fd = os.open(f"/proc/{sys.argv[1]}/ns/user", os.O_RDONLY)
print(struct.unpack("I", fcntl.ioctl(fd, 0xb704, b"\0" * 4))[0])
EOF
}
# setns_as UID PID: "ok" or the errno name of setns(CLONE_NEWUSER) as UID.
# The namespace fd is opened as root first (as UID the open itself is
# refused by the ptrace check, EACCES), then the ids drop, then setns.
setns_as() {
  python3 -I -c '
import errno, os, sys
fd = os.open(f"/proc/{sys.argv[2]}/ns/user", os.O_RDONLY)
u = int(sys.argv[1])
os.setgroups([])
os.setresgid(u, u, u)
os.setresuid(u, u, u)
try:
    os.setns(fd, os.CLONE_NEWUSER)
    print("ok")
except OSError as e:
    print(errno.errorcode.get(e.errno, e.errno))
' "$1" "$2" 2>&1
}

# setup TAG TOML-EXTRA: fresh work dir, config, test cgroup (not started).
setup() {
  teardown
  work="$(mktemp -d /tmp/pelican-finotify-XXXX)"
  chmod 755 "$work"
  export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
  unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
  mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
  chmod 700 "$PELICAN_RUN_DIR"
  printf '[instance]\nmemory_default = "64MiB"\nmemory_max = "128MiB"\n[security]\nsandbox_user = "%s"\n%s\n' "$PELICAN_TEST_SANDBOX_USER" "$2" >"$PELICAN_CONFIG_DIR/pelican.toml"
  cg="/sys/fs/cgroup/pelican-test-finotify-$1-$$"
  [[ -e "$cg" ]] && { echo "Bail out! $cg exists"; exit 1; }
  cg_ours=1
}

dstart() {
  "${1:-$PELICAN}" daemon --foreground --cgroup-root "$cg" >>"$work/daemon.log" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 150); do P status >/dev/null 2>&1 && return 0; kill -0 "$daemon_pid" 2>/dev/null || return 1; sleep 0.1; done
  return 1
}
dkill9() { kill -KILL "$daemon_pid" 2>/dev/null; wait "$daemon_pid" 2>/dev/null; daemon_pid=""; }

state() { P list 2>/dev/null | awk -v n="$1" '$1==n{print $2}'; }
wait_state() { local i; for ((i = 0; i < $3 * 5; i++)); do [[ "$(state "$1")" == "$2" ]] && return 0; sleep 0.2; done; return 1; }
image() { P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx minimal || P image create minimal >/dev/null 2>&1; }
pid_of() { head -n 1 "$cg/i-$1/cgroup.procs" 2>/dev/null; }
uid_of() { local p; p="$(pid_of "$1")"; [[ -n "$p" ]] && awk '/^Uid:/{print $3}' "/proc/$p/status" 2>/dev/null; }

# The program waits for the helper (written without the exec bit), copies
# it out of the workspace and holds $2 inotify instances.
holder() { echo "while [ ! -s /workspace/go ]; do sleep 0.2; done; cp /workspace/inot /tmp/inot; chmod 755 /tmp/inot; /tmp/inot hold $1 >/workspace/opened 2>/workspace/opened.err; : $mark"; }
start_holder() { # NAME COUNT
  P spawn "$1" --image minimal -- sh -c "$(holder "$2")" >/dev/null 2>&1
  wait_state "$1" active 10 || return 1
  P write "$1" inot <"$tools/inot" >/dev/null 2>&1 || return 1
  echo go | P write "$1" go >/dev/null 2>&1
  local i o
  for i in $(seq 50); do o="$(P exec "$1" -- cat /workspace/opened 2>/dev/null)"; [[ -n "$o" ]] && { echo "$o"; return 0; }; sleep 0.2; done
  return 1
}

step_pool() {
  setup pool "uid_range = \"$RSTART:$RCOUNT\""
  dstart || { echo "Bail out! daemon up: $(tail -n 20 "$work/daemon.log")"; exit 1; }
  image
  local u1 u2 o1 o2 h1a h2a h1b h2b opened
  h1a="$(headroom $RSTART)" h2a="$(headroom $((RSTART + 1)))"
  opened="$(start_holder n1 $K)"
  P spawn n2 --image minimal -- sh -c "sleep 100000; : $mark" >/dev/null 2>&1; wait_state n2 active 10
  u1="$(uid_of n1)" u2="$(uid_of n2)"
  o1="$(owner_of "$(pid_of n1)" 2>&1)" o2="$(owner_of "$(pid_of n2)" 2>&1)"
  if [[ -n "$u1" && -n "$u2" && "$o1" == "$u1" && "$o2" == "$u2" && "$u1" != "$u2" && "$u1" != "$SBUID" && "$u2" != "$SBUID" ]] &&
     (( u1 >= RSTART && u1 < RSTART + RCOUNT - 1 && u2 >= RSTART && u2 < RSTART + RCOUNT - 1 )); then
    ok "owner: n1 and n2 each own their user namespace with their own uid ($u1, $u2), not the sandbox user $SBUID"
  else notok "owner: n1 uid=$u1 owner=$o1, n2 uid=$u2 owner=$o2 (range $RSTART:$RCOUNT, sandbox $SBUID)"; diag "$(grep isolation "$work/daemon.log" | tail -n 5)"; fi

  h1b="$(headroom "$u1")" h2b="$(headroom "$u2")"
  if [[ "$opened" == "$K" && -n "$h1a" && -n "$h1b" ]] && (( h1a - h1b >= K && h2b == h2a )); then
    ok "charge: $K inotify instances in n1 come off n1's uid ($h1a -> $h1b); n2's is untouched ($h2a -> $h2b)"
  else notok "charge: n1 opened '$opened' of $K; n1 headroom $h1a -> $h1b, n2 $h2a -> $h2b"; diag "$(P exec n1 -- cat /workspace/opened.err 2>&1)"; fi

  local p stray=""
  for p in /proc/[0-9]*; do
    [[ "$(awk '/^Uid:/{print $2}' "$p/status" 2>/dev/null)" == "$u1" ]] || continue
    grep -qx "${p#/proc/}" "$cg/i-n1/cgroup.procs" 2>/dev/null || stray="$stray ${p#/proc/}"
  done
  if [[ -z "$stray" ]]; then ok "alone: every host process running as uid $u1 is in n1's cgroup"; else notok "alone: processes outside n1 run as its uid:$stray"; fi

  local by1 by2 bysb
  by1="$(setns_as "$u1" "$(pid_of n1)")" by2="$(setns_as "$u2" "$(pid_of n1)")" bysb="$(setns_as "$SBUID" "$(pid_of n1)")"
  if [[ "$by1" == ok && "$by2" == EPERM && "$bysb" == EPERM ]]; then ok "setns: n2's uid and the shared sandbox user cannot enter n1's user namespace (EPERM; n1's own uid can)"
  else notok "setns into n1: as n1's uid '$by1' (control, want ok), as n2's uid '$by2', as the sandbox user '$bysb' (want EPERM)"; fi

  local before after
  before="$(sort "$cg/i-n1/cgroup.procs" 2>/dev/null | tr '\n' ' ')"
  dkill9; dstart || { notok "adopt: daemon restarts"; return; }
  after="$(sort "$cg/i-n1/cgroup.procs" 2>/dev/null | tr '\n' ' ')"
  if [[ -n "$before" && "$before" == "$after" && "$(state n1)" == active && "$(owner_of "$(pid_of n1)" 2>&1)" == "$u1" ]]; then ok "adopt: n1 re-adopted after a daemon kill -9, owner still $u1"
  else notok "adopt: n1 state '$(state n1)' before=[$before] after=[$after]"; diag "$(grep 'restart:' "$work/daemon.log" | tail -n 5)"; fi
  P hibernate n1 >/dev/null 2>&1; wait_state n1 hibernated 15
  P resume n1 >/dev/null 2>&1; wait_state n1 active 15
  if [[ "$(uid_of n1)" == "$u1" && "$(owner_of "$(pid_of n1)" 2>&1)" == "$u1" ]]; then ok "adopt: hibernate + resume keeps n1's uid $u1"
  else notok "adopt: after resume n1 runs as '$(uid_of n1)' (state $(state n1)), want $u1"; fi

  P destroy n1 >/dev/null 2>&1
  P spawn n3 --image minimal -- sh -c "sleep 100000; : $mark" >/dev/null 2>&1; wait_state n3 active 10
  local u3 u4
  u3="$(uid_of n3)"
  dkill9; dstart || { notok "reuse: daemon restarts"; return; }
  P spawn n4 --image minimal -- sh -c "sleep 100000; : $mark" >/dev/null 2>&1; wait_state n4 active 10
  u4="$(uid_of n4)"
  if [[ "$u3" == "$u1" && -n "$u4" && "$u4" != "$u2" && "$u4" != "$u3" ]]; then ok "reuse: destroy frees n1's slot (n3 gets $u3); after a kill -9 n4 gets a free one ($u4)"
  else notok "reuse: n1=$u1 n2=$u2 n3=$u3 n4=$u4"; fi
  dstop
}

step_legacy() {
  setup legacy ""
  local legacy="${PELICAN_LEGACY_BIN:-}"
  dstart "$legacy" || { echo "Bail out! daemon up: $(tail -n 20 "$work/daemon.log")"; exit 1; }
  image
  P spawn l1 --image minimal -- sh -c "sleep 100000; : $mark" >/dev/null 2>&1
  wait_state l1 active 10 || { notok "legacy: l1 active"; diag "$(tail -n 10 "$work/daemon.log")"; return; }
  if [[ -n "$legacy" ]]; then
    diag "legacy daemon: owner $(owner_of "$(pid_of l1)" 2>&1)"
    local before after
    before="$(sort "$cg/i-l1/cgroup.procs" 2>/dev/null | tr '\n' ' ')"
    dkill9; dstart || { notok "legacy: new daemon starts"; return; }
    after="$(sort "$cg/i-l1/cgroup.procs" 2>/dev/null | tr '\n' ' ')"
    if [[ -n "$before" && "$before" == "$after" && "$(state l1)" == active ]]; then ok "legacy: an instance of the old binary is re-adopted"
    else notok "legacy: l1 after restart: state '$(state l1)' before=[$before] after=[$after]"; diag "$(grep 'restart:' "$work/daemon.log" | tail -n 5)"; fi
  elif grep -q "pelican:" /etc/subuid 2>/dev/null; then
    diag "this host has a pelican subuid entry: the no-range fallback is not exercised"
  else
    if [[ "$(owner_of "$(pid_of l1)" 2>&1)" == "$SBUID" ]] && grep -q "WARNING: no uid range" "$work/daemon.log"; then ok "legacy: without a range instances share the sandbox uid, and the daemon warns"
    else notok "legacy: owner $(owner_of "$(pid_of l1)" 2>&1), want $SBUID with a warning"; diag "$(grep isolation "$work/daemon.log" | tail -n 3)"; fi
  fi
  dstop
}

step_bad() {
  # A range overlapping another user's subordinate ids (their rootless
  # containers may run as them) is refused.
  local sub
  sub="$(awk -F: '$1!="pelican" && $2>=1000 {print $2; exit}' /etc/subuid 2>/dev/null)"
  [[ -n "$sub" ]] || { diag "bad: no /etc/subuid entry to overlap; skipped"; return; }
  setup bad "uid_range = \"$sub:4\""
  dstart || { notok "bad: daemon up"; return; }
  image
  local out
  out="$(P spawn b1 --image minimal -- sleep 100 2>&1)"
  if grep -q "overlaps the /etc/subuid range" "$work/daemon.log" && [[ "$(state b1)" != active ]]; then ok "bad: a range overlapping another user's subuid range is refused (no full launch)"
  else notok "bad: range $sub:4 accepted (state '$(state b1)')"; diag "$out"; fi
  dstop
}

if [[ -n "${PELICAN_LEGACY_BIN:-}" ]]; then step_legacy; else step_pool; step_legacy; step_bad; fi
echo "1..$n"
[[ $failed -eq 0 ]]
