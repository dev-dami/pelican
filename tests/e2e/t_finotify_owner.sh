#!/usr/bin/env bash
# f-inotify: a full-rung instance of a root daemon lives in a user namespace
# owned by the sandbox uid, so the kernel charges its ucounts (inotify
# instances and watches, nested user namespaces, ...) to that uid and never
# to host root (skips when not root).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_finotify_owner.sh
#
# Checks (TAP; exit 1 if any fail):
#   owner     NS_GET_OWNER_UID on the instance's /proc/<pid>/ns/user is the
#             sandbox uid (was 0: the daemon created the namespace).
#   charge    an instance holding K inotify instances lowers the sandbox
#             uid's host headroom (fs.inotify.max_user_instances) by K: the
#             charge lands on the namespace owner, one key per level, so it
#             is not on root. Measured as the sandbox uid on the host (a
#             throwaway account), never by exhausting root's own limit.
#   adopt     kill -9 of the daemon and restart re-adopts the instance.
#             PELICAN_LEGACY_BIN=<older pelican>: the first daemon is that
#             binary (namespace owned by root); only the re-adopt by
#             $PELICAN is checked then.
# Never changes sysctls. Cleans up its temp dir, test cgroup, temp user.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PELICAN="${PELICAN:-$(cd "$here/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_finotify_owner: no binary at $PELICAN" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "skip: t_finotify_owner needs root (the bug is the root daemon's)"; exit 0; }
[[ -w /sys/fs/cgroup ]] || { echo "skip: no writable cgroup v2"; exit 0; }
command -v zig >/dev/null || { echo "skip: zig not on PATH (builds the inotify helper)"; exit 0; }
command -v python3 >/dev/null || { echo "skip: needs python3 (NS_GET_OWNER_UID ioctl)"; exit 0; }

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }

work="" cg="" cg_ours=0 daemon_pid="" mark="finotify-$$-$RANDOM"
K=24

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

finish() {
  dstop
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  pkill -KILL -f "$mark" 2>/dev/null || true
  if [[ -n "$work" ]]; then
    local m
    while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
    rm -rf "$work"
  fi
  if [[ -n "$sb_own" ]]; then pkill -KILL -u "$sb_own" 2>/dev/null; sleep 0.2; userdel "$sb_own" 2>/dev/null || echo "t_finotify_owner: could not delete user $sb_own" >&2; fi
}
trap finish EXIT
trap 'exit 143' TERM INT

P() { timeout 30 "$PELICAN" "$@"; }

work="$(mktemp -d /tmp/pelican-finotify-XXXX)"
chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
chmod 700 "$PELICAN_RUN_DIR"
printf '[instance]\nmemory_default = "64MiB"\nmemory_max = "128MiB"\n[security]\nsandbox_user = "%s"\n' "$PELICAN_TEST_SANDBOX_USER" >"$PELICAN_CONFIG_DIR/pelican.toml"
cg="/sys/fs/cgroup/pelican-test-finotify-$$"
[[ -e "$cg" ]] && { echo "Bail out! $cg exists"; exit 1; }
cg_ours=1

# Static helper: `inot hold N` opens N inotify instances (one watch each),
# prints how many, then waits; `inot probe` opens until refused and prints
# the count (the caller's headroom under max_user_instances).
mkdir -p "$work/src"
cat >"$work/src/inot.c" <<'EOF'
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
if ! (cd "$work/src" && zig cc -target x86_64-linux-musl -static -O2 -o "$work/inot" inot.c) 2>"$work/cc.log"; then
  echo "Bail out! build inotify helper: $(tail -n 5 "$work/cc.log")"; exit 1
fi
chmod 755 "$work/inot"

# Headroom of the sandbox uid on the host (its own throwaway account).
sb_headroom() { setpriv --reuid "$SBUID" --regid "$SBGID" --clear-groups "$work/inot" probe 2>/dev/null; }

owner_of() {
  python3 -I - "$1" <<'EOF'
import fcntl, os, struct, sys
fd = os.open(f"/proc/{sys.argv[1]}/ns/user", os.O_RDONLY)
print(struct.unpack("I", fcntl.ioctl(fd, 0xb704, b"\0" * 4))[0])
EOF
}

legacy="${PELICAN_LEGACY_BIN:-}"
"${legacy:-$PELICAN}" daemon --foreground --cgroup-root "$cg" >>"$work/daemon.log" 2>&1 </dev/null &
daemon_pid=$!
up=0
for _ in $(seq 150); do P status >/dev/null 2>&1 && { up=1; break; }; kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
if [[ $up -ne 1 ]]; then echo "Bail out! daemon up: $(tail -n 20 "$work/daemon.log")"; exit 1; fi
P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx minimal || P image create minimal >/dev/null 2>&1

state() { P list 2>/dev/null | awk -v n="$1" '$1==n{print $2}'; }

before="$(sb_headroom)"
# The program waits for the helper, copies it out of the workspace (written
# without the exec bit) and holds K inotify instances.
prog="while [ ! -s /workspace/go ]; do sleep 0.2; done; cp /workspace/inot /tmp/inot; chmod 755 /tmp/inot; /tmp/inot hold $K >/workspace/opened 2>/workspace/opened.err; : $mark"
out="$(P spawn n1 --image minimal -- sh -c "$prog" 2>&1)"
for _ in $(seq 50); do [[ "$(state n1)" == active ]] && break; sleep 0.2; done
if [[ "$(state n1)" != active ]]; then echo "Bail out! n1 not active: $out $(tail -n 10 "$work/daemon.log")"; exit 1; fi
P write n1 inot <"$work/inot" >/dev/null 2>&1 || notok "write the helper into n1"
echo go | P write n1 go >/dev/null 2>&1
opened=""
for _ in $(seq 50); do opened="$(P exec n1 -- cat /workspace/opened 2>/dev/null)"; [[ -n "$opened" ]] && break; sleep 0.2; done

pid="$(head -n 1 "$cg/i-n1/cgroup.procs" 2>/dev/null)"
if [[ -n "$legacy" ]]; then
  diag "legacy daemon: owner $(owner_of "$pid" 2>&1), opened '$opened'"
else
owner="$( [[ -n "$pid" ]] && owner_of "$pid" 2>&1)"
if [[ "$owner" == "$SBUID" ]]; then ok "owner: the instance user namespace is owned by the sandbox uid $SBUID"
else notok "owner: NS_GET_OWNER_UID is '$owner', want sandbox uid $SBUID (0 = charged to host root)"; fi

after="$(sb_headroom)"
if [[ "$opened" == "$K" && -n "$before" && -n "$after" ]] && (( before - after >= K )); then
  ok "charge: $K inotify instances in n1 come off the sandbox uid's headroom ($before -> $after), not root's"
else
  notok "charge: n1 opened '$opened' of $K; sandbox headroom $before -> $after (unchanged = charged to the namespace owner root)"
  diag "$(P exec n1 -- cat /workspace/opened.err 2>&1)"
fi
fi

# Re-adopt after a daemon kill -9 keeps the instance (identity check is on
# host uid/gid, unchanged by the owner).
pids_before="$(sort "$cg/i-n1/cgroup.procs" 2>/dev/null | tr '\n' ' ')"
kill -KILL "$daemon_pid"; wait "$daemon_pid" 2>/dev/null; daemon_pid=""
"$PELICAN" daemon --foreground --cgroup-root "$cg" >>"$work/daemon.log" 2>&1 </dev/null &
daemon_pid=$!
for _ in $(seq 150); do P status >/dev/null 2>&1 && break; sleep 0.1; done
pids_after="$(sort "$cg/i-n1/cgroup.procs" 2>/dev/null | tr '\n' ' ')"
if [[ -n "$pids_before" && "$pids_before" == "$pids_after" && "$(state n1)" == active ]]; then ok "adopt: n1 re-adopted after a daemon kill -9"
else notok "adopt: n1 after restart: state '$(state n1)' before=[$pids_before] after=[$pids_after]"; diag "$(grep 'restart:' "$work/daemon.log" | tail -n 5)"; fi

P destroy n1 >/dev/null 2>&1
final="$(sb_headroom)"
if [[ -n "$final" && -n "$before" ]] && (( final >= before - 2 )); then ok "charge: headroom comes back after destroy ($final)"
else notok "charge: sandbox headroom after destroy is $final (was $before)"; fi

echo "1..$n"
[[ $failed -eq 0 ]]
