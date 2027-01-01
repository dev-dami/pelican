#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# c3 isolation, real Linux behaviour. Builds the c3h harness from
# src/isolation/testbin.zig and checks every rung:
#   full (root): id, hostname, private / (no host files), pid 1, no network,
#                writes land in upper, workspace bind, seccomp, cgroup join,
#                exec-into via pidfd setns.
#   light (root and uid 65534 via setpriv): landlock blocks /etc/shadow and
#                /root, workspace rw, network denied, seccomp; as root the
#                child drops to uid 65534 with no capabilities (chmod of a
#                root file fails); a refused netns still denies UDP; a
#                symlinked workspace is refused.
#   enter:       instance policy (cgroup, rlimits, Landlock, seccomp) is
#                kept; pinned namespaces survive an unshare inside; a dead
#                helper fails cleanly.
#   limits_only: cgroup join, rlimits.
#   network fallback: with no net ns only AF_UNIX (or no socket at all)
#                passes seccomp; vsock and inet socketpair are denied; host
#                abstract sockets are out of reach unless --allow-unix.
#   unix sockets: the judge's D-Bus escape shape. A host listener on a
#                pathname socket the instance can reach (a /run/user/<uid>/bus
#                stand-in owned by a rootless temp user; a socket in the full
#                workspace) and a host abstract socket: socket(AF_UNIX) is
#                EPERM inside full (root) and light (rootless), with and
#                without --share-net, python3 included; the listeners log no
#                sandbox connection; socketpair() still works. A unix socket
#                as stdio is refused and an inherited one is closed.
#   cross-proc:  ptrace, pidfd_getfd, process_vm_readv/writev are EPERM in
#                light (rootless) on a same-uid host process and on its own
#                child; the same calls on the child work outside the sandbox.
#   refusals:    ruid 0 with euid != 0, a path overlapping the run dir,
#                an inherited TCP stdout under a no-network policy.
#   peer check:  isSandboxed says yes for a process in the instance cgroup
#                or pid ns, no for the host shell, yes (fail closed) when
#                the pid is gone or the root does not resolve. Rung full
#                also mounts an overlay from pinned lower fds and refuses a
#                layer path swapped after the pin.
#                Reduced warnings are actionable.
# Rootless rung full must fail with a clear message on this host.
# Cleans up its temp dir, cgroup and listeners; verifies none of its own
# mounts (matched by its mktemp path) leak.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
if ! command -v zig >/dev/null; then echo "skip: zig not on PATH"; exit 0; fi
if [[ $(id -u) -ne 0 ]]; then echo "skip: needs root (it also tests rootless via setpriv)"; exit 0; fi
if [[ ! -x /usr/bin/busybox ]]; then echo "skip: needs static /usr/bin/busybox for the rootfs"; exit 0; fi

T="$(mktemp -d /tmp/pelican-c3-e2e.XXXXXX)"
# Unique cgroup and build dir; cleanup removes only what this run created.
CG="$(mktemp -u /sys/fs/cgroup/pelican-test-c3-XXXXXX)"
CGNAME="${CG##*/}"
CG_CREATED=0
B=""
LPID=""
APID=""
BPID=""
WPID=""
A2PID=""
XPID=""
TU=""
TU_CREATED=0
SB=""
SB_CREATED=0
cleanup() {
  for p in "$LPID" "$APID" "$BPID" "$WPID" "$A2PID" "$XPID"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
  if [[ $TU_CREATED == 1 && -n "$TU" ]]; then userdel "$TU" 2>/dev/null || true; fi
  if [[ $SB_CREATED == 1 && -n "$SB" ]]; then kill_uid "$SB"; userdel "$SB" 2>/dev/null || true; fi
  if [[ $CG_CREATED == 1 && -d "$CG" ]]; then
    echo 1 >"$CG/cgroup.kill" 2>/dev/null || true
    for _ in $(seq 50); do rmdir "$CG" 2>/dev/null && break; sleep 0.1; done
  fi
  [[ -n "$B" ]] && rm -rf "$B"
  rm -rf "$T"
}
trap cleanup EXIT
chmod 755 "$T"

fail() { echo "FAIL: $*"; exit 1; }
expect() { # expect <label> <needle> <haystack>
  [[ "$3" == *"$2"* ]] || { printf 'FAIL: %s: want %q in:\n%s\n' "$1" "$2" "$3"; exit 1; }
}
reject() {
  [[ "$3" != *"$2"* ]] || { printf 'FAIL: %s: did not want %q in:\n%s\n' "$1" "$2" "$3"; exit 1; }
}

# --- build the harness from a copy of src/ (it imports across module dirs)
# A per-run dir under the gitignored .zig-cache; the shared cache stays warm.
mkdir -p "$repo/.zig-cache"
B="$(mktemp -d "$repo/.zig-cache/c3h-build.XXXXXX")"
cp -r "$repo/src" "$B/src"
cp "$repo/src/isolation/testbin.zig" "$B/src/c3h.zig"
( cd "$B" && zig build-exe src/c3h.zig -O Debug -femit-bin="$T/c3h" \
    --cache-dir "$repo/.zig-cache" \
    --global-cache-dir "${ZIG_GLOBAL_CACHE_DIR:-$repo/.zig-cache/c3-global}" ) \
  || fail "harness build"
H="$T/c3h"

# --- host listener: inside a sandbox 127.0.0.1 must not reach it
PORT=$((20000 + RANDOM % 20000))
nc -lk 127.0.0.1 "$PORT" >/dev/null 2>&1 &
LPID=$!
sleep 0.3
"$H" probe connect 127.0.0.1 "$PORT" 2>&1 | grep -q "connect: OK" || fail "host listener not reachable from host"

# --- rung full (root)
# As root the instance root maps to an unprivileged host user (the daemon's
# security.sandbox_user); this run makes its own, never pelican-sandbox.
SB="ptsb$$"; SB="${SB:0:31}"
id -u "$SB" >/dev/null 2>&1 && fail "sandbox user $SB exists already"
useradd --system --no-create-home --shell /usr/sbin/nologin "$SB" || fail "useradd $SB"
SB_CREATED=1
SBU="$(id -u "$SB")"; SBG="$(id -g "$SB")"
mkdir -p "$T/low/bin" "$T/up" "$T/wk" "$T/ws"
chown "$SBU:$SBG" "$T/up" "$T/wk" "$T/ws"
cp /usr/bin/busybox "$T/low/bin/busybox"
cp "$H" "$T/low/bin/c3h"
core_before="$(cat /proc/sys/kernel/core_pattern)"
FULL=(--rung full --lower "$T/low" --upper "$T/up" --work "$T/wk" --ws "$T/ws" --hostname sbx-e2e --map "$SBU" --gmap "$SBG")
out="$("$H" run "${FULL[@]}" -- /bin/busybox sh -c '
B=/bin/busybox
echo "id=$($B id)"
echo "host=$($B hostname)"
echo "root=$($B ls / | $B tr "\n" " ")"
echo "pid=$$"
echo "ifaces=$($B ip -o link 2>/dev/null | $B cut -d: -f2 | $B tr -d " \n")"
/bin/c3h probe connect 127.0.0.1 '"$PORT"'
/bin/c3h probe syscall keyctl
/bin/c3h probe syscall mount
/bin/c3h probe syscall bpf
echo up > /in-upper; echo ws > /workspace/in-ws
$B grep CapEff /proc/self/status
$B grep NoNewPrivs /proc/self/status
$B grep Seccomp: /proc/self/status
echo "|/bin/busybox touch /tmp/pwn" 2>/dev/null >/proc/sys/kernel/core_pattern && echo core=written || echo core=denied
echo h 2>/dev/null >/proc/sysrq-trigger && echo sysrq=written || echo sysrq=denied
echo "groups=[$($B sed -n "s/^Groups:[[:space:]]*//p" /proc/self/status)]"
echo "init=$($B tr "\0" " " </proc/1/cmdline)"
' 2>&1)" || fail "rung full run: $out"
expect "full id" "id=uid=0 gid=0" "$out"
expect "full hostname" "host=sbx-e2e" "$out"
expect "full private root" "root=bin dev proc tmp workspace " "$out"
reject "full no host files" "etc" "$(echo "$out" | grep '^root=')"
expect "full pid 1" "pid=1" "$out"
expect "full only lo" "ifaces=lo" "$out"
expect "full net denied" "connect: CONNREFUSED" "$out"
expect "full seccomp keyctl" "keyctl: PERM" "$out"
expect "full seccomp mount" "mount: PERM" "$out"
expect "full seccomp bpf" "bpf: PERM" "$out"
expect "full caps dropped" "CapEff:	0000000000000000" "$out"
expect "full nnp" "NoNewPrivs:	1" "$out"
expect "full seccomp mode" "Seccomp:	2" "$out"
# B1: the instance root is not host root: host sysctls and sysrq refuse it,
# no supplementary group (the daemon's socket group) survives, and what it
# writes is owned by the sandbox user on the host.
expect "full core_pattern not writable" "core=denied" "$out"
expect "full sysrq-trigger not writable" "sysrq=denied" "$out"
expect "full no supplementary groups" "groups=[]" "$out"
expect "full /proc/1 is the instance init" "init=/bin/busybox sh -c" "$out"
[[ "$(cat /proc/sys/kernel/core_pattern)" == "$core_before" ]] || fail "host core_pattern changed"
[[ "$(cat "$T/up/in-upper")" == up ]] || fail "write did not land in upper"
[[ "$(cat "$T/ws/in-ws")" == ws ]] || fail "write did not land in workspace"
[[ ! -e "$T/low/in-upper" ]] || fail "lower layer was modified"
[[ "$(stat -c %u:%g "$T/up/in-upper" "$T/ws/in-ws" | sort -u)" == "$SBU:$SBG" ]] || fail "instance writes not owned by the sandbox user: $(stat -c '%n %u:%g' "$T/up/in-upper" "$T/ws/in-ws")"

# As root without a sandbox map: refused, never host uid 0.
out="$("$H" run --rung full --lower "$T/low" --upper "$T/up" --work "$T/wk" -- /bin/busybox true 2>&1)" && fail "root full without --map must be refused: $out"
expect "full root without map" "naming an unprivileged host id" "$out"
out="$("$H" run --rung full --lower "$T/low" --upper "$T/up" --work "$T/wk" --map 0 -- /bin/busybox true 2>&1)" && fail "root full with map to 0 must be refused: $out"
expect "full root map to 0" "naming an unprivileged host id" "$out"

# uid inside: a range map (subuid-style base no account uses)
RB=1500000000
mkdir -p "$T/r/up" "$T/r/wk" "$T/r/ws"; chown "$RB:$RB" "$T/r/up" "$T/r/wk" "$T/r/ws"
out="$("$H" run --rung full --lower "$T/low" --upper "$T/r/up" --work "$T/r/wk" --ws "$T/r/ws" --map "$RB:65536" --uid 1000 --gid 1000 -- /bin/busybox sh -c '/bin/busybox id; echo x > /tmp/x; /bin/busybox stat -c %u /tmp/x' 2>&1)" || fail "uid inside: $out"
expect "full uid inside" "uid=1000 gid=1000" "$out"

# setup error comes back with a clear message
out="$("$H" run "${FULL[@]}" -- /bin/does-not-exist 2>&1)" && fail "missing program should fail"
expect "full exec error" "exec /bin/does-not-exist: NOENT" "$out"
out="$("$H" run --rung full --upper "$T/up" --work "$T/wk" --map "$SBU" -- /bin/true 2>&1)" && fail "no lower should fail"
expect "full spec error" "rootfs.lower" "$out"

# --- overlay assembled from pinned lower fds (Rootfs.lower_fds), the path
# the daemon uses for images.openLayers: three layers, the top one shadows
# the middle one; a layer path swapped after the pin is refused.
mkdir -p "$T/mid" "$T/top" "$T/pup" "$T/pwk"
chown "$SBU:$SBG" "$T/pup" "$T/pwk"
echo mid >"$T/mid/marker"
echo top >"$T/top/marker"
PIN=(--rung full --lower "$T/low" --lower "$T/mid" --lower "$T/top" --upper "$T/pup" --work "$T/pwk" --cwd / --map "$SBU" --gmap "$SBG")
out="$("$H" run "${PIN[@]}" --pin-lower -- /bin/busybox sh -c '/bin/busybox cat /marker /proc/self/mountinfo' 2>&1)" || fail "pinned lowers: $out"
[[ "$(echo "$out" | head -1)" == top ]] || fail "pinned lowers: top layer should win: $out"
expect "pinned lowers mounted via fds" "lowerdir=/proc/self/fd/" "$out"
out="$("$H" run "${PIN[@]}" --swap-lower-after-pin -- /bin/busybox cat /marker 2>&1)" && fail "swapped layer must be refused: $out"
expect "pinned lower swap refused" "no longer names its pinned dir" "$out"
rmdir "$T/top"
mv "$T/top.pinned" "$T/top"

# --- exec-into a running full instance (setns via pidfd)
out="$("$H" enter "${FULL[@]}" \
  --exec /bin/busybox --exec sh --exec -c \
  --exec 'echo "host=$(/bin/busybox hostname)"; echo "init=$(/bin/busybox tr "\0" " " </proc/1/cmdline)"; echo "root=$(/bin/busybox ls / | /bin/busybox tr "\n" " ")"; /bin/busybox grep Seccomp: /proc/self/status; /bin/c3h probe connect 127.0.0.1 '"$PORT"'; true' \
  -- /bin/busybox sleep 30 2>&1)" || fail "enter: $out"
expect "enter hostname" "host=sbx-e2e" "$out"
expect "enter sees instance pid 1" "init=/bin/busybox sleep 30" "$out"
expect "enter private root" "root=bin dev in-upper proc tmp workspace " "$out"
expect "enter seccomp" "Seccomp:	2" "$out"
expect "enter net denied" "connect: CONNREFUSED" "$out"

# enter joins the namespaces pinned at launch, even after the instance's
# pid 1 moved into a nested user namespace.
out="$(timeout 60 "$H" enter "${FULL[@]}" \
  --exec /bin/busybox --exec sh --exec -c \
  --exec 'B=/bin/busybox; for i in $($B seq 50); do [ "$($B readlink /proc/1/ns/user)" != "$($B readlink /proc/self/ns/user)" ] && break; $B sleep 0.1; done; echo "self=$($B readlink /proc/self/ns/user) init=$($B readlink /proc/1/ns/user) id=$($B id -u)"' \
  -- /bin/busybox unshare -U /bin/busybox sleep 30 2>&1)" || fail "enter after unshare: $out"
self_ns="$(echo "$out" | sed -n 's/.*self=\([^ ]*\).*/\1/p')"
init_ns="$(echo "$out" | sed -n 's/.*init=\([^ ]*\).*/\1/p')"
[[ -n "$self_ns" && "$self_ns" != "$init_ns" ]] || fail "enter followed the nested userns: $out"
expect "enter after unshare uid" "id=0" "$out"

# a helper that dies after cloning: clean failure, no hang
rc=0
out="$(timeout 60 "$H" enter "${FULL[@]}" --enter-fault --exec /bin/busybox --exec true -- /bin/busybox sleep 30 2>&1)" || rc=$?
[[ $rc == 4 ]] || fail "enter fault: want exit 4, got $rc: $out"
expect "enter fault message" "helper exited 1" "$out"

# --- cgroup join (CLONE_INTO_CGROUP)
mkdir "$CG"
CG_CREATED=1
out="$("$H" run --rung limits_only --cgroup "$CG" --cwd / -- /bin/cat /proc/self/cgroup 2>&1)" || fail "limits cgroup: $out"
expect "limits_only cgroup" "0::/$CGNAME" "$out"
"$H" run "${FULL[@]}" --cgroup "$CG" -- /bin/busybox sh -c 'cat /proc/self/cgroup; /bin/busybox sleep 3' >"$T/cg.out" 2>&1 &
cgpid=$!
procs=""
for _ in $(seq 30); do procs="$(cat "$CG/cgroup.procs")"; [[ -n "$procs" ]] && break; sleep 0.1; done
# B1, host side: the instance process runs as the sandbox user, no groups.
p1="$(head -1 <<<"$procs")"
st="$(cat "/proc/$p1/status" 2>/dev/null || true)"
[[ -z "$st" ]] || {
  expect "full host uid is the sandbox user" "$(printf 'Uid:\t%s\t%s\t%s\t%s' "$SBU" "$SBU" "$SBU" "$SBU")" "$st"
  expect "full host gid is the sandbox group" "$(printf 'Gid:\t%s\t%s\t%s\t%s' "$SBG" "$SBG" "$SBG" "$SBG")" "$st"
  grep -Eq '^Groups:[[:space:]]*$' <<<"$st" || fail "full instance keeps host groups: $(grep ^Groups <<<"$st")"
}
wait "$cgpid" || fail "full cgroup run: $(cat "$T/cg.out")"
[[ -n "$procs" ]] || fail "full rung process not in $CG"
expect "full cgroup ns root" "0::/" "$(cat "$T/cg.out")"
# exec-into keeps the instance policy without being told: same cgroup (at
# the cgroup-ns root, not "/../<caller's>"), rlimits and seccomp.
out="$(timeout 60 "$H" enter "${FULL[@]}" --cgroup "$CG" --nofile 77 \
  --exec /bin/busybox --exec sh --exec -c \
  --exec 'cat /proc/self/cgroup; echo "nofile=$(ulimit -n)"; /bin/busybox grep Seccomp: /proc/self/status' \
  -- /bin/busybox sleep 30 2>&1)" || fail "enter cgroup: $out"
expect "enter cgroup" "0::/" "$(echo "$out" | head -1)"
[[ "$(echo "$out" | head -1)" == "0::/" ]] || fail "enter cgroup: got $out"
expect "enter rlimit" "nofile=77" "$out"
expect "enter seccomp policy" "Seccomp:	2" "$out"

# --- peer check (isolation.isSandboxed) for daemon socket authorization:
# a process in the instance cgroup / another pid ns is sandboxed, the host
# shell is not, a gone pid fails closed.
"$H" run "${FULL[@]}" --cgroup "$CG" -- /bin/busybox sleep 20 >"$T/peer.out" 2>&1 &
peerpid=$!
inst=""
for _ in $(seq 50); do inst="$(head -n1 "$CG/cgroup.procs")"; [[ -n "$inst" ]] && break; sleep 0.1; done
[[ -n "$inst" ]] || fail "peer: instance not in $CG: $(cat "$T/peer.out")"
expect "peer in instance cgroup" "sandboxed=1" "$("$H" sandboxed "$inst" "$CG" 2>&1)"
expect "peer in instance cgroup (hierarchy path)" "sandboxed=1" "$("$H" sandboxed "$inst" "/$CGNAME" 2>&1)"
expect "peer in instance pid ns" "sandboxed=1" "$("$H" sandboxed "$inst" 2>&1)"
expect "host shell is not sandboxed" "sandboxed=0" "$("$H" sandboxed $$ "$CG" 2>&1)"
expect "unresolvable root fails closed" "sandboxed=1" "$("$H" sandboxed $$ "$CG-missing" 2>&1)"
expect "dot-dot root fails closed" "sandboxed=1" "$("$H" sandboxed $$ "$CG/.." 2>&1)"
echo 1 >"$CG/cgroup.kill"
wait "$peerpid" || true
expect "gone pid fails closed" "sandboxed=1" "$("$H" sandboxed "$inst" 2>&1)"

# --- limits_only rlimits
out="$("$H" run --rung limits_only --cwd / --nofile 99 -- /bin/sh -c 'ulimit -n' 2>&1)" || fail "rlimit: $out"
expect "limits_only rlimit" "99" "$out"

# --- rung light, as root and as uid 65534 (rootless)
mkdir -p "$T/lws-root" "$T/ltmp-root" "$T/lws-nobody" "$T/ltmp-nobody"
chown 65534:65534 "$T/lws-root" "$T/ltmp-root" "$T/lws-nobody" "$T/ltmp-nobody"
echo victim >"$T/victim"; chmod 644 "$T/victim"
# light as root without a drop uid is refused
out="$("$H" run --rung light --ws "$T/lws-root" -- /bin/true 2>&1)" && fail "light as root without --uid should fail"
expect "light root needs uid" "spec.uid" "$out"
for who in root nobody; do
  pre=()
  [[ $who == nobody ]] && pre=(setpriv --reuid=65534 --regid=65534 --clear-groups)
  # Landlock's /etc/passwd rule is per inode: a concurrent useradd/userdel
  # elsewhere on the host replaces the file and the probe sees ACCES.
  pw_ino="$(stat -c %i /etc/passwd)"
  out="$("${pre[@]}" "$H" run --rung light --uid 65534 --gid 65534 --ws "$T/lws-$who" --tmp "$T/ltmp-$who" --ro "$H" --ro /proc/self -- /bin/sh -c "
echo uid=\$(id -u)
$H probe open /etc/shadow
$H probe open /root
$H probe open /etc/passwd
$H probe write /workspace/x
$H probe write $T/ltmp-$who/t
$H probe write $T/outside
$H probe connect 127.0.0.1 $PORT
$H probe syscall keyctl
pwd
echo hello > in-ws
while read -r l; do case \"\$l\" in Cap*) echo \"\$l\";; esac; done </proc/self/status
$H probe chmod $T/victim
echo groups=\$(id -G)
" 2>&1)" || fail "light $who: $out"
  expect "light $who shadow" "open: ACCES" "$(echo "$out" | sed -n 2p)"
  expect "light $who /root" "open: ACCES" "$(echo "$out" | sed -n 3p)"
  if [[ "$(stat -c %i /etc/passwd)" == "$pw_ino" ]]; then
    expect "light $who passwd" "open: OK" "$(echo "$out" | sed -n 4p)"
  else
    echo "note: /etc/passwd replaced during the light $who run; passwd check skipped"
  fi
  expect "light $who tmp rw" "write: OK" "$(echo "$out" | sed -n 6p)"
  expect "light $who outside ro" "write: ACCES" "$(echo "$out" | sed -n 7p)"
  reject "light $who net" "connect: OK" "$(echo "$out" | sed -n 8p)"
  expect "light $who seccomp" "keyctl: PERM" "$out"
  expect "light $who cwd" "$T/lws-$who" "$out"
  [[ "$(cat "$T/lws-$who/in-ws")" == hello ]] || fail "light $who workspace write"
  [[ ! -e "$T/outside" ]] || fail "light $who wrote outside"
  expect "light $who uid" "uid=65534" "$out"
  for cap in CapEff CapPrm CapInh CapAmb; do expect "light $who $cap" "$cap:	0000000000000000" "$out"; done
  [[ $who == root ]] && expect "light root CapBnd" "CapBnd:	0000000000000000" "$out"
  expect "light $who chmod" "chmod: PERM" "$out"
  [[ "$(stat -c %a "$T/victim")" == 644 ]] || fail "light $who changed a host file's mode"
  expect "light $who groups" "groups=65534" "$out"
done

# a refused net namespace (test hook) keeps the rest and still denies UDP/TCP
out="$("$H" run --rung light --uid 65534 --gid 65534 --refuse-ns net --ws "$T/lws-root" --ro "$H" -- /bin/sh -c "
$H probe udp
$H probe connect 127.0.0.1 $PORT
echo pid=\$\$
" 2>&1)" || fail "light no-netns: $out"
expect "light no-netns reported" "missing=net," "$out"
expect "light no-netns warning" "c3h: warning: no network namespace: outbound sockets are blocked" "$out"
expect "light no-netns warning is actionable" "git over ssh and curl will fail" "$out"
expect "light no-netns inet seccomp" "inet_seccomp=1" "$out"
expect "light no-netns udp" "udp socket: PERM" "$out"
expect "light no-netns tcp" "socket: PERM" "$out"
expect "light no-netns keeps pidns" "pid=1" "$out"

# no net ns: an allowlist, not a denylist. vsock and inet socketpair fail;
# without Landlock ABI 6 (this host has 4) even socket(AF_UNIX) fails, so a
# host abstract socket is out of reach; socketpair(AF_UNIX) still works.
ABS="pelican-c3-e2e-$$-$RANDOM"
"$H" listen-abstract "$ABS" >"$T/abs.out" 2>&1 &
APID=$!
for _ in $(seq 30); do grep -q listening "$T/abs.out" && break; sleep 0.1; done
"$H" probe abstract "$ABS" 2>&1 | grep -q "unix connect: OK" || fail "abstract listener not reachable from host"
NOSOCK="$H probe socket vsock; $H probe socketpair inet stream; $H probe socket inet6; $H probe socketpair unix stream; $H probe socket unix; $H probe abstract $ABS; true"
out="$("$H" run --rung light --uid 65534 --gid 65534 --refuse-ns net --ws "$T/lws-root" --ro "$H" -- /bin/sh -c "$NOSOCK" 2>&1)" || fail "light no-netns families: $out"
expect "no-netns vsock" "socket: PERM" "$(echo "$out" | grep -v '^c3h' | sed -n 1p)"
expect "no-netns inet socketpair" "socketpair: PERM" "$(echo "$out" | grep -v '^c3h' | sed -n 2p)"
expect "no-netns inet6" "socket: PERM" "$(echo "$out" | grep -v '^c3h' | sed -n 3p)"
expect "no-netns unix socketpair" "socketpair: OK" "$(echo "$out" | grep -v '^c3h' | sed -n 4p)"
if [[ "$out" == *"unix_denied=1"* ]]; then
  expect "no-netns unix denied" "socket: PERM" "$(echo "$out" | grep -v '^c3h' | sed -n 5p)"
  expect "no-netns abstract out of reach" "unix socket: PERM" "$(echo "$out" | grep -v '^c3h' | sed -n 6p)"
else
  expect "no-netns abi6 abstract scoped" "unix connect: PERM" "$(echo "$out" | grep -v '^c3h' | sed -n 6p)"
fi
# --allow-unix keeps AF_UNIX (reported), the other families stay denied
out="$("$H" run --rung light --uid 65534 --gid 65534 --refuse-ns net --allow-unix --ws "$T/lws-root" --ro "$H" -- /bin/sh -c "$NOSOCK" 2>&1)" || fail "light no-netns allow-unix: $out"
expect "allow-unix vsock" "socket: PERM" "$(echo "$out" | grep -v '^c3h' | sed -n 1p)"
expect "allow-unix unix" "socket: OK" "$(echo "$out" | grep -v '^c3h' | sed -n 5p)"
if [[ "$out" == *"host_unix=1"* ]]; then
  expect "allow-unix reports abstract reach" "unix connect: OK" "$(echo "$out" | grep -v '^c3h' | sed -n 6p)"
fi
kill "$APID" 2>/dev/null || true
wait "$APID" 2>/dev/null || true
APID=""

# --- unix-socket escape (the judge's D-Bus attack shape). A host listener on
# a pathname socket the instance's uid/path can reach (like
# /run/user/<uid>/bus) plus a host abstract socket. From inside, socket(AF_UNIX)
# fails with EPERM in full (root) and light (rootless temp user), network
# allowed or not, and the listeners log no connection. socketpair still works.
TU="ptjfsec$(printf '%04x' $((RANDOM)))"
id "$TU" >/dev/null 2>&1 && fail "temp user $TU already exists"
useradd --system --no-create-home --shell /usr/sbin/nologin "$TU" || fail "useradd $TU"
TU_CREATED=1
TUID="$(id -u "$TU")"; TGID="$(id -g "$TU")"
ASU=(setpriv --reuid="$TUID" --regid="$TGID" --clear-groups)
UB="$T/run-user"; mkdir -p "$UB" "$T/lws-tu"; chown "$TU:" "$UB" "$T/lws-tu"; chmod 700 "$UB"
"${ASU[@]}" "$H" listen-unix "$UB/bus" >"$T/bus.log" 2>&1 &
BPID=$!
"$H" listen-unix "$T/ws/bus" >"$T/wsbus.log" 2>&1 &
WPID=$!
ABS2="pelican-c3-bus-$$-$RANDOM"
"$H" listen-abstract "$ABS2" >"$T/abs2.log" 2>&1 &
A2PID=$!
for f in bus wsbus abs2; do
  for _ in $(seq 30); do grep -q listening "$T/$f.log" && break; sleep 0.1; done
  grep -q listening "$T/$f.log" || fail "listener $f did not start: $(cat "$T/$f.log")"
done
# Sanity: from the host each listener is reachable and logs the connection.
"${ASU[@]}" "$H" probe unixconnect "$UB/bus" 2>&1 | grep -q "unix connect: OK" || fail "host cannot reach the bus socket"
"$H" probe unixconnect "$T/ws/bus" 2>&1 | grep -q "unix connect: OK" || fail "host cannot reach the workspace socket"
"$H" probe abstract "$ABS2" 2>&1 | grep -q "unix connect: OK" || fail "host cannot reach the abstract socket"
sleep 0.3
for f in bus wsbus abs2; do [[ "$(grep -c accepted "$T/$f.log")" == 1 ]] || fail "listener $f did not log the host connection"; done
cat >"$T/attack.py" <<EOF
import socket, errno
for addr in ("$UB/bus", "\0$ABS2"):
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(addr)
        print("py connect: OK")
    except OSError as e:
        print("py connect:", errno.errorcode.get(e.errno, e.errno))
a, b = socket.socketpair()
a.sendall(b"x")
print("py socketpair:", "OK" if b.recv(1) == b"x" else "BAD")
EOF
chmod 644 "$T/attack.py"
for net in "" --share-net; do
  out="$("${ASU[@]}" "$H" run --rung light $net --ws "$T/lws-tu" --ro "$H" --ro "$T/attack.py" -- /bin/sh -c "
id -u
$H probe unixconnect $UB/bus
$H probe abstract $ABS2
$H probe socketpair unix stream
python3 $T/attack.py
" 2>&1)" || true
  # Unmapped user namespace: the operator uid shows as the overflow uid.
  expect "light rootless ${net:-netns} unmapped uid" "65534" "$(echo "$out" | sed -n 1p)"
  expect "light rootless ${net:-netns} bus socket" "unix socket: PERM" "$(echo "$out" | sed -n 2p)"
  expect "light rootless ${net:-netns} abstract" "unix socket: PERM" "$(echo "$out" | sed -n 3p)"
  expect "light rootless ${net:-netns} socketpair" "socketpair: OK" "$(echo "$out" | sed -n 4p)"
  expect "light rootless ${net:-netns} python bus" "py connect: EPERM" "$(echo "$out" | sed -n 5p)"
  expect "light rootless ${net:-netns} python abstract" "py connect: EPERM" "$(echo "$out" | sed -n 6p)"
  expect "light rootless ${net:-netns} python socketpair" "py socketpair: OK" "$out"
done
for net in "" --share-net; do
  out="$("$H" run "${FULL[@]}" $net -- /bin/busybox sh -c "
/bin/c3h probe unixconnect /workspace/bus
/bin/c3h probe abstract $ABS2
/bin/c3h probe socketpair unix stream
/bin/c3h probe socketpair unix dgram
" 2>&1)" || true
  expect "full ${net:-netns} workspace socket" "unix socket: PERM" "$(echo "$out" | sed -n 1p)"
  expect "full ${net:-netns} abstract" "unix socket: PERM" "$(echo "$out" | sed -n 2p)"
  expect "full ${net:-netns} socketpair" "socketpair: OK" "$(echo "$out" | sed -n 3p)"
  expect "full ${net:-netns} dgram socketpair" "socketpair: PERM" "$(echo "$out" | sed -n 4p)"
done
sleep 0.3
for f in bus wsbus abs2; do
  [[ "$(grep -c accepted "$T/$f.log")" == 1 ]] || fail "listener $f logged a connection from a sandbox: $(cat "$T/$f.log")"
done
# --- light rootless TCP: network allowed reaches a host listener, denied does not
# Landlock ABI 4+ used to handle TCP connect with no port rules whatever the
# policy, so network "allow" still got EACCES (agents could not reach LLM
# APIs). Allowed: the instance shares the host net namespace (same ns inode)
# and connects to the host's 127.0.0.1 listener. Denied: the connect fails.
host_netns="$(readlink /proc/self/ns/net)"
for net in --share-net ""; do
  out="$("${ASU[@]}" "$H" run --rung light $net --ws "$T/lws-tu" --ro "$H" -- /bin/sh -c "
readlink /proc/self/ns/net
$H probe connect 127.0.0.1 $PORT
" 2>&1)" || true
  if [[ -n "$net" ]]; then
    expect "light rootless share-net same netns" "$host_netns" "$(echo "$out" | sed -n 1p)"
    expect "light rootless share-net tcp connect" "connect: OK" "$out"
  else
    reject "light rootless netns same netns" "$host_netns" "$(echo "$out" | sed -n 1p)"
    reject "light rootless netns tcp connect" "connect: OK" "$out"
    expect "light rootless netns tcp connect fails" "connect: " "$out"
  fi
done

# An inherited AF_UNIX fd: refused as stdio, closed when above stdio.
out="$(python3 - "$H" "$T/lws-root" <<'EOF' 2>&1
import socket, subprocess, sys
h, ws = sys.argv[1], sys.argv[2]
a, b = socket.socketpair()
r = subprocess.run([h, "run", "--rung", "light", "--uid", "65534", "--gid", "65534", "--share-net", "--ws", ws, "--", "/bin/true"], stdout=b, stderr=subprocess.PIPE)
print("stdio rc=%d %s" % (r.returncode, r.stderr.decode().strip()))
fd = b.fileno()
r = subprocess.run([h, "run", "--rung", "light", "--uid", "65534", "--gid", "65534", "--share-net", "--ws", ws, "--", "/bin/sh", "-c", "test ! -e /proc/self/fd/%d && echo fd-closed" % fd], pass_fds=(fd,), capture_output=True)
print("inherit rc=%d %s" % (r.returncode, r.stdout.decode().strip()))
EOF
)"
expect "unix stdio refused (network allowed)" "is a unix socket" "$out"
reject "unix stdio refused rc" "stdio rc=0" "$out"
expect "inherited unix fd closed" "inherit rc=0 fd-closed" "$out"
# --- cross-process access: rung light has no pid namespace guarantee, so a
# sandbox could reach the operator's other same-uid processes. ptrace,
# pidfd_getfd and process_vm_readv/writev are EPERM from seccomp: on a host
# process of the same uid, and on the sandbox's own child (which Yama scope
# 1 would allow, so only the filter can refuse it). A host run as the same
# user shows the child calls do work without the filter.
cat >"$T/xproc.py" <<'EOF'
import ctypes, errno, os, platform, signal, sys, time
# Cross-process access: ptrace, pidfd_getfd, process_vm_readv/writev on a
# host same-uid process (argv[1]) and on our own child (which Yama scope 1
# allows, so only seccomp can refuse it there).
NR = {
    "x86_64": {"ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311, "pidfd_open": 434, "pidfd_getfd": 438},
    "aarch64": {"ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271, "pidfd_open": 434, "pidfd_getfd": 438},
}[platform.machine()]
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long

def call(name, *args):
    ctypes.set_errno(0)
    r = libc.syscall(ctypes.c_long(NR[name]), *[ctypes.c_long(a) for a in args])
    if r >= 0:
        return "OK", r
    e = ctypes.get_errno()
    return errno.errorcode.get(e, str(e)), r

class Iov(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]

buf = ctypes.create_string_buffer(8)
iov = Iov(ctypes.cast(buf, ctypes.c_void_p), 8)

def probe(label, pid, write):
    print("xp %s ptrace:" % label, call("ptrace", 16, pid, 0, 0)[0])  # PTRACE_ATTACH
    st, pfd = call("pidfd_open", pid, 0)
    if st == "OK":
        print("xp %s pidfd_getfd:" % label, call("pidfd_getfd", pfd, 0, 0)[0])
        os.close(pfd)
    else:
        # Host pid not visible (pid namespace): any pidfd shows the filter.
        st2, own = call("pidfd_open", os.getpid(), 0)
        print("xp %s pidfd_getfd:" % label, call("pidfd_getfd", own, 0, 0)[0] if st2 == "OK" else "nopidfd-" + st2)
    a = ctypes.addressof(iov)
    print("xp %s process_vm_readv:" % label, call("process_vm_readv", pid, a, 1, a, 1, 0)[0])
    if write: print("xp %s process_vm_writev:" % label, call("process_vm_writev", pid, a, 1, a, 1, 0)[0])

child = os.fork()
if child == 0:
    time.sleep(30)
    os._exit(0)
try:
    probe("host", int(sys.argv[1]), False)
    probe("child", child, True)
finally:
    os.kill(child, signal.SIGKILL)
    os.waitpid(child, 0)
EOF
chmod 644 "$T/xproc.py"
"${ASU[@]}" sleep 120 &
XPID=$!
out="$("${ASU[@]}" python3 "$T/xproc.py" "$XPID" 2>&1)" || fail "host xproc: $out"
for l in "child ptrace" "child pidfd_getfd" "child process_vm_readv" "child process_vm_writev"; do
  expect "host (no filter) $l" "xp $l: OK" "$out"
done
for net in "" --share-net; do
  out="$("${ASU[@]}" "$H" run --rung light $net --ws "$T/lws-tu" --ro "$H" --ro "$T/xproc.py" -- python3 "$T/xproc.py" "$XPID" 2>&1)" || fail "light xproc ${net:-netns}: $out"
  for l in "host ptrace" "host pidfd_getfd" "host process_vm_readv" "child ptrace" "child pidfd_getfd" "child process_vm_readv" "child process_vm_writev"; do
    expect "light rootless ${net:-netns} $l" "xp $l: EPERM" "$out"
  done
done
kill "$XPID" 2>/dev/null || true; wait "$XPID" 2>/dev/null || true; XPID=""

for p in BPID WPID A2PID; do kill "${!p}" 2>/dev/null || true; wait "${!p}" 2>/dev/null || true; eval "$p=''"; done

# ruid 0 with euid 65534: refused, never run with uid 0 left over
out="$(setpriv --euid=65534 "$H" run --rung light --uid 65534 --gid 65534 --ws "$T/lws-root" -- /bin/true 2>&1)" && fail "ruid 0 / euid 65534 accepted: $out"
expect "light ruid 0 refused" "cannot be dropped" "$out"

# a granted path that contains the daemon run dir is refused
mkdir -p "$T/rundir"
out="$("$H" run --rung light --uid 65534 --gid 65534 --run-dir "$T/rundir" --rw "$T" -- /bin/true 2>&1)" && fail "path over the run dir accepted: $out"
expect "light run dir" "overlaps the daemon run dir" "$out"

# a workspace replaced by a symlink is refused, for light and full
ln -s /etc "$T/lws-link"
out="$("$H" run --rung light --uid 65534 --gid 65534 --ws "$T/lws-link" -- /bin/true 2>&1)" && fail "symlinked workspace accepted (light)"
expect "light symlink ws" "symlink is not allowed" "$out"
out="$("$H" run --rung full --lower "$T/low" --upper "$T/up" --work "$T/wk" --ws "$T/lws-link" --map "$SBU" -- /bin/busybox true 2>&1)" && fail "symlinked workspace accepted (full)"
expect "full symlink ws" "symlink is not allowed" "$out"

# enter on a light instance: same cgroup, rlimits, Landlock and seccomp
out="$(timeout 60 "$H" enter --rung light --uid 65534 --gid 65534 --ws "$T/lws-root" --ro "$H" --ro /proc/self --cgroup "$CG" --nofile 66 \
  --exec /bin/sh --exec -c --exec "while read -r l; do echo \"\$l\"; done </proc/self/cgroup; echo nofile=\$(ulimit -n); id -u; $H probe open /etc/shadow; $H probe syscall keyctl; true" \
  -- /bin/sleep 30 2>&1)" || fail "light enter: $out"
expect "light enter cgroup" "0::/$CGNAME" "$out"
expect "light enter rlimit" "nofile=66" "$out"
expect "light enter uid" "65534" "$out"
expect "light enter landlock" "open: ACCES" "$out"
expect "light enter seccomp" "keyctl: PERM" "$out"

# --- no-net stdio: an inherited TCP socket as stdout is refused (the
# inherited fd is snapshotted and checked); limits_only has no net policy
out="$("$H" run --rung light --uid 65534 --gid 65534 --ws "$T/lws-root" --ro "$H" -- /bin/true 2>&1 >/dev/tcp/127.0.0.1/"$PORT")" \
  && fail "light with an inherited tcp stdout should be refused"
expect "no-net inherited tcp stdout" "stdio 1 is a non-unix socket" "$out"
"$H" run --rung limits_only --cwd / -- /bin/true >/dev/tcp/127.0.0.1/"$PORT" || fail "limits_only tcp stdout"

# --- fds 0 and 1 closed: output and setup errors still work
out="$("$H" run --rung limits_only --cwd / -- /bin/sh -c 'echo ok-stderr >&2' 2>&1 0<&- 1>&-)" || fail "closed stdio run: $out"
expect "closed stdio output" "ok-stderr" "$out"
out="$("$H" run --rung limits_only --cwd / -- /nonexistent/pelican-prog 2>&1 0<&- 1>&-)" && fail "closed stdio: missing program should fail"
expect "closed stdio setup error" "exec /nonexistent/pelican-prog: NOENT" "$out"

# --- rootless rung full fails clearly on this AppArmor-restricted host
mkdir -p "$T/nb/up" "$T/nb/wk"; chown -R 65534:65534 "$T/nb"
if [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == 1 ]]; then
  out="$(setpriv --reuid=65534 --regid=65534 --clear-groups "$H" run --rung full --lower "$T/low" --upper "$T/nb/up" --work "$T/nb/wk" -- /bin/busybox true 2>&1)" \
    && fail "rootless full should fail here"
  expect "rootless full message" "use rung light" "$out"
fi

# --- none of this run's mounts leaked into the host namespace (only our
# own mktemp path counts: other tests may mount things concurrently)
if grep -F -- "$T" /proc/self/mountinfo; then fail "sandbox mount under $T leaked to host"; fi
echo "c3 isolation: all checks passed"
