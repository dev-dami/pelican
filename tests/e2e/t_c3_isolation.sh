#!/usr/bin/env bash
# c3 isolation, real Linux behaviour. Builds the c3h harness from
# src/isolation/testbin.zig and checks every rung:
#   full (root): id, hostname, private / (no host files), pid 1, no network,
#                writes land in upper, workspace bind, seccomp, cgroup join,
#                exec-into via pidfd setns.
#   light (root and uid 65534 via setpriv): landlock blocks /etc/shadow and
#                /root, workspace rw, network denied, seccomp.
#   limits_only: cgroup join, rlimits.
# Rootless rung full must fail with a clear message on this host.
# Cleans up its temp dir, cgroup and listener; verifies no mounts leak.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
if ! command -v zig >/dev/null; then echo "skip: zig not on PATH"; exit 0; fi
if [[ $(id -u) -ne 0 ]]; then echo "skip: needs root (it also tests rootless via setpriv)"; exit 0; fi
if [[ ! -x /usr/bin/busybox ]]; then echo "skip: needs static /usr/bin/busybox for the rootfs"; exit 0; fi

T="$(mktemp -d /tmp/pelican-c3-e2e.XXXXXX)"
CG="/sys/fs/cgroup/pelican-test-c3-$$"
LPID=""
cleanup() {
  [[ -n "$LPID" ]] && kill "$LPID" 2>/dev/null || true
  [[ -d "$CG" ]] && rmdir "$CG" 2>/dev/null || true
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
# A fixed path under the gitignored .zig-cache keeps zig's cache warm.
B="$repo/.zig-cache/c3h-build"
rm -rf "$B"; mkdir -p "$B"
cp -r "$repo/src" "$B/src"
cp "$repo/src/isolation/testbin.zig" "$B/src/c3h.zig"
( cd "$B" && zig build-exe src/c3h.zig -O Debug -femit-bin="$T/c3h" \
    --cache-dir "$repo/.zig-cache" \
    --global-cache-dir "${ZIG_GLOBAL_CACHE_DIR:-$repo/.zig-cache/c3-global}" ) \
  || fail "harness build"
H="$T/c3h"
mounts_before="$(wc -l </proc/self/mountinfo)"

# --- host listener: inside a sandbox 127.0.0.1 must not reach it
PORT=$((20000 + RANDOM % 20000))
nc -lk 127.0.0.1 "$PORT" >/dev/null 2>&1 &
LPID=$!
sleep 0.3
"$H" probe connect 127.0.0.1 "$PORT" 2>&1 | grep -q "connect: OK" || fail "host listener not reachable from host"

# --- rung full (root)
mkdir -p "$T/low/bin" "$T/up" "$T/wk" "$T/ws"
cp /usr/bin/busybox "$T/low/bin/busybox"
cp "$H" "$T/low/bin/c3h"
FULL=(--rung full --lower "$T/low" --upper "$T/up" --work "$T/wk" --ws "$T/ws" --hostname sbx-e2e)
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
[[ "$(cat "$T/up/in-upper")" == up ]] || fail "write did not land in upper"
[[ "$(cat "$T/ws/in-ws")" == ws ]] || fail "write did not land in workspace"
[[ ! -e "$T/low/in-upper" ]] || fail "lower layer was modified"

# uid inside
out="$("$H" run "${FULL[@]}" --uid 1000 --gid 1000 -- /bin/busybox id 2>&1)" || fail "uid inside: $out"
expect "full uid inside" "uid=1000 gid=1000" "$out"

# setup error comes back with a clear message
out="$("$H" run "${FULL[@]}" -- /bin/does-not-exist 2>&1)" && fail "missing program should fail"
expect "full exec error" "exec /bin/does-not-exist: NOENT" "$out"
out="$("$H" run --rung full --upper "$T/up" --work "$T/wk" -- /bin/true 2>&1)" && fail "no lower should fail"
expect "full spec error" "rootfs.lower" "$out"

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

# --- cgroup join (CLONE_INTO_CGROUP)
mkdir "$CG"
out="$("$H" run --rung limits_only --cgroup "$CG" --cwd / -- /bin/cat /proc/self/cgroup 2>&1)" || fail "limits cgroup: $out"
expect "limits_only cgroup" "0::/pelican-test-c3-$$" "$out"
"$H" run "${FULL[@]}" --cgroup "$CG" -- /bin/busybox sh -c 'cat /proc/self/cgroup; /bin/busybox sleep 3' >"$T/cg.out" 2>&1 &
cgpid=$!
procs=""
for _ in $(seq 30); do procs="$(cat "$CG/cgroup.procs")"; [[ -n "$procs" ]] && break; sleep 0.1; done
wait "$cgpid" || fail "full cgroup run: $(cat "$T/cg.out")"
[[ -n "$procs" ]] || fail "full rung process not in $CG"
expect "full cgroup ns root" "0::/" "$(cat "$T/cg.out")"
# exec-into joins the cgroup too: at the cgroup-ns root, not "/../<caller's>"
out="$("$H" enter "${FULL[@]}" --cgroup "$CG" --exec /bin/busybox --exec cat --exec /proc/self/cgroup \
  -- /bin/busybox sleep 30 2>&1)" || fail "enter cgroup: $out"
[[ "$out" == "0::/" ]] || fail "enter cgroup: got $out"

# --- limits_only rlimits
out="$("$H" run --rung limits_only --cwd / --nofile 99 -- /bin/sh -c 'ulimit -n' 2>&1)" || fail "rlimit: $out"
expect "limits_only rlimit" "99" "$out"

# --- rung light, as root and as uid 65534 (rootless)
mkdir -p "$T/lws-root" "$T/ltmp-root" "$T/lws-nobody" "$T/ltmp-nobody"
chown 65534:65534 "$T/lws-nobody" "$T/ltmp-nobody"
for who in root nobody; do
  pre=()
  [[ $who == nobody ]] && pre=(setpriv --reuid=65534 --regid=65534 --clear-groups)
  out="$("${pre[@]}" "$H" run --rung light --ws "$T/lws-$who" --tmp "$T/ltmp-$who" --ro "$H" -- /bin/sh -c "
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
" 2>&1)" || fail "light $who: $out"
  expect "light $who shadow" "open: ACCES" "$(echo "$out" | sed -n 2p)"
  expect "light $who /root" "open: ACCES" "$(echo "$out" | sed -n 3p)"
  expect "light $who passwd" "open: OK" "$(echo "$out" | sed -n 4p)"
  expect "light $who tmp rw" "write: OK" "$(echo "$out" | sed -n 6p)"
  expect "light $who outside ro" "write: ACCES" "$(echo "$out" | sed -n 7p)"
  reject "light $who net" "connect: OK" "$(echo "$out" | sed -n 8p)"
  expect "light $who seccomp" "keyctl: PERM" "$out"
  expect "light $who cwd" "$T/lws-$who" "$out"
  [[ "$(cat "$T/lws-$who/in-ws")" == hello ]] || fail "light $who workspace write"
  [[ ! -e "$T/outside" ]] || fail "light $who wrote outside"
done

# --- rootless rung full fails clearly on this AppArmor-restricted host
mkdir -p "$T/nb/up" "$T/nb/wk"; chown -R 65534:65534 "$T/nb"
if [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == 1 ]]; then
  out="$(setpriv --reuid=65534 --regid=65534 --clear-groups "$H" run --rung full --lower "$T/low" --upper "$T/nb/up" --work "$T/nb/wk" -- /bin/busybox true 2>&1)" \
    && fail "rootless full should fail here"
  expect "rootless full message" "use rung light" "$out"
fi

# --- no mounts leaked into the host namespace
mounts_after="$(wc -l </proc/self/mountinfo)"
[[ "$mounts_before" == "$mounts_after" ]] || fail "mount table changed: $mounts_before -> $mounts_after"
grep -q "pelican-c3-e2e" /proc/self/mountinfo && fail "sandbox mount leaked to host"
echo "c3 isolation: all checks passed"
