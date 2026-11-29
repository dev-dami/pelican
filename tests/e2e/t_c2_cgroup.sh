#!/usr/bin/env bash
# c2 cgroup e2e: builds the cgroup module's test binary and runs it against
# the real kernel.
#  1. root: tree under /sys/fs/cgroup/pelican-test-c2 (limits, move, pids.max,
#     PSI, freeze, remove), then checks nothing is left behind.
#  2. rootless, delegated: temp user ptc2 inside
#     `systemd-run --user --scope -p Delegate=yes`.
#  3. rootless, not delegated: same user outside a scope -> "unavailable".
# Steps 2-3 need root, setpriv, systemd-run and useradd; else they print SKIP.
# Exits 0 (SKIP) when not root, no cgroup v2, or no zig.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
test_cg=/sys/fs/cgroup/pelican-test-c2
user=ptc2

if [[ $(id -u) -ne 0 || ! -e /sys/fs/cgroup/cgroup.controllers ]] || ! command -v zig >/dev/null; then
  echo "SKIP: needs root, cgroup v2 and zig"; exit 0
fi

work="$(mktemp -d /tmp/pelican-c2-e2e.XXXXXX)"
created_user=0
cleanup() {
  # Only remove what this run created (recorded below); never touch a
  # pre-existing account, never `userdel -r`.
  if [[ $created_user -eq 1 ]]; then
    uid="$(id -u "$user" 2>/dev/null || true)"
    [[ -n "$uid" ]] && systemctl stop "user@$uid.service" 2>/dev/null || true
    userdel "$user" 2>/dev/null || true
  fi
  # The transient --scope ends with its process; the test cgroups are ours.
  for d in "$test_cg" "$test_cg"-*; do
    [[ -d "$d" ]] && find "$d" -depth -type d -exec rmdir {} \; 2>/dev/null
  done
  true
  rm -rf "$work"
}
trap cleanup EXIT

bin="$work/cgtest"
(cd "$repo" && zig test src/cgroup/root.zig -femit-bin="$bin" --test-no-exec)
chmod 755 "$work" "$bin"

echo "== root"
out="$(PELICAN_C2_MARKERS=1 "$bin" 2>&1)" || { echo "$out" | tail -n 30; exit 1; }
echo "$out" | tail -n 4
# Skipped root cases must not pass silently: every `test "live root:` case
# prints a marker when it finishes.
want="$(grep -c '^test "live root:' "$repo/src/cgroup/live_test.zig")"
got="$(echo "$out" | grep -o 'c2-root-case ok: [a-z0-9-]*' | sort -u | wc -l || true)"
echo "ran $got root cases (want $want)"
[[ "$got" -eq "$want" && "$want" -gt 0 ]] || { echo "FAIL: root cases skipped or missing"; exit 1; }
for d in /sys/fs/cgroup/pelican-test-c2*; do
  [[ ! -e "$d" ]] || { echo "FAIL: $d left behind"; exit 1; }
done

if ! command -v setpriv >/dev/null || ! command -v systemd-run >/dev/null || ! command -v useradd >/dev/null; then
  echo "SKIP rootless: missing setpriv/systemd-run/useradd"; exit 0
fi
if id "$user" >/dev/null 2>&1; then
  echo "FAIL: user $user already exists; remove it first"; exit 1
fi
useradd -M -s /usr/sbin/nologin "$user"
created_user=1
uid="$(id -u "$user")"
# Transient start of the user manager (no linger, nothing persistent).
systemctl start "user@$uid.service"
as_user=(setpriv --reuid="$user" --regid="$user" --clear-groups env -i HOME="$work" PATH=/usr/bin:/bin
  XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus")

echo "== rootless, delegated scope"
out="$(timeout 120 "${as_user[@]}" PELICAN_C2_ROOTLESS=1 systemd-run --user --scope -q -p Delegate=yes "$bin" 2>&1)" || { echo "$out" | tail -n 20; exit 1; }
echo "$out" | grep -E "rootless ok|passed"
echo "$out" | grep -q "rootless ok" || { echo "FAIL: rootless test did not run"; exit 1; }

echo "== rootless, no delegation"
out="$(timeout 60 "${as_user[@]}" PELICAN_C2_EXPECT_UNAVAILABLE=1 "$bin" 2>&1)" || { echo "$out" | tail -n 20; exit 1; }
echo "$out" | grep -E "unavailable:|passed"
echo "$out" | grep -q "unavailable: " || { echo "FAIL: unavailable test did not run"; exit 1; }
echo "ok"
