#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# c2 cgroup e2e: builds the cgroup module's test binary and runs it against
# the real kernel.
#  1. root: tree under a per-run subtree /sys/fs/cgroup/pelican-test-c2-run.XXXXXX
#     (limits, move, pids.max, PSI, freeze, remove, the rootless layout on a
#     stand-in delegated group), then checks nothing is left behind in it and
#     no helper process of THIS run (markers carry its run id) survived.
#  2. rootless, delegated: temp user ptc2 inside
#     `systemd-run --user --scope -p Delegate=yes`.
#  3. rootless, not delegated: same user outside a scope -> "unavailable".
# Steps 2-3 need root, setpriv, systemd-run and useradd; else they print SKIP.
# Exits 0 (SKIP) when not root, no cgroup v2, or no zig.
# Cleanup removes only what this run created: its own mktemp cgroup subtree,
# its scratch dir, and the user if it made it.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
user="ptc2$$"

if [[ $(id -u) -ne 0 || ! -e /sys/fs/cgroup/cgroup.controllers ]] || ! command -v zig >/dev/null; then
  echo "SKIP: needs root, cgroup v2 and zig"; exit 0
fi

work="$(mktemp -d /tmp/pelican-c2-e2e.XXXXXX)"
# Helper argv markers are pelican-c2-<tag>-<run id> (see live_test.zig);
# the survivor scan matches only this run's id, never other runs' helpers.
run_id="r$$${work##*.}"
helper_re="pelican-c2-[a-z]+-${run_id}( |\$)"
run=""
created_user=0
cleanup() {
  if [[ $created_user -eq 1 ]]; then
    uid="$(id -u "$user" 2>/dev/null || true)"
    [[ -n "$uid" ]] && systemctl stop "user@$uid.service" 2>/dev/null || true
    userdel "$user" 2>/dev/null || true
  fi
  if [[ -n "$run" && -d "$run" ]]; then
    # Kill (never migrate) anything left in our subtree, then remove it.
    echo 1 > "$run/cgroup.kill" 2>/dev/null || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      find "$run" -depth -type d -exec rmdir {} \; 2>/dev/null || true
      [[ -d "$run" ]] || break
      sleep 0.2
    done
  fi
  rm -rf "$work"
}
trap cleanup EXIT

bin="$work/cgtest"
(cd "$repo" && zig test src/cgroup/root.zig -femit-bin="$bin" --test-no-exec)
chmod 755 "$work" "$bin"

run="$(mktemp -d /sys/fs/cgroup/pelican-test-c2-run.XXXXXX)"
ctl=""
for c in memory cpu pids io; do
  if grep -qw "$c" "$run/cgroup.controllers"; then ctl="$ctl +$c"; fi
done
echo "${ctl# }" > "$run/cgroup.subtree_control"

echo "== root ($run)"
out="$(PELICAN_C2_RUN_ID="$run_id" PELICAN_C2_MARKERS=1 PELICAN_C2_TEST_ROOT="$run/base" timeout 300 "$bin" 2>&1)" || { echo "$out" | tail -n 30; exit 1; }
echo "$out" | tail -n 4
# Skipped root cases must not pass silently: every `test "live root:` case
# prints a marker when it finishes.
want="$(grep -c '^test "live root:' "$repo/src/cgroup/live_test.zig")"
got="$(echo "$out" | grep -o 'c2-root-case ok: [a-z0-9-]*' | sort -u | wc -l || true)"
echo "ran $got root cases (want $want)"
[[ "$got" -eq "$want" && "$want" -gt 0 ]] || { echo "FAIL: root cases skipped or missing"; exit 1; }
left="$(find "$run" -mindepth 1 -type d | head -n 5)"
[[ -z "$left" ]] || { echo "FAIL: left behind: $left"; exit 1; }
if left="$(mark_pids "$helper_re")" && [[ -n $left ]]; then
  for hp in $left; do echo "# left: $hp $(tr '\0' ' ' <"/proc/$hp/cmdline" 2>/dev/null)"; done
  echo "FAIL: helper processes survived"; exit 1
fi
echo "no cgroups or helpers left"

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
out="$(timeout 120 "${as_user[@]}" PELICAN_C2_RUN_ID="$run_id" PELICAN_C2_ROOTLESS=1 systemd-run --user --scope -q -p Delegate=yes "$bin" 2>&1)" || { echo "$out" | tail -n 20; exit 1; }
echo "$out" | grep -E "rootless ok|passed"
echo "$out" | grep -q "rootless ok" || { echo "FAIL: rootless test did not run"; exit 1; }

echo "== rootless, no delegation"
out="$(timeout 60 "${as_user[@]}" PELICAN_C2_EXPECT_UNAVAILABLE=1 "$bin" 2>&1)" || { echo "$out" | tail -n 20; exit 1; }
echo "$out" | grep -E "unavailable:|passed"
echo "$out" | grep -q "unavailable: " || { echo "FAIL: unavailable test did not run"; exit 1; }
if left="$(mark_pids "$helper_re")" && [[ -n $left ]]; then
  for hp in $left; do echo "# left: $hp $(tr '\0' ' ' <"/proc/$hp/cmdline" 2>/dev/null)"; done
  echo "FAIL: helper processes survived"; exit 1
fi
echo "ok"
