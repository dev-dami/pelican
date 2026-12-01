#!/usr/bin/env bash
# End-to-end runner. Each test is tests/e2e/t_*.sh, run in its own temp HOME.
# A test passes when it exits 0. Uses $PELICAN, else zig-out/bin/pelican.
# Usage: tests/e2e/run.sh [name-filter]
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
if [[ ! -x "$PELICAN" ]]; then
  echo "run.sh: no binary at $PELICAN (run: zig build)" >&2
  exit 2
fi
export PELICAN
# Long-running tests (t_a2wave_density) run a reduced rung under the runner.
export PELICAN_E2E_RUNNER=1

# As root the full rung maps instance root onto security.sandbox_user: one
# temp account for the whole run, never pelican-sandbox. Tests that start a
# root daemon put it in their pelican.toml (PELICAN_TEST_SANDBOX_USER is read
# by the tests only; the daemon knows no such variable).
sb_created=""
if [[ $(id -u) -eq 0 && -z "${PELICAN_TEST_SANDBOX_USER:-}" ]]; then
  sb="ptsbrun$$"; sb="${sb:0:31}"
  if ! id -u "$sb" >/dev/null 2>&1 && useradd --system --no-create-home --shell /usr/sbin/nologin "$sb"; then
    sb_created="$sb"
    export PELICAN_TEST_SANDBOX_USER="$sb"
    trap 'pkill -KILL -u "$sb_created" 2>/dev/null; sleep 0.2; userdel "$sb_created" 2>/dev/null || echo "run.sh: could not delete user $sb_created" >&2' EXIT
  fi
fi

pass=0 fail=0 failed=()
[[ -e /sys/fs/cgroup/pelican ]] && live_cg_before=1 || live_cg_before=0
for t in "$here"/t_*.sh; do
  [[ -e "$t" ]] || continue
  name="$(basename "$t" .sh)"
  [[ -n "${1:-}" && "$name" != *"$1"* ]] && continue
  tmp="$(mktemp -d)"
  if out="$(cd "$tmp" && HOME="$tmp" XDG_RUNTIME_DIR="$tmp/run" bash "$t" 2>&1)"; then
    pass=$((pass + 1)); echo "ok   $name"
  else
    fail=$((fail + 1)); failed+=("$name"); echo "FAIL $name"; printf '%s\n' "$out" | sed 's/^/     /'
  fi
  rm -rf "$tmp"
  # Guard: no test may touch the live daemon's cgroup tree.
  if [[ $live_cg_before -eq 0 && -e /sys/fs/cgroup/pelican ]]; then
    fail=$((fail + 1)); failed+=("$name:live-cgroup"); echo "FAIL $name created the live /sys/fs/cgroup/pelican"
    live_cg_before=1
  fi
done
echo "e2e: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
