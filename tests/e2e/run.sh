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
