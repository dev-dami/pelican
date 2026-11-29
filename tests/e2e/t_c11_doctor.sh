#!/usr/bin/env bash
# c11: `pelican doctor` as the current user and, when root, as uid 65534 via
# setpriv. Checks the rung, the honest claim line, JSON shape and exit codes.
set -euo pipefail
: "${PELICAN:?}"

fail() { echo "FAIL: $*" >&2; exit 1; }
has() { grep -qF -- "$2" <<<"$1" || fail "expected '$2' in output of $3"; }

work="$(mktemp -d /tmp/pelican-c11-e2e.XXXXXX)"
cleanup() { rm -rf "$work"; }
trap cleanup EXIT
chmod 755 "$work"
cp "$PELICAN" "$work/pelican"
chmod 755 "$work/pelican"
P="$work/pelican"

# Bad flag: usage exit.
set +e; "$P" doctor --bogus >/dev/null 2>&1; rc=$?; set -e
[[ $rc -eq 64 ]] || fail "bad flag exit $rc, want 64"

# Current user, with paths pointed into the temp dir.
export PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
out="$("$P" doctor)" || fail "doctor exited $? as $(id -u)"
has "$out" "isolation rung:" "doctor"
has "$out" "usable: yes" "doctor"
json="$("$P" doctor --json)"
has "$json" '"usable":true' "doctor --json"
has "$json" '"rung":"' "doctor --json"

if [[ $(id -u) -eq 0 ]]; then
  has "$out" "mode: root" "root doctor"
  has "$out" "isolation rung: full" "root doctor"
  has "$out" "shares the host kernel" "root doctor"

  # A run dir owned by someone else is refused: exit 1 with a ✗ line.
  mkdir -m 700 "$work/foreign"
  chown 65534:65534 "$work/foreign"
  set +e; bad="$(PELICAN_RUN_DIR="$work/foreign" "$P" doctor)"; rc=$?; set -e
  [[ $rc -eq 1 ]] || fail "foreign run dir exit $rc, want 1"
  has "$bad" "✗ run dir" "foreign run dir"
  has "$bad" "owned by another user" "foreign run dir"

  if command -v setpriv >/dev/null; then
    asnobody() { setpriv --reuid 65534 --regid 65534 --clear-groups "$@"; }
    # Root's environment kept (HOME=/root etc.): must not use root's dirs.
    nb="$(cd / && asnobody env -u PELICAN_DATA_DIR -u PELICAN_RUN_DIR "$P" doctor)" \
      || fail "doctor as 65534 (root env) exited $?"
    has "$nb" "mode: rootless (uid 65534" "65534 doctor"
    has "$nb" "/tmp/pelican-65534" "65534 doctor run dir fallback"
    # Clean environment, no HOME at all.
    nb2="$(cd / && asnobody env -i "$P" doctor)" || fail "doctor as 65534 (env -i) exited $?"
    has "$nb2" "mode: rootless" "65534 env -i doctor"
    [[ "$nb2" != "$out" ]] || fail "root and 65534 output identical"
    restrict="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)"
    if [[ "$restrict" == 1 ]]; then
      has "$nb2" "isolation rung: light" "65534 doctor on AppArmor-restricted host"
      has "$nb2" "NO private filesystem view" "65534 doctor"
      has "$nb2" "uid_map write denied" "65534 doctor"
      has "$nb2" "--apparmor-userns" "65534 doctor fix hint"
      nbj="$(cd / && asnobody env -i "$P" doctor --json)"
      has "$nbj" '"rung":"light"' "65534 doctor --json"
      has "$nbj" '"userns_uid_map":false' "65534 doctor --json"
    fi
  fi
fi
echo "t_c11_doctor: ok"
