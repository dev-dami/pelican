#!/usr/bin/env bash
# c11: `pelican doctor` as the current user and, when root, as uid 65534 via
# setpriv. Checks the run-dir refusals, JSON shape and exit codes, and that
# the rung agrees with what this script observes on its own (unshare -Ur),
# so it holds on hosts with a different userns policy.
set -euo pipefail
: "${PELICAN:?}"

fail() { echo "FAIL: $*" >&2; exit 1; }
has() { grep -qF -- "$2" <<<"$1" || fail "expected '$2' in output of $3"; }
hasnt() { ! grep -qF -- "$2" <<<"$1" || fail "unexpected '$2' in output of $3"; }

work="$(mktemp -d /tmp/pelican-c11-e2e.XXXXXX)"
cleanup() { chmod -R u+rwx "$work" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
chmod 755 "$work"
cp "$PELICAN" "$work/pelican"
chmod 755 "$work/pelican"
P="$work/pelican"
# Probe scratch dirs in the /tmp fallback before we start (others may run).
probe_dirs() { find /tmp -maxdepth 1 -name 'pelican-probe-*' -uid "$(id -u)" 2>/dev/null | sort; }
probe_before="$(probe_dirs)"

rung_of() { sed -n 's/^isolation rung: //p' <<<"$1"; }
json_rung() { sed -n 's/.*"rung":"\([a-z_]*\)".*/\1/p' <<<"$1" | head -n1; }

# check_rung <doctor text> <doctor json> <label> [cmd prefix...]: the rung
# must be consistent with an independent `unshare -Ur true` under the same
# credentials.
check_rung() {
  local out="$1" json="$2" label="$3"; shift 3
  local r; r="$(rung_of "$out")"
  [[ -n "$r" && "$r" == "$(json_rung "$json")" ]] || fail "$label: text rung '$r' != json rung"
  if command -v unshare >/dev/null; then
    # Two independent observations: can a userns be created at all
    # (unshare -U), and can it map ids (unshare -Ur)?
    local created=0 mapped=0
    if (cd / && "$@" unshare -U true) >/dev/null 2>&1; then created=1; fi
    if (cd / && "$@" unshare -Ur true) >/dev/null 2>&1; then mapped=1; fi
    if [[ $mapped -eq 1 ]]; then
      has "$out" "✓ uid_map" "$label (uid_map observed working)"
      if [[ "$r" != full ]]; then has "$out" "  - full: " "$label (why not full)"; fi
    else
      [[ "$r" != full ]] || fail "$label: rung full but unshare -Ur fails here"
      if [[ $created -eq 1 ]]; then
        has "$out" "user namespace created but id mapping denied" "$label (userns created, mapping observed denied)"
        if [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == 1 ]]; then
          # The sysctl is a clue, not a proven cause.
          has "$out" "likely due to kernel.apparmor_restrict_unprivileged_userns=1" "$label"
        fi
        hasnt "$out" "creation is blocked entirely" "$label"
      else
        has "$out" "cannot create a user namespace: creation is blocked entirely" "$label (userns creation observed blocked)"
        hasnt "$out" "id mapping denied" "$label"
      fi
      echo "  $label: userns created=$created mapped=$mapped, rung $r"
      if [[ "$r" == light ]]; then
        has "$out" "NO private filesystem view" "$label"
        has "$out" "ruleset was enforced" "$label (light needs enforced Landlock)"
      fi
      if [[ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)" == 1 ]]; then
        has "$out" "--apparmor-userns" "$label fix hint"
      fi
    fi
  fi
  case "$r" in
    full) has "$out" "✓ pivot_root" "$label"; has "$out" "✓ seccomp" "$label"; has "$out" "shares the host kernel" "$label" ;;
    light) has "$out" "✓ seccomp" "$label" ;;
    limits_only) has "$out" "NOT a security boundary" "$label" ;;
    *) fail "$label: unknown rung '$r'" ;;
  esac
}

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
check_rung "$out" "$json" "doctor as $(id -u)"
[[ $(id -u) -ne 0 ]] || has "$out" "mode: root" "root doctor"
if [[ $(id -u) -eq 0 && -d /sys/module/overlay ]]; then
  # Root with overlay loaded (this host): every step works, so full. Guards
  # against the probe mounting on a target from the host mount namespace.
  [[ "$(rung_of "$out")" == full ]] || fail "root doctor: rung '$(rung_of "$out")', want full"
  has "$out" "✓ overlayfs" "root doctor"
  has "$out" "✓ pivot_root: pivot_root into an overlay worked" "root doctor"
fi

# expect_bad <run dir> <text>: doctor refuses the run dir with exit 1.
expect_bad() {
  local bad rc
  set +e; bad="$(PELICAN_RUN_DIR="$1" "$P" doctor)"; rc=$?; set -e
  [[ $rc -eq 1 ]] || fail "run dir $1: exit $rc, want 1"
  has "$bad" "✗ run dir" "run dir $1"
  has "$bad" "$2" "run dir $1"
}
mkdir -m 700 "$work/real"
ln -s "$work/real" "$work/link"
expect_bad "$work/link/" "symlink or not a directory"
expect_bad "$work/link/sub" "symlink or not a directory"
if [[ $(id -u) -eq 0 ]]; then
  # Root mode: any mode without a group/other write bit is fine (the
  # daemon makes 0755, the unit 0750); a group-writable one is not.
  mkdir -m 750 "$work/r750"
  out750="$(PELICAN_RUN_DIR="$work/r750" "$P" doctor 2>&1 || true)"
  has "$out750" "✓ run dir" "root run dir 0750"
  mkdir "$work/gw"; chmod 770 "$work/gw"
  expect_bad "$work/gw" "mode 0770; needs no group or other write bit"
else
  mkdir -m 500 "$work/ro"
  expect_bad "$work/ro" "mode 0500; needs exactly 0700"
fi
touch "$work/file"
expect_bad "$work/file/run" "symlink or not a directory"
expect_bad "$work/real/../real" "without '..'"
mkdir -m 777 "$work/open"
chmod 777 "$work/open"
expect_bad "$work/open/run" "other users could write"
ok="$(PELICAN_RUN_DIR="$work/real/" "$P" doctor)" || fail "real run dir refused"
# The probe's scratch dir went into the verified run dir and was removed.
[[ -z "$(ls -A "$work/real")" ]] || fail "probe left entries in the run dir: $(ls -A "$work/real")"
hasnt "$ok" "probe cleanup" "real run dir"
hasnt "$ok" "probe could not run" "real run dir"
has "$ok" "$work/real (mode 0700, ours)" "real run dir"

if [[ $(id -u) -eq 0 ]]; then
  # A run dir owned by someone else is refused.
  mkdir -m 700 "$work/foreign"
  chown 65534:65534 "$work/foreign"
  expect_bad "$work/foreign" "owned by another user"

  if command -v setpriv >/dev/null; then
    asnobody() { setpriv --reuid 65534 --regid 65534 --clear-groups "$@"; }
    # Root's environment kept (HOME=/root etc.): must not use root's dirs.
    nb="$(cd / && asnobody env -u PELICAN_DATA_DIR -u PELICAN_RUN_DIR "$P" doctor)" \
      || fail "doctor as 65534 (root env) exited $?"
    has "$nb" "mode: rootless (uid 65534" "65534 doctor"
    has "$nb" "/tmp/pelican-65534" "65534 doctor run dir fallback"
    # Clean environment, no HOME at all.
    nb2="$(cd / && asnobody env -i "$P" doctor)" || fail "doctor as 65534 (env -i) exited $?"
    nbj="$(cd / && asnobody env -i "$P" doctor --json)"
    has "$nb2" "mode: rootless" "65534 env -i doctor"
    hasnt "$nb2" "mode: root " "65534 env -i doctor"
    check_rung "$nb2" "$nbj" "doctor as 65534" asnobody env -i
  fi
fi
[[ "$(probe_dirs)" == "$probe_before" ]] || fail "probe scratch dirs left in /tmp"
echo "t_c11_doctor: ok"
