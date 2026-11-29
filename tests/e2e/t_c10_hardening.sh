#!/usr/bin/env bash
# c10 hardening: regression tests for the packaging residue.
#   - install.sh: trusted TMPDIR, validate-before-act on uninstall, awk paths
#     via ENVIRON, sandbox user record, try-restart on upgrade, shipped units
#   - stage.sh: newlines, no-replace promotion, backup kept until promotion
#   - release.sh: immutable generations behind one pointer
# Fake account tools and a fake systemctl stand in for the host; nothing here
# changes users, groups or systemd state.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "$(id -u)" != 0 ]]; then echo "skip: needs root (setpriv to 65534)"; exit 0; fi

T="$(mktemp -d /tmp/pelican-c10h-XXXXXX)"
chmod 755 "$T"
trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; [[ -f "$T/log" ]] && sed 's/^/  | /' "$T/log"; exit 1; }
left() { [[ -d "$1" ]] || return 0; (cd "$1" && find . -mindepth 1 | sort | tr '\n' ' '); }

bash "$repo/scripts/stage.sh" "$PELICAN" "$T/pkg" >/dev/null
chmod -R a+rX "$T/pkg"
I="$T/pkg/install.sh"

# ---- shipped units: default KillMode, Delegate=yes, no env overrides ----
for u in pelican.service pelican-user.service; do
  f="$repo/packaging/$u"
  grep -qx 'Delegate=yes' "$f" || fail "$u: no Delegate=yes"
  if grep -E '^KillMode=' "$f" | grep -vqx 'KillMode=control-group'; then
    fail "$u: KillMode is not the default control-group: $(grep ^KillMode= "$f")"
  fi
  if grep -Eq '^(Environment|EnvironmentFile|PassEnvironment)=' "$f" || grep -v '^#' "$f" | grep -q 'PELICAN_'; then
    fail "$u: sets environment overrides: $(grep -E 'Environment|PELICAN_' "$f")"
  fi
done

# ---- shipped config = config.default_template; root install modes ----
# Below the 4-line location header the shipped file must equal the template
# in src/config/root.zig, once that template has the h-c1 keys.
tmpl="$(awk '/^pub const default_template =/{f=1;next} f&&/^;/{exit} f{sub(/^ *\\\\/,""); print}' "$repo/src/config/root.zig")"
if grep -q 'sandbox_user' <<<"$tmpl"; then
  [[ "$(tail -n +5 "$repo/packaging/pelican.toml")" == "$tmpl" ]] \
    || fail "packaging/pelican.toml is out of sync with config.default_template: $(diff <(tail -n +5 "$repo/packaging/pelican.toml") <(printf '%s\n' "$tmpl") | head -n 20)"
else
  echo "[untested] pelican.toml vs default_template: this tree's src/config predates the h-c1 keys"
fi
for k in allow_host_exec sandbox_user socket_group hard_limit_mode cooldown lend_reserve backfill_window \
  head_timeout resume_backoff calm_ticks suspend_enabled; do
  grep -Eq "^#? ?$k =" "$repo/packaging/pelican.toml" || fail "pelican.toml lacks $k"
done
grep -qx 'preemption = false .*' "$repo/packaging/pelican.toml" || fail "pelican.toml: preemption default is not false"
# The daemon (as root) refuses a config in a group/other-writable dir or one
# that is not root-owned 0644 or stricter: the installer writes exactly that.
R="$T/cfgmode"
(umask 0002; sh "$I" --prefix "$R" --no-systemd >"$T/log" 2>&1) || fail "cfgmode: install"
[[ "$(stat -c '%a %u %g' "$R/etc/pelican")" == "755 0 0" ]] || fail "cfgmode: /etc/pelican is $(stat -c '%a %u %g' "$R/etc/pelican"), want 755 0 0"
[[ "$(stat -c '%a %u %g' "$R/etc/pelican/pelican.toml")" == "644 0 0" ]] \
  || fail "cfgmode: pelican.toml is $(stat -c '%a %u %g' "$R/etc/pelican/pelican.toml"), want 644 0 0"
sh "$I" --prefix "$R" --uninstall --purge >"$T/log" 2>&1 || fail "cfgmode: uninstall"
rm -rf "$R"

# ---- awk gets paths through ENVIRON: a backslash in a path is literal ----
R="$T/back\\tslash"
sh "$I" --prefix "$R" --no-systemd >"$T/log" 2>&1 || fail "backslash prefix: install"
sh "$I" --prefix "$R" --uninstall --purge >"$T/log" 2>&1 || fail "backslash prefix: uninstall refused its own record"
[[ -z "$(left "$R")" ]] || fail "backslash prefix: purge left: $(left "$R")"
rm -rf "$R"

# ---- TMPDIR: an untrusted base is ignored, a trusted one is used ----
mkdir -m 0777 "$T/opentmp"
TMPDIR="$T/opentmp" sh "$I" --prefix "$T/tp" --no-systemd >"$T/log" 2>&1 || fail "untrusted TMPDIR: install failed"
grep -q "ignoring TMPDIR=$T/opentmp" "$T/log" || fail "untrusted TMPDIR not reported"
sh "$I" --prefix "$T/tp" --uninstall --purge >"$T/log" 2>&1 || fail "untrusted TMPDIR: uninstall"
mkdir -m 0700 "$T/oktmp"
TMPDIR="$T/oktmp" sh "$I" --prefix "$T/tp" --no-systemd >"$T/log" 2>&1 || fail "trusted TMPDIR: install failed"
! grep -q 'ignoring TMPDIR' "$T/log" || fail "trusted TMPDIR was ignored"
sh "$I" --prefix "$T/tp" --uninstall --purge >"$T/log" 2>&1 || fail "trusted TMPDIR: uninstall"
rm -rf "$T/opentmp" "$T/oktmp" "$T/tp"

# ---- user mode with a fake systemctl that logs every call ----
U="$T/home"
mkdir "$U"; chown 65534:65534 "$U"
mkdir -p "$T/fake"
cat >"$T/fake/systemctl" <<EOF
#!/bin/sh
echo "\$*" >>"$T/calls"
case "\$*" in
*show*ActiveState*) echo ActiveState=active; echo NRestarts=0; echo MainPID=42 ;;
esac
exit 0
EOF
chmod 0755 "$T/fake/systemctl"
: >"$T/calls"; chmod 0666 "$T/calls"
asuser() {
  env -i HOME="$U" PATH="$T/fake:/usr/local/bin:/usr/bin:/bin" "$@" \
    /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups sh "$I" "${extra[@]}" >"$T/log" 2>&1
}

# Upgrade: try-restart runs only when the binary changed.
extra=(); asuser || fail "user: first install"
! grep -q try-restart "$T/calls" || fail "first install ran try-restart"
asuser || fail "user: same-binary reinstall"
! grep -q try-restart "$T/calls" || fail "same-binary reinstall ran try-restart"
cp "$PELICAN" "$T/pelican2"; printf 'x' >>"$T/pelican2"; chmod 0755 "$T/pelican2"
extra=(--binary "$T/pelican2"); asuser || fail "user: upgrade install"
grep -qx -- '--user try-restart pelican.service' "$T/calls" || fail "upgrade did not try-restart: $(cat "$T/calls")"
: >"$T/calls"

# Uninstall validates the unit's directory before it calls systemctl.
chmod 0775 "$U/.config/systemd/user"
extra=(--uninstall); if asuser; then fail "user: uninstall accepted a group-writable unit dir"; fi
grep -q 'group- or other-writable' "$T/log" || fail "user: untrusted unit dir not reported: $(cat "$T/log")"
! grep -q disable "$T/calls" || fail "user: systemctl disable ran before the unit dir was validated"
[[ -f "$U/.config/systemd/user/pelican.service" ]] || fail "user: unit removed below an untrusted dir"
chmod 0755 "$U/.config/systemd/user"
# Same for the config the uninstall would checksum.
chmod 0775 "$U/.config/pelican"
extra=(--uninstall); if asuser; then fail "user: uninstall accepted a group-writable config dir"; fi
! grep -q disable "$T/calls" || fail "user: systemctl ran before the config dir was validated"
chmod 0755 "$U/.config/pelican"
extra=(--uninstall --purge); asuser || fail "user: uninstall"
grep -q -- '--user disable --now pelican.service' "$T/calls" || fail "user: uninstall did not stop the unit"
[[ -z "$(left "$U")" ]] || fail "user: purge left: $(left "$U")"

# ---- sandbox user: created on root install, removed only if we made it ----
# PELICAN_INSTALL_TEST_ACCOUNTS=1 lets a staged root install run the account
# steps against fake tools on PATH; the fakes keep the "host" in $T/acct.
A="$T/acct"; mkdir -p "$A" "$T/fakeacct"
for tool in useradd userdel groupadd groupdel; do
  cat >"$T/fakeacct/$tool" <<EOF
#!/bin/sh
echo "$tool \$*" >>"$A/calls"
for last; do :; done
case $tool in
useradd) echo "\$last" >>"$A/users" ;;
userdel) grep -vx "\$last" "$A/users" >"$A/u.new" || true; mv "$A/u.new" "$A/users" ;;
groupadd) echo "\$last" >>"$A/groups" ;;
groupdel) grep -vx "\$last" "$A/groups" >"$A/g.new" || true; mv "$A/g.new" "$A/groups" ;;
esac
EOF
done
cat >"$T/fakeacct/getent" <<EOF
#!/bin/sh
case "\$1" in passwd) f=$A/users ;; group) f=$A/groups ;; *) exit 2 ;; esac
grep -qx "\$2" "\$f" 2>/dev/null
EOF
printf '#!/bin/sh\necho "chgrp $*" >>"%s/calls"\n' "$A" >"$T/fakeacct/chgrp"
chmod 0755 "$T/fakeacct"/*
acct() { PATH="$T/fakeacct:$PATH" PELICAN_INSTALL_TEST_ACCOUNTS=1 sh "$I" --prefix "$R" --no-systemd "$@" >"$T/log" 2>&1; }
R="$T/acctroot"
: >"$A/users"; : >"$A/groups"; : >"$A/calls"
acct || fail "sandbox: install"
grep -q '^useradd .*--system' "$A/calls" || fail "sandbox: no system useradd: $(cat "$A/calls")"
grep -q '^useradd .*--no-create-home' "$A/calls" || fail "sandbox: useradd creates a home"
grep -q '^useradd .*--shell [^ ]*nologin' "$A/calls" || fail "sandbox: useradd shell is not nologin"
grep -qx pelican-sandbox "$A/users" || fail "sandbox: user not created"
grep -qx 'sandbox_user_created 1' "$R/var/lib/pelican/.install-state" || fail "sandbox: creation not recorded"
# A reinstall keeps the record and does not create it twice.
acct || fail "sandbox: reinstall"
[[ "$(grep -c '^useradd' "$A/calls")" == 1 ]] || fail "sandbox: useradd ran twice"
grep -qx 'sandbox_user_created 1' "$R/var/lib/pelican/.install-state" || fail "sandbox: reinstall dropped the record"
acct --uninstall || fail "sandbox: uninstall"
grep -qx 'userdel pelican-sandbox' "$A/calls" || fail "sandbox: uninstall did not remove the user it created"
! grep -qx pelican-sandbox "$A/users" || fail "sandbox: user still there"
! grep -q sandbox_user_created "$R/var/lib/pelican/.install-state" || fail "sandbox: record still claims the user"
acct --uninstall --purge || fail "sandbox: purge"
rm -rf "$R"
# A user that already existed is never removed.
: >"$A/calls"; echo pelican-sandbox >"$A/users"
acct || fail "sandbox: install with existing user"
! grep -q '^useradd' "$A/calls" || fail "sandbox: useradd for an existing user"
! grep -q sandbox_user_created "$R/var/lib/pelican/.install-state" || fail "sandbox: recorded a user it did not create"
acct --uninstall --purge || fail "sandbox: uninstall (existing user)"
! grep -q '^userdel' "$A/calls" || fail "sandbox: removed a user it did not create"
grep -qx pelican-sandbox "$A/users" || fail "sandbox: existing user gone"
rm -rf "$R"
# A plain staged install never touches accounts.
: >"$A/calls"
PATH="$T/fakeacct:$PATH" sh "$I" --prefix "$R" --no-systemd >"$T/log" 2>&1 || fail "staged: install"
PATH="$T/fakeacct:$PATH" sh "$I" --prefix "$R" --uninstall --purge >"$T/log" 2>&1 || fail "staged: uninstall"
[[ ! -s "$A/calls" ]] || fail "staged install touched accounts: $(cat "$A/calls")"
rm -rf "$R"

# ---- stage.sh ----
S="$T/st"; mkdir "$S"
# A newline in the out-dir is refused; nothing is created.
if bash "$repo/scripts/stage.sh" "$PELICAN" --out "$S/a
b" >"$T/log" 2>&1; then fail "stage: accepted a newline in the out-dir"; fi
[[ -z "$(left "$S")" ]] || fail "stage: newline out-dir left: $(left "$S")"
# A destination that appears after validation is never moved or deleted.
hook="$T/hook"
cat >"$hook" <<'EOF'
#!/bin/sh
# $1 = hook point, $2 = out-dir
case "$HOOK_MODE:$1" in
appear:before-promote) mkdir "$2" && echo theirs >"$2/keep" ;;
fail:promote) exit 1 ;;
esac
exit 0
EOF
chmod 0755 "$hook"
if HOOK_MODE=appear PELICAN_STAGE_HOOK="$hook" bash "$repo/scripts/stage.sh" "$PELICAN" --out "$S/new" >"$T/log" 2>&1; then
  fail "stage: replaced a destination that appeared after validation"
fi
[[ "$(cat "$S/new/keep" 2>/dev/null)" == theirs && ! -e "$S/new/bin" ]] || fail "stage: touched a destination that appeared: $(left "$S/new")"
rm -rf "$S/new"
[[ -z "$(left "$S")" ]] || fail "stage: left temp dirs: $(left "$S")"
# A failed promotion restores the old tree.
bash "$repo/scripts/stage.sh" "$PELICAN" --out "$S/t" >/dev/null || fail "stage: fresh stage"
echo old >"$S/t/sentinel"
if HOOK_MODE=fail PELICAN_STAGE_HOOK="$hook" bash "$repo/scripts/stage.sh" "$PELICAN" --out "$S/t" >"$T/log" 2>&1; then
  fail "stage: a failed promotion exited 0"
fi
[[ "$(cat "$S/t/sentinel" 2>/dev/null)" == old && -f "$S/t/.pelican-stage" ]] || fail "stage: failed promotion lost the old tree: $(left "$S")"
[[ -z "$(find "$S" -maxdepth 1 -name '.pelican-*')" ]] || fail "stage: left temp dirs after restore: $(find "$S" -maxdepth 1 -name '.pelican-*')"
# Someone takes the out-dir while the old tree is out of the way: the old
# tree stays in its backup dir, named in the error.
if HOOK_MODE=appear PELICAN_STAGE_HOOK="$hook" bash "$repo/scripts/stage.sh" "$PELICAN" --out "$S/t" >"$T/log" 2>&1; then
  fail "stage: promoted over a destination that appeared"
fi
[[ "$(cat "$S/t/keep" 2>/dev/null)" == theirs ]] || fail "stage: overwrote a destination that appeared"
bk="$(find "$S" -maxdepth 2 -path '*/.pelican-old.*/tree' | head -n 1)"
[[ -n "$bk" && "$(cat "$bk/sentinel" 2>/dev/null)" == old ]] || fail "stage: old tree not kept when promotion failed: $(left "$S")"
grep -qF "$bk" "$T/log" || fail "stage: error does not name the kept backup: $(cat "$T/log")"
rm -rf "$S"
# A successful re-stage still works and leaves no temp dirs.
mkdir "$S"
bash "$repo/scripts/stage.sh" "$PELICAN" --out "$S/t" >/dev/null || fail "stage: fresh stage 2"
bash "$repo/scripts/stage.sh" "$PELICAN" --out "$S/t" >/dev/null || fail "stage: re-stage"
[[ "$(left "$S" | tr ' ' '\n' | grep -c '^\./\.pelican' || true)" == 0 ]] || fail "stage: re-stage left temp dirs: $(left "$S")"
rm -rf "$S"

# ---- release.sh: immutable generations behind one pointer ----
# PELICAN_RELEASE_TEST_BIN skips the zig build for the host arch only (test
# hook); every other gate still runs on that binary.
D="$T/dist"
rel() { PELICAN_RELEASE_TEST_BIN="$PELICAN" bash "$repo/scripts/release.sh" --out "$D" --arch "$(uname -m)" >"$T/log" 2>&1; }
if "$PELICAN" version | grep -qx "pelican $(sed -n 's/^ *\.version *= *"\(.*\)",.*/\1/p' "$repo/build.zig.zon" | head -n 1)"; then
  rel || fail "release: first run"
  [[ -L "$D/current" ]] || fail "release: no current pointer: $(left "$D")"
  g1="$(readlink "$D/current")"
  (cd "$D/current" && sha256sum -c --quiet sha256sums) || fail "release: generation 1 does not verify"
  rel || fail "release: same-version rebuild"
  g2="$(readlink "$D/current")"
  [[ "$g1" != "$g2" ]] || fail "release: rebuild reused generation $g1"
  [[ -d "$D/$g1" ]] || fail "release: rebuild changed or removed the old generation"
  (cd "$D/$g1" && sha256sum -c --quiet sha256sums) || fail "release: old generation no longer verifies"
  (cd "$D/current" && sha256sum -c --quiet sha256sums) || fail "release: generation 2 does not verify"
  [[ -z "$(find "$D" -name '.*' -not -name . )" ]] || fail "release: temp files left: $(find "$D" -name '.*')"
  # A failed gate leaves the pointer and the generations alone.
  if PELICAN_SIZE_LIMIT=1000 rel; then fail "release: size gate failure exited 0"; fi
  [[ "$(readlink "$D/current")" == "$g2" ]] || fail "release: failed gate moved the pointer"
else
  echo "[untested] release generations: \$PELICAN version differs from build.zig.zon"
fi

echo "c10 hardening: ok"
