#!/usr/bin/env bash
# c10 hardening: regression tests for the packaging residue.
#   - install.sh: trusted TMPDIR, validate-before-act on uninstall, awk paths
#     via ENVIRON, sandbox user record, try-restart on upgrade, shipped units
#   - stage.sh: newlines, no-replace promotion, backup kept until promotion
#   - release.sh: immutable generations behind one pointer
# Fake account tools, a fake systemctl and a fake zig stand in for the host;
# nothing here changes users, groups or systemd state. The shipped scripts
# have no test hooks and look tools up on a fixed PATH, so the fakes run only
# through patched copies made below ($TI, $TSTAGE); section "env ignored"
# proves the shipped scripts ignore the old hook variables and the PATH.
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

# Test-only copy of install.sh: tools are looked up on $PELICAN_TEST_PATH
# first, and PELICAN_TEST_ACCOUNTS=1 runs the account steps on a staged root
# install. Each patch must hit exactly one line, or the test is void.
cp -a "$T/pkg" "$T/tpkg"
TI="$T/tpkg/install.sh"
sed -e 's|^PATH=/usr/sbin:/usr/bin:/sbin:/bin$|PATH=${PELICAN_TEST_PATH:+$PELICAN_TEST_PATH:}/usr/sbin:/usr/bin:/sbin:/bin|' \
  -e 's|^if \[ "\$MODE" = root \] \&\& \[ "\$STAGED" = 0 \]; then ACCOUNTS=1; fi$|if [ "$MODE" = root ] \&\& { [ "$STAGED" = 0 ] \|\| [ "${PELICAN_TEST_ACCOUNTS:-0}" = 1 ]; }; then ACCOUNTS=1; fi|' \
  "$I" >"$TI"
[[ "$(grep -c 'PELICAN_TEST_' "$TI")" == 2 ]] || fail "test copy of install.sh: patch points moved: $(grep -n 'PELICAN_TEST_' "$TI")"

# ---- shipped units: KillMode=mixed, Delegate=yes, no env overrides ----
for u in pelican.service pelican-user.service; do
  f="$repo/packaging/$u"
  grep -qx 'Delegate=yes' "$f" || fail "$u: no Delegate=yes"
  # mixed: SIGTERM to the daemon, then SIGKILL to the whole tree (a crash
  # is not held up by instance inits ignoring SIGTERM). process/none would
  # let instances outlive the daemon.
  grep -qx 'KillMode=mixed' "$f" || fail "$u: KillMode is not mixed: $(grep ^KillMode= "$f")"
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
  env -i HOME="$U" PATH=/usr/bin:/bin PELICAN_TEST_PATH="$T/fake" "$@" \
    /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups sh "$TI" "${extra[@]}" >"$T/log" 2>&1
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
# The test copy runs the account steps of a staged root install against fake
# tools; the fakes keep the "host" in $T/acct: users as "name uid gid",
# groups as "name gid". FAKE_*_FAIL=1 makes a tool fail.
A="$T/acct"; mkdir -p "$A" "$T/fakeacct"
for tool in useradd userdel groupadd groupdel; do
  cat >"$T/fakeacct/$tool" <<EOF
#!/bin/sh
echo "$tool \$*" >>"$A/calls"
for last; do :; done
case $tool in
useradd) [ "\${FAKE_USERADD_FAIL:-0}" = 1 ] && exit 1
  u=\$((900 + \$(wc -l <"$A/users") + \${FAKE_UID_BUMP:-0})); echo "\$last \$u \$u" >>"$A/users" ;;
userdel) [ "\${FAKE_USERDEL_FAIL:-0}" = 1 ] && exit 1
  awk -v n="\$last" '\$1 != n' "$A/users" >"$A/u.new"; mv "$A/u.new" "$A/users" ;;
groupadd) echo "\$last \$((800 + \$(wc -l <"$A/groups")))" >>"$A/groups" ;;
groupdel) [ "\${FAKE_GROUPDEL_FAIL:-0}" = 1 ] && exit 1
  awk -v n="\$last" '\$1 != n' "$A/groups" >"$A/g.new"; mv "$A/g.new" "$A/groups" ;;
esac
exit 0
EOF
done
cat >"$T/fakeacct/getent" <<EOF
#!/bin/sh
echo "getent \$*" >>"$A/calls"
case "\$1" in
passwd) awk -v n="\$2" '\$1 == n { print \$1 ":x:" \$2 ":" \$3 "::/nonexistent:/usr/sbin/nologin"; f = 1 } END { exit f ? 0 : 2 }' "$A/users" ;;
group) awk -v n="\$2" '\$1 == n { print \$1 ":x:" \$2 ":"; f = 1 } END { exit f ? 0 : 2 }' "$A/groups" ;;
*) exit 2 ;;
esac
EOF
printf '#!/bin/sh\necho "chgrp $*" >>"%s/calls"\n' "$A" >"$T/fakeacct/chgrp"
chmod 0755 "$T/fakeacct"/*
acct() { PELICAN_TEST_PATH="$T/fakeacct" PELICAN_TEST_ACCOUNTS=1 sh "$TI" --prefix "$R" --no-systemd "$@" >"$T/log" 2>&1; }
R="$T/acctroot"
st="$R/var/lib/pelican/.install-state"
: >"$A/users"; : >"$A/groups"; : >"$A/calls"
acct || fail "sandbox: install"
grep -q '^useradd .*--system' "$A/calls" || fail "sandbox: no system useradd: $(cat "$A/calls")"
grep -q '^useradd .*--no-create-home' "$A/calls" || fail "sandbox: useradd creates a home"
grep -q '^useradd .*--shell [^ ]*nologin' "$A/calls" || fail "sandbox: useradd shell is not nologin"
grep -qx 'pelican-sandbox 900 900' "$A/users" || fail "sandbox: user not created: $(cat "$A/users")"
grep -qx 'sandbox_user_created 1' "$st" || fail "sandbox: creation not recorded"
{ grep -qx 'sandbox_uid 900' "$st" && grep -qx 'sandbox_gid 900' "$st"; } || fail "sandbox: uid/gid not recorded: $(cat "$st")"
grep -qx 'group_gid 800' "$st" || fail "sandbox: group gid not recorded: $(cat "$st")"
# A reinstall keeps the record and does not create it twice.
acct || fail "sandbox: reinstall"
[[ "$(grep -c '^useradd' "$A/calls")" == 1 ]] || fail "sandbox: useradd ran twice"
grep -qx 'sandbox_uid 900' "$st" || fail "sandbox: reinstall dropped the record"
# userdel fails: uninstall --purge exits non-zero and keeps the claim, the
# record and the data dir holding it; a re-run finishes the job.
if FAKE_USERDEL_FAIL=1 acct --uninstall --purge; then fail "sandbox: failed userdel exited 0"; fi
grep -qx 'sandbox_uid 900' "$st" || fail "sandbox: failed userdel lost the record: $(left "$R")"
# The group (not the user's primary group) still goes; its claim with it.
! grep -q '^group_' "$st" || fail "sandbox: removed group still claimed: $(cat "$st")"
grep -qx 'pelican-sandbox 900 900' "$A/users" || fail "sandbox: user gone after failed userdel"
acct --uninstall --purge || fail "sandbox: purge re-run"
grep -qx 'userdel pelican-sandbox' "$A/calls" || fail "sandbox: uninstall did not remove the user it created"
grep -qx 'groupdel pelican' "$A/calls" || fail "sandbox: purge did not remove the group it created"
[[ ! -s "$A/users" && ! -s "$A/groups" ]] || fail "sandbox: accounts left: $(cat "$A/users" "$A/groups")"
[[ -z "$(left "$R")" ]] || fail "sandbox: purge re-run left: $(left "$R")"
rm -rf "$R"
# A failed groupdel also keeps the record and the data dir.
: >"$A/calls"
acct || fail "sandbox: install (groupdel)"
if FAKE_GROUPDEL_FAIL=1 acct --uninstall --purge; then fail "sandbox: failed groupdel exited 0"; fi
grep -qx 'group_gid 800' "$st" || fail "sandbox: failed groupdel lost the record: $(left "$R")"
! grep -q sandbox_ "$st" || fail "sandbox: removed user still claimed after failed groupdel"
acct --uninstall --purge || fail "sandbox: purge re-run (groupdel)"
[[ ! -s "$A/groups" && -z "$(left "$R")" ]] || fail "sandbox: groupdel re-run left: $(cat "$A/groups") $(left "$R")"
rm -rf "$R"
# The name now belongs to a different account (same name, other uid): it is
# never removed, and the claim is dropped.
: >"$A/calls"
acct || fail "sandbox: install 2"
grep -qx 'sandbox_uid 900' "$st" || fail "sandbox: install 2 ids: $(cat "$st")"
printf 'pelican-sandbox 4242 4242\n' >"$A/users"
acct --uninstall || fail "sandbox: uninstall with a recreated user"
! grep -q '^userdel' "$A/calls" || fail "sandbox: removed a same-named user with another uid"
grep -q 'not the recorded 900 900' "$T/log" || fail "sandbox: uid mismatch not reported: $(cat "$T/log")"
! grep -q sandbox_ "$st" || fail "sandbox: record still claims a user that is not ours: $(cat "$st")"
# Same for the group, by gid.
sed -i 's/^pelican .*/pelican 4343/' "$A/groups"
acct --uninstall --purge || fail "sandbox: purge with a recreated group"
! grep -q '^groupdel' "$A/calls" || fail "sandbox: removed a same-named group with another gid"
{ grep -qx 'pelican-sandbox 4242 4242' "$A/users" && grep -qx 'pelican 4343' "$A/groups"; } || fail "sandbox: foreign accounts touched"
rm -rf "$R"
# A reinstall over a recreated user drops the claim too.
: >"$A/calls"; : >"$A/groups"; : >"$A/users"
acct || fail "sandbox: install 3"
printf 'pelican-sandbox 4242 4242\n' >"$A/users"
acct || fail "sandbox: reinstall over a recreated user"
! grep -q sandbox_ "$st" || fail "sandbox: reinstall kept a claim on a recreated user: $(cat "$st")"
acct --uninstall --purge || fail "sandbox: purge 3"
grep -qx 'pelican-sandbox 4242 4242' "$A/users" || fail "sandbox: recreated user removed after reinstall"
rm -rf "$R"
# A user that already existed is never removed.
: >"$A/calls"; : >"$A/groups"; echo 'pelican-sandbox 77 77' >"$A/users"
acct || fail "sandbox: install with existing user"
! grep -q '^useradd' "$A/calls" || fail "sandbox: useradd for an existing user"
! grep -q sandbox_ "$st" || fail "sandbox: recorded a user it did not create"
acct --uninstall --purge || fail "sandbox: uninstall (existing user)"
! grep -q '^userdel' "$A/calls" || fail "sandbox: removed a user it did not create"
grep -qx 'pelican-sandbox 77 77' "$A/users" || fail "sandbox: existing user gone"
rm -rf "$R"
# The group is recorded as soon as it is created: a useradd failure later in
# the run leaves a record that still owns the group.
: >"$A/calls"; : >"$A/groups"; : >"$A/users"
if FAKE_USERADD_FAIL=1 acct; then fail "sandbox: failed useradd exited 0"; fi
{ grep -qx 'group_created 1' "$st" && grep -qx 'group_gid 800' "$st"; } || fail "sandbox: group created before a failure is not recorded: $(cat "$st" 2>&1)"
acct --uninstall --purge || fail "sandbox: purge after failed install"
grep -qx 'groupdel pelican' "$A/calls" || fail "sandbox: group from a failed install not removed"
rm -rf "$R"
# A plain staged install (test copy, no PELICAN_TEST_ACCOUNTS) never touches accounts.
: >"$A/calls"
PELICAN_TEST_PATH="$T/fakeacct" sh "$TI" --prefix "$R" --no-systemd >"$T/log" 2>&1 || fail "staged: install"
PELICAN_TEST_PATH="$T/fakeacct" sh "$TI" --prefix "$R" --uninstall --purge >"$T/log" 2>&1 || fail "staged: uninstall"
# Read-only NSS enumeration (getent, used to pick a free subid range) is allowed.
chg="$(grep -v '^getent ' "$A/calls" || true)"
[[ -z "$chg" ]] || fail "staged install touched accounts: $chg"
rm -rf "$R"

# ---- env ignored: the shipped scripts have no test hooks ----
if grep -n 'PELICAN_INSTALL_TEST_ACCOUNTS\|PELICAN_STAGE_HOOK\|PELICAN_RELEASE_TEST_BIN\|PELICAN_TEST_' \
  "$repo/packaging/install.sh" "$repo/scripts/stage.sh" "$repo/scripts/release.sh" >"$T/log"; then
  fail "shipped scripts still name test hooks"
fi
# A real staged root install with the old hook set and the fake tools first on
# PATH: no fake runs, no account is recorded.
: >"$A/calls"; : >"$T/calls"
PATH="$T/fakeacct:$T/fake:$PATH" PELICAN_INSTALL_TEST_ACCOUNTS=1 PELICAN_TEST_ACCOUNTS=1 PELICAN_TEST_PATH="$T/fakeacct" \
  sh "$I" --prefix "$R" >"$T/log" 2>&1 || fail "env ignored: install"
[[ ! -s "$A/calls" && ! -s "$T/calls" ]] || fail "env ignored: shipped install.sh ran fake tools from PATH: $(cat "$A/calls" "$T/calls")"
! grep -Eq '^(group_created|group_gid|sandbox_)' "$st" || fail "env ignored: shipped install.sh did account steps: $(cat "$st")"
[[ -x "$R/usr/local/bin/pelican" && -f "$R/etc/systemd/system/pelican.service" ]] || fail "env ignored: install incomplete: $(left "$R")"
PATH="$T/fakeacct:$T/fake:$PATH" PELICAN_INSTALL_TEST_ACCOUNTS=1 sh "$I" --prefix "$R" --uninstall --purge >"$T/log" 2>&1 || fail "env ignored: uninstall"
[[ ! -s "$A/calls" && ! -s "$T/calls" ]] || fail "env ignored: shipped uninstall ran fake tools from PATH: $(cat "$A/calls" "$T/calls")"
[[ -z "$(left "$R")" ]] || fail "env ignored: purge left: $(left "$R")"
rm -rf "$R"
# A user install with a fake systemctl first on PATH: the fake never runs.
: >"$T/calls"
env -i HOME="$U" PATH="$T/fake:/usr/bin:/bin" /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups \
  sh "$I" >"$T/log" 2>&1 || fail "env ignored: user install"
env -i HOME="$U" PATH="$T/fake:/usr/bin:/bin" /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups \
  sh "$I" --uninstall --purge >"$T/log" 2>&1 || fail "env ignored: user uninstall"
[[ ! -s "$T/calls" ]] || fail "env ignored: user install ran a systemctl from PATH: $(cat "$T/calls")"
[[ -z "$(left "$U")" ]] || fail "env ignored: user purge left: $(left "$U")"
# stage.sh with PELICAN_STAGE_HOOK set: the hook never runs.
cat >"$T/badhook" <<EOF
#!/bin/sh
echo "\$*" >>"$T/hookcalls"
exit 1
EOF
chmod 0755 "$T/badhook"
PELICAN_STAGE_HOOK="$T/badhook" bash "$repo/scripts/stage.sh" "$PELICAN" --out "$T/envst" >"$T/log" 2>&1 || fail "env ignored: stage"
PELICAN_STAGE_HOOK="$T/badhook" bash "$repo/scripts/stage.sh" "$PELICAN" --out "$T/envst" >"$T/log" 2>&1 || fail "env ignored: re-stage"
[[ ! -e "$T/hookcalls" ]] || fail "env ignored: stage.sh ran PELICAN_STAGE_HOOK: $(cat "$T/hookcalls")"
rm -rf "$T/envst"

# ---- stage.sh ----
S="$T/st"; mkdir "$S"
# A newline in the out-dir is refused; nothing is created.
if bash "$repo/scripts/stage.sh" "$PELICAN" --out "$S/a
b" >"$T/log" 2>&1; then fail "stage: accepted a newline in the out-dir"; fi
[[ -z "$(left "$S")" ]] || fail "stage: newline out-dir left: $(left "$S")"
# A relative out-dir picks up a newline from the current directory: refused.
nld="$S/c
d"
mkdir "$nld"
if (cd "$nld" && bash "$repo/scripts/stage.sh" "$PELICAN" --out rel) >"$T/log" 2>&1; then
  fail "stage: accepted a relative out-dir below a dir with a newline"
fi
grep -q 'newline' "$T/log" || fail "stage: relative newline out-dir not reported: $(cat "$T/log")"
[[ -z "$(left "$nld")" ]] || fail "stage: relative newline out-dir left: $(left "$nld")"
rmdir "$nld"
# Test-only copy of stage.sh: packaging/ from the real repo, and
# "$PELICAN_TEST_STAGE_HOOK promote <out>" right before the promoting rename
# (non-zero fails the promotion), to inject races and failures.
TSTAGE="$T/stage-test.sh"
sed -e "s|^repo=\"\$(cd .*|repo=\"$repo\"|" \
  -e 's|^nr_rename "\$tmp" "\$out" [|][|] die|"$PELICAN_TEST_STAGE_HOOK" promote "$out" \|\| die "test hook failed the promotion"\n&|' \
  "$repo/scripts/stage.sh" >"$TSTAGE"
{ grep -qx "repo=\"$repo\"" "$TSTAGE" && [[ "$(grep -c PELICAN_TEST_STAGE_HOOK "$TSTAGE")" == 1 ]]; } \
  || fail "test copy of stage.sh: patch points moved"
hook="$T/hook"
cat >"$hook" <<'EOF'
#!/bin/sh
# $1 = hook point, $2 = out-dir
case "$HOOK_MODE:$1" in
appear:promote) mkdir "$2" && echo theirs >"$2/keep" ;;
fail:promote) exit 1 ;;
esac
exit 0
EOF
chmod 0755 "$hook"
tstage() { PELICAN_TEST_STAGE_HOOK="$hook" bash "$TSTAGE" "$PELICAN" --out "$@" >"$T/log" 2>&1; }
# A destination that appears after validation is never moved or deleted: the
# promotion is a no-replace rename.
if HOOK_MODE=appear tstage "$S/new"; then fail "stage: replaced a destination that appeared after validation"; fi
[[ "$(cat "$S/new/keep" 2>/dev/null)" == theirs && ! -e "$S/new/bin" ]] || fail "stage: touched a destination that appeared: $(left "$S/new")"
rm -rf "$S/new"
[[ -z "$(left "$S")" ]] || fail "stage: left temp dirs: $(left "$S")"
# A failed promotion restores the old tree.
HOOK_MODE=none tstage "$S/t" || fail "stage: fresh stage"
echo old >"$S/t/sentinel"
if HOOK_MODE=fail tstage "$S/t"; then fail "stage: a failed promotion exited 0"; fi
[[ "$(cat "$S/t/sentinel" 2>/dev/null)" == old && -f "$S/t/.pelican-stage" ]] || fail "stage: failed promotion lost the old tree: $(left "$S")"
[[ -z "$(find "$S" -maxdepth 1 -name '.pelican-*')" ]] || fail "stage: left temp dirs after restore: $(find "$S" -maxdepth 1 -name '.pelican-*')"
# Someone takes the out-dir while the old tree is out of the way: neither the
# promotion nor the rollback replaces it (both no-replace renames); the old
# tree stays in its backup dir, named in the error.
if HOOK_MODE=appear tstage "$S/t"; then fail "stage: promoted over a destination that appeared"; fi
[[ "$(cat "$S/t/keep" 2>/dev/null)" == theirs && ! -e "$S/t/sentinel" ]] || fail "stage: overwrote a destination that appeared: $(left "$S/t")"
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
# A fake zig first on PATH "builds" by copying $PELICAN; every gate still runs
# on that binary. PELICAN_RELEASE_TEST_BIN (the old hook) is set and must be
# ignored: the fake zig runs and the hook binary never does.
D="$T/dist"
mkdir "$T/fakezig"
cat >"$T/fakezig/zig" <<EOF
#!/bin/sh
echo "zig \$*" >>"$T/zigcalls"
p=
while [ \$# -gt 0 ]; do case "\$1" in --prefix) p=\$2; shift ;; esac; shift; done
mkdir -p "\$p/bin" && cp "$PELICAN" "\$p/bin/pelican"
EOF
chmod 0755 "$T/fakezig/zig"
rel() { PATH="$T/fakezig:$PATH" PELICAN_RELEASE_TEST_BIN="$T/badhook" bash "$repo/scripts/release.sh" --out "$D" --arch "$(uname -m)" >"$T/log" 2>&1; }
if "$PELICAN" version | grep -qx "pelican $(sed -n 's/^ *\.version *= *"\(.*\)",.*/\1/p' "$repo/build.zig.zon" | head -n 1)"; then
  rel || fail "release: first run"
  grep -q '^zig build .*-Doptimize=ReleaseSmall' "$T/zigcalls" || fail "env ignored: release.sh did not build with zig"
  [[ ! -e "$T/hookcalls" ]] || fail "env ignored: release.sh used PELICAN_RELEASE_TEST_BIN"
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
