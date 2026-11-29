#!/usr/bin/env bash
# c10: packaging/install.sh places files and uninstall removes them, as root
# (staged under a temp --prefix) and as uid 65534 (temp HOME, no prefix).
# Never touches the real host: staged root installs skip groupadd, systemctl
# and AppArmor loading; the unit files are only checked with systemd-analyze.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "$(id -u)" != 0 ]]; then echo "skip: needs root (setpriv to 65534)"; exit 0; fi

T="$(mktemp -d /tmp/pelican-c10-XXXXXX)"
chmod 755 "$T"
trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; [[ -f "$T/log" ]] && sed 's/^/  | /' "$T/log"; exit 1; }
inst() { sh "$T/pkg/install.sh" "$@" >"$T/log" 2>&1 || fail "install.sh $* exited $?"; }
left() { [[ -d "$1" ]] || return 0; (cd "$1" && find . -mindepth 1 | sort | tr '\n' ' '); }

# Tarball layout, built by the same script release.sh uses.
bash "$repo/scripts/stage.sh" "$PELICAN" "$T/pkg" >/dev/null
chmod -R a+rX "$T/pkg"
# stage.sh replaces only its own trees: re-staging works, a foreign dir or a
# symlink is refused untouched.
bash "$repo/scripts/stage.sh" "$PELICAN" "$T/pkg" >/dev/null || fail "stage: cannot re-stage its own tree"
mkdir "$T/foreign"; echo keep >"$T/foreign/keep"; ln -s "$T/foreign" "$T/stageln"
for d in "$T/foreign" "$T/stageln"; do
  if bash "$repo/scripts/stage.sh" "$PELICAN" "$d" >"$T/log" 2>&1; then fail "stage: replaced $d"; fi
done
[[ -f "$T/foreign/keep" && ! -e "$T/foreign/bin" ]] || fail "stage: touched a foreign dir"
rm -rf "$T/foreign" "$T/stageln"
# Optional (slow: cross-builds): a failed size gate publishes nothing.
if [[ "${PELICAN_E2E_RELEASE:-0}" == 1 ]]; then
  if PELICAN_SIZE_LIMIT=1000 bash "$repo/scripts/release.sh" --out "$T/dist" --arch "$(uname -m)" >"$T/log" 2>&1; then
    fail "release: size gate failure exited 0"
  fi
  [[ -z "$(left "$T/dist")" ]] || fail "release: failed gate still wrote: $(left "$T/dist")"
  bash "$repo/scripts/release.sh" --out "$T/dist" --arch "$(uname -m)" >"$T/log" 2>&1 || fail "release: build failed"
  (cd "$T/dist" && sha256sum -c --quiet sha256sums) || fail "release: sha256sums do not verify"
fi
for f in bin/pelican install.sh pelican.toml pelican.service pelican-user.service LICENSE README; do
  [[ -e "$T/pkg/$f" ]] || fail "stage: missing $f"
done

# ---- 1. root, staged, --no-systemd ----
R="$T/root"
inst --prefix "$R" --no-systemd
[[ -x "$R/usr/local/bin/pelican" ]] || fail "root: binary not installed"
"$R/usr/local/bin/pelican" version | grep -q '^pelican ' || fail "root: installed binary does not run"
cmp -s "$R/etc/pelican/pelican.toml" "$T/pkg/pelican.toml" || fail "root: config not installed"
[[ -d "$R/var/lib/pelican" ]] || fail "root: data dir missing"
[[ ! -e "$R/etc/systemd/system/pelican.service" ]] || fail "root: unit installed despite --no-systemd"
grep -qi 'staged' "$T/log" || fail "root: staged install not announced"

# Idempotent, and an existing config is never overwritten.
echo '# operator edit' >>"$R/etc/pelican/pelican.toml"
inst --prefix "$R" --no-systemd
grep -q '# operator edit' "$R/etc/pelican/pelican.toml" || fail "root: re-install overwrote config"

# Uninstall keeps data and the edited config; --purge removes everything.
inst --prefix "$R" --uninstall
[[ ! -e "$R/usr/local/bin/pelican" ]] || fail "root: uninstall left the binary"
grep -q '# operator edit' "$R/etc/pelican/pelican.toml" || fail "root: uninstall removed an edited config"
[[ -d "$R/var/lib/pelican" ]] || fail "root: uninstall removed data without --purge"
inst --prefix "$R" --uninstall --purge
[[ -z "$(left "$R")" ]] || fail "root: purge left: $(left "$R")"

# ---- 1b. symlinks in the destination are refused; nothing lands outside ----
R="$T/rootln" O="$T/outside"
mkdir -p "$R/usr/local" "$O"
noinst() { if sh "$T/pkg/install.sh" "$@" >"$T/log" 2>&1; then fail "install.sh $* accepted a symlink"; fi; }
ln -s "$O" "$R/usr/local/bin"
noinst --prefix "$R" --no-systemd
[[ -z "$(left "$O")" ]] || fail "symlinked bin dir: wrote outside the prefix: $(left "$O")"
rm "$R/usr/local/bin"; mkdir "$R/usr/local/bin"
ln -s "$O/victim" "$R/usr/local/bin/pelican"
noinst --prefix "$R" --no-systemd
[[ -z "$(left "$O")" ]] || fail "symlinked binary: wrote outside the prefix: $(left "$O")"
rm "$R/usr/local/bin/pelican"
ln -s "$O" "$T/prefixln"
noinst --prefix "$T/prefixln" --no-systemd
[[ -z "$(left "$O")" ]] || fail "symlinked prefix: wrote through it: $(left "$O")"
# A dangling config symlink counts as an existing config: never written through.
mkdir -p "$R/etc/pelican"; ln -s "$O/conf" "$R/etc/pelican/pelican.toml"
inst --prefix "$R" --no-systemd
[[ ! -e "$O/conf" && -L "$R/etc/pelican/pelican.toml" ]] || fail "dangling config symlink was written through"
[[ -z "$(find "$R" -name '.pelican.*')" ]] || fail "temp files left: $(find "$R" -name '.pelican.*')"
rm -rf "$R" "$T/prefixln"

# ---- 1c. uninstall removes only what the record lists ----
R="$T/rootrec" O="$T/outside"
st="$R/var/lib/pelican/.install-state"
# A directory that existed before the install is never rmdir'd, even empty.
mkdir -p "$R/usr/local/bin" "$R/etc/systemd/system"
inst --prefix "$R" --no-systemd
inst --prefix "$R" --uninstall --purge
[[ -d "$R/usr/local/bin" && -d "$R/etc/systemd/system" ]] || fail "purge removed directories it did not create"
[[ ! -e "$R/var/lib/pelican" && ! -e "$R/usr/local/bin/pelican" ]] || fail "purge left its own files: $(left "$R")"
# No record: list, refuse without --force; --force removes only known files.
echo foreign >"$R/usr/local/bin/pelican"; mkdir -p "$R/var/lib/pelican/keep"
noun() { if sh "$T/pkg/install.sh" "$@" >"$T/log" 2>&1; then fail "install.sh $* should have refused"; fi; }
noun --prefix "$R" --uninstall
grep -qF "$R/usr/local/bin/pelican" "$T/log" || fail "no-record uninstall did not list what it would remove"
[[ -e "$R/usr/local/bin/pelican" ]] || fail "no-record uninstall removed a file without --force"
inst --prefix "$R" --uninstall --force
[[ ! -e "$R/usr/local/bin/pelican" && -d "$R/var/lib/pelican/keep" ]] || fail "--force: wrong removals: $(left "$R")"
rm -rf "$R"
# A tampered record is refused and nothing outside is touched.
mkdir -p "$O"; echo keep >"$O/victim"
for bad in "file $O/victim" "dir $O" "dir $T" "dir /" "dir $R/var/lib/pelican/../../.." "file relative/path" "rm -rf /"; do
  inst --prefix "$R" --no-systemd
  echo "$bad" >>"$st"
  noun --prefix "$R" --uninstall --purge
  grep -q 'refusing install record' "$T/log" || fail "tampered record ($bad) not refused: $(cat "$T/log")"
  [[ -f "$O/victim" && -x "$R/usr/local/bin/pelican" ]] || fail "tampered record ($bad) removed files"
  rm -rf "$R"
done
inst --prefix "$R" --no-systemd
chmod 0666 "$st"
noun --prefix "$R" --uninstall
grep -q 'group or other writable' "$T/log" || fail "writable record not refused"
chmod 0644 "$st"; chown 65534 "$st"
noun --prefix "$R" --uninstall
grep -q 'not owned by uid' "$T/log" || fail "foreign-owned record not refused"
rm -rf "$R"
# --purge never follows a symlinked data dir.
inst --prefix "$R" --no-systemd
mv "$R/var/lib/pelican" "$O/data"; ln -s "$O/data" "$R/var/lib/pelican"
noun --prefix "$R" --uninstall --purge
[[ -f "$O/data/.install-state" ]] || fail "purge followed a symlinked data dir"
rm -rf "$R" "$O"

# ---- 2. root, staged, with units and the AppArmor profile ----
# The prefix has a space, & and % in it: units and profile must still be valid.
R="$T/root 2&x%y"
inst --prefix "$R" --apparmor-userns
unit="$R/etc/systemd/system/pelican.service"
[[ -f "$unit" ]] || fail "root2: unit not installed"
grep -qxF "ExecStart=\"${R//%/%%}/usr/local/bin/pelican\" daemon --foreground" "$unit" || fail "root2: ExecStart not quoted/rewritten: $(grep ^ExecStart "$unit")"
grep -q '^Delegate=yes' "$unit" || fail "root2: no Delegate=yes"
systemd-analyze verify "$unit" >"$T/log" 2>&1 || fail "root2: systemd-analyze verify"
prof="$R/etc/apparmor.d/pelican"
[[ -f "$prof" ]] || fail "root2: AppArmor profile missing"
grep -q '^ *userns,' "$prof" || fail "root2: profile lacks userns,"
grep -qF "profile pelican \"$R/usr/local/bin/pelican\"" "$prof" || fail "root2: profile not bound to the binary"
if command -v apparmor_parser >/dev/null; then
  apparmor_parser --skip-kernel-load --skip-cache "$prof" >"$T/log" 2>&1 || fail "root2: profile does not parse"
fi
# The operator restricts the binary as the note suggests; an upgrade keeps it.
chgrp 65534 "$R/usr/local/bin/pelican"; chmod 0750 "$R/usr/local/bin/pelican"
inst --prefix "$R" --apparmor-userns
grep -qi 'kernel' "$T/log" || fail "root2: no security tradeoff explained"
grep -q 'rootless users must run' "$T/log" || fail "root2: note does not say a user-local copy gets no exception"
[[ "$(stat -c '%a %g %u' "$R/usr/local/bin/pelican")" == "750 65534 0" ]] \
  || fail "root2: reinstall widened the binary: $(stat -c '%a %g %u' "$R/usr/local/bin/pelican")"
# Unchanged config goes with uninstall; only data stays.
inst --prefix "$R" --uninstall
[[ "$(left "$R")" == "./var ./var/lib ./var/lib/pelican ./var/lib/pelican/.install-state " ]] \
  || fail "root2: uninstall left: $(left "$R")"
inst --prefix "$R" --uninstall --purge
[[ -z "$(left "$R")" ]] || fail "root2: purge left: $(left "$R")"

# Shipped user unit verifies too (ExecStart pointed at the real binary).
mkdir -p "$T/u"
sed "s#^ExecStart=%h/.local/bin/pelican#ExecStart=$T/pkg/bin/pelican#" "$T/pkg/pelican-user.service" >"$T/u/pelican.service"
systemd-analyze --user verify "$T/u/pelican.service" >"$T/log" 2>&1 || fail "user unit: systemd-analyze verify"

# ---- 3. as uid 65534, temp HOME, no prefix, no user bus ----
U="$T/home dir&x"
mkdir "$U"
chown 65534:65534 "$U"
asuser() {
  env -i HOME="$U" PATH=/usr/local/bin:/usr/bin:/bin "$@" \
    /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups sh "$T/pkg/install.sh" "${extra[@]}" >"$T/log" 2>&1
}
extra=(--no-systemd); asuser || fail "user: install exited $?"
[[ -x "$U/.local/bin/pelican" ]] || fail "user: binary not in ~/.local/bin"
[[ -f "$U/.config/pelican/pelican.toml" ]] || fail "user: config not in ~/.config/pelican"
[[ -d "$U/.local/share/pelican" ]] || fail "user: data not in ~/.local/share/pelican"
[[ "$(stat -c %u "$U/.local/bin/pelican")" == 65534 ]] || fail "user: binary not owned by the user"
/usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups "$U/.local/bin/pelican" version >/dev/null \
  || fail "user: installed binary does not run as the user"
grep -q 'daemon --foreground' "$T/log" || fail "user: no foreground hint"

# Without --no-systemd but no user bus: no unit, foreground hint.
extra=(); asuser || fail "user: install (no bus) exited $?"
[[ ! -e "$U/.config/systemd/user/pelican.service" ]] || fail "user: unit installed without a user bus"
grep -q 'daemon --foreground' "$T/log" || fail "user: no foreground hint without bus"

# A staged user install writes the user unit; HOME has a space and & in it.
extra=(--prefix "$U/st") ; asuser || fail "user staged: install exited $?"
uunit="$U/st/.config/systemd/user/pelican.service"
grep -qxF "ExecStart=\"$U/st/.local/bin/pelican\" daemon --foreground" "$uunit" \
  || fail "user staged: ExecStart not quoted: $(grep ^ExecStart "$uunit")"
systemd-analyze --user verify "$uunit" >"$T/log" 2>&1 || fail "user staged: unit does not verify"
extra=(--prefix "$U/st" --uninstall --purge); asuser || fail "user staged: uninstall exited $?"
rmdir "$U/st" 2>/dev/null || true

# --start reports a unit that does not stay active, and exits non-zero.
# A fake systemctl stands in for the user manager (no real units touched).
mkdir -p "$T/fake"
cat >"$T/fake/systemctl" <<'EOF'
#!/bin/sh
case "$*" in
*show*ActiveState*)
  if [ "${FAKE_ACTIVE_RC:-3}" = 0 ]; then echo ActiveState=active; else echo ActiveState=failed; fi
  echo NRestarts=0; echo MainPID=42 ;;
esac
exit 0
EOF
chmod 0755 "$T/fake/systemctl"
fpath="PATH=$T/fake:/usr/local/bin:/usr/bin:/bin"
extra=(--start)
if asuser "$fpath" PELICAN_START_WAIT=0 PELICAN_START_SETTLE=0; then fail "user --start: dead unit reported as success"; fi
grep -q 'did not stay running' "$T/log" || fail "user --start: failure not reported: $(cat "$T/log")"
asuser "$fpath" PELICAN_START_WAIT=0 PELICAN_START_SETTLE=0 FAKE_ACTIVE_RC=0 || fail "user --start: active unit reported as failure"
grep -q 'enabled and active' "$T/log" || fail "user --start: success not reported"
[[ -f "$U/.config/systemd/user/pelican.service" ]] || fail "user --start: unit not installed"

# Root-only flag is refused.
extra=(--apparmor-userns); if asuser; then fail "user: --apparmor-userns accepted"; fi

extra=(--uninstall --purge); asuser || fail "user: uninstall exited $?"
[[ -z "$(left "$U")" ]] || fail "user: purge left: $(left "$U")"

# XDG dirs are honoured.
extra=(--no-systemd); asuser XDG_CONFIG_HOME="$U/cfg" XDG_DATA_HOME="$U/dat" || fail "user xdg: install"
[[ -f "$U/cfg/pelican/pelican.toml" && -d "$U/dat/pelican" ]] || fail "user xdg: wrong dirs: $(left "$U")"
extra=(--uninstall --purge); asuser XDG_CONFIG_HOME="$U/cfg" XDG_DATA_HOME="$U/dat" || fail "user xdg: uninstall"
[[ -z "$(left "$U")" ]] || fail "user xdg: purge left: $(left "$U")"

# ---- 4. from a local build dir (packaging/ in the repo) with --binary ----
R="$T/root3"
sh "$repo/packaging/install.sh" --prefix "$R" --no-systemd --binary "$PELICAN" >"$T/log" 2>&1 || fail "local: install"
[[ -x "$R/usr/local/bin/pelican" ]] || fail "local: binary not installed"
sh "$repo/packaging/install.sh" --prefix "$R" --uninstall --purge >"$T/log" 2>&1 || fail "local: uninstall"
[[ -z "$(left "$R")" ]] || fail "local: purge left: $(left "$R")"

# Bad flag: usage error, nothing installed.
if sh "$T/pkg/install.sh" --prefix "$T/bad" --bogus >"$T/log" 2>&1; then fail "bad flag accepted"; fi
[[ ! -e "$T/bad" ]] || fail "bad flag still installed something"
echo "c10 install: ok"
