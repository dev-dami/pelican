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
SD_CREATED=0 SDNAME=
IMMUT=()   # files this run made immutable (chattr +i); cleanup clears the flag
DPID= CG= CG_CREATED=0
kill_cg_tree() { # $1 = a cgroup dir this run created: kill everything in it, rmdir depth first
  local d
  [[ -d "$1" ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null || true; done < <(find "$1" -depth -type d 2>/dev/null)
  while IFS= read -r d; do
    for _ in $(seq 50); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done
    rmdir "$d" 2>/dev/null || true
  done < <(find "$1" -depth -type d 2>/dev/null)
}
cleanup() {
  if [[ -n "$DPID" ]] && kill -0 "$DPID" 2>/dev/null; then
    kill -TERM "$DPID" 2>/dev/null || true
    for _ in $(seq 50); do kill -0 "$DPID" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$DPID" 2>/dev/null || true
  fi
  if [[ "$CG_CREATED" == 1 ]]; then kill_cg_tree "$CG"; fi
  # Only a transient unit this run created (section 5) is touched: its unit
  # file and its drop-in dir, both under /run/systemd/system.
  if [[ "$SD_CREATED" == 1 && -n "$SDNAME" ]]; then
    systemctl disable --runtime --now "$SDNAME.service" >/dev/null 2>&1 || true
    systemctl kill --signal=KILL "$SDNAME.service" >/dev/null 2>&1 || true
    rm -f "/run/systemd/system/$SDNAME.service"
    rm -rf "/run/systemd/system/$SDNAME.service.d"
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl reset-failed "$SDNAME.service" >/dev/null 2>&1 || true
  fi
  local f
  for f in "${IMMUT[@]}"; do chattr -i "$f" 2>/dev/null || true; done
  rm -rf "$T"
}
trap cleanup EXIT
# The host's own pelican entries (other tests may add temp users' lines).
host_subid() { local f; for f in /etc/subuid /etc/subgid; do
  if [[ -e "$f" ]]; then echo "$f"; grep '^pelican:' "$f" || true; else echo "$f absent"; fi; done; }
subid_before="$(host_subid)"
fail() { echo "FAIL: $*"; [[ -f "$T/log" ]] && sed 's/^/  | /' "$T/log"; exit 1; }
inst() { sh "$T/pkg/install.sh" "$@" >"$T/log" 2>&1 || fail "install.sh $* exited $?"; }
left() { [[ -d "$1" ]] || return 0; (cd "$1" && find . -mindepth 1 | sort | tr '\n' ' '); }

# Tarball layout, built by the same script release.sh uses.
bash "$repo/scripts/stage.sh" "$PELICAN" "$T/pkg" >/dev/null
chmod -R a+rX "$T/pkg"
# stage.sh replaces only its own trees, and only with an explicit --out (or
# below dist/): re-staging works; a positional existing dir, a foreign dir, a
# symlink (even with a trailing slash), a tree owned by someone else, or one
# below a group-writable dir is refused untouched.
bash "$repo/scripts/stage.sh" "$PELICAN" --out "$T/pkg/" >/dev/null || fail "stage: cannot re-stage its own tree"
[[ -z "$(find "$T" -maxdepth 1 -name '.pelican-*')" ]] || fail "stage: left temp dirs: $(find "$T" -maxdepth 1 -name '.pelican-*')"
if bash "$repo/scripts/stage.sh" "$PELICAN" "$T/pkg" >"$T/log" 2>&1; then fail "stage: replaced a positional out-dir outside dist/"; fi
mkdir -p "$T/foreign" "$T/gw"; echo keep >"$T/foreign/keep"; ln -s "$T/foreign" "$T/stageln"
cp -a "$T/pkg" "$T/theirs"; chown 65534 "$T/theirs"
bash "$repo/scripts/stage.sh" "$PELICAN" --out "$T/gw/own" >/dev/null || fail "stage: cannot stage into a fresh dir"
chmod 0775 "$T/gw"
for d in "$T/foreign" "$T/stageln" "$T/stageln/" "$T/theirs" "$T/gw/own"; do
  if bash "$repo/scripts/stage.sh" "$PELICAN" --out "$d" >"$T/log" 2>&1; then fail "stage: replaced $d"; fi
done
[[ -f "$T/foreign/keep" && ! -e "$T/foreign/bin" && -L "$T/stageln" ]] || fail "stage: touched a foreign dir"
[[ "$(stat -c %u "$T/theirs")" == 65534 ]] || fail "stage: replaced a tree owned by someone else"
rm -rf "$T/foreign" "$T/stageln" "$T/theirs" "$T/gw"
# Optional (slow: cross-builds): a failed size gate publishes nothing.
if [[ "${PELICAN_E2E_RELEASE:-0}" == 1 ]]; then
  if PELICAN_SIZE_LIMIT=1000 bash "$repo/scripts/release.sh" --out "$T/dist" --arch "$(uname -m)" >"$T/log" 2>&1; then
    fail "release: size gate failure exited 0"
  fi
  [[ -z "$(left "$T/dist")" ]] || fail "release: failed gate still wrote: $(left "$T/dist")"
  bash "$repo/scripts/release.sh" --out "$T/dist" --arch "$(uname -m)" >"$T/log" 2>&1 || fail "release: build failed"
  (cd "$T/dist/current" && sha256sum -c --quiet sha256sums) || fail "release: sha256sums do not verify"
fi
for f in bin/pelican install.sh pelican.toml pelican.service pelican-user.service LICENSE README; do
  [[ -e "$T/pkg/$f" ]] || fail "stage: missing $f"
done

# ---- 1. root, staged, --no-systemd ----
R="$T/root"
inst --prefix "$R" --no-systemd
[[ -x "$R/usr/local/bin/pelican" ]] || fail "root: binary not installed"
"$R/usr/local/bin/pelican" version | grep -q '^pelican ' || fail "root: installed binary does not run"
# The config is the template, with security.uid_range set to the pelican
# subuid/subgid entry the installer added (staged: under the prefix).
sub_range() { awk -F: '$1 == "pelican" { print $2 ":" $3 }' "$1"; }
RANGE=$(sub_range "$R/etc/subuid")
[[ "$RANGE" =~ ^[0-9]+:65536$ ]] || fail "root: no pelican:<start>:65536 in $R/etc/subuid: $(cat "$R/etc/subuid" 2>&1)"
[[ "$(cat "$R/etc/subuid")" == "pelican:$RANGE" && "$(cat "$R/etc/subgid")" == "pelican:$RANGE" ]] || fail "root: subuid/subgid: $(cat "$R/etc/subuid" "$R/etc/subgid")"
diff <(grep -v '^uid_range' "$T/pkg/pelican.toml") <(grep -v '^uid_range' "$R/etc/pelican/pelican.toml") >/dev/null || fail "root: config not installed"
[[ "$("$R/usr/local/bin/pelican" config get security.uid_range --config "$R/etc/pelican/pelican.toml")" == "$RANGE" ]] || fail "root: config does not name the range $RANGE"
grep -qxF "subid_created $RANGE" "$R/var/lib/pelican/.install-state" || fail "root: record does not say the installer added pelican:$RANGE"
[[ -d "$R/var/lib/pelican" ]] || fail "root: data dir missing"
[[ ! -e "$R/etc/systemd/system/pelican.service" ]] || fail "root: unit installed despite --no-systemd"
grep -qi 'staged' "$T/log" || fail "root: staged install not announced"

# Idempotent, and an existing config is never overwritten.
echo '# operator edit' >>"$R/etc/pelican/pelican.toml"
inst --prefix "$R" --no-systemd
grep -q '# operator edit' "$R/etc/pelican/pelican.toml" || fail "root: re-install overwrote config"

# The install keeps a copy of install.sh for --uninstall, and records it.
self="$R/usr/local/share/pelican/install.sh"
cmp -s "$self" "$T/pkg/install.sh" || fail "root: no kept copy of install.sh at $self"
grep -qxF "file $self" "$R/var/lib/pelican/.install-state" || fail "root: kept copy not in the install record"
grep -qF "sh $self --prefix $R --uninstall" "$T/log" || fail "root: install did not say how to uninstall from the kept copy"

# Uninstall (run from the kept copy, not the release tree) keeps data, the
# edited config and the kept copy; --purge from it removes everything,
# including what a daemon left in the run dir and the config lock.
sinst() { sh "$self" "$@" >"$T/log" 2>&1 || fail "kept install.sh $* exited $?"; }
sinst --prefix "$R" --uninstall
[[ ! -e "$R/usr/local/bin/pelican" ]] || fail "root: uninstall left the binary"
grep -q '# operator edit' "$R/etc/pelican/pelican.toml" || fail "root: uninstall removed an edited config"
[[ -d "$R/var/lib/pelican" ]] || fail "root: uninstall removed data without --purge"
[[ -f "$self" ]] || fail "root: plain uninstall removed the kept copy"
grep -qxF "file $self" "$R/var/lib/pelican/.install-state" || fail "root: rewritten record dropped the kept copy"
grep -qF "sh $self --prefix $R --uninstall --purge" "$T/log" || fail "root: uninstall did not point at the kept copy"
plant_run() { # plant_run RUNDIR CONFDIR [OWNER]: what a stopped daemon and `config set` leave
  mkdir -p "$1/payloads"
  : >"$1/pelican.lock"; echo 4242 >"$1/pelican.pid"; echo '{}' >"$1/payloads/a1.json"
  python3 -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$1/pelican.sock"
  : >"$2/pelican.toml.lock"
  chmod 0700 "$1"
  if [[ -n "${3:-}" ]]; then chown -R "$3" "$1" "$2/pelican.toml.lock"; fi
}
plant_run "$R/run/pelican" "$R/etc/pelican"
[[ -S "$R/run/pelican/pelican.sock" ]] || fail "root: could not plant a socket"
sinst --prefix "$R" --uninstall --purge
# Only $R/run stays: the test made it, the installer only removes run/pelican.
[[ "$(left "$R")" == "./run " ]] || fail "root: purge left: $(left "$R")"
rmdir "$R/run"

# --purge takes the daemon's own lock (<run dir>/pelican.lock) before it
# removes anything. While another process holds it (this shell, on fd 8, as
# a running daemon would), the whole purge stops: binary, data, record, kept
# copy, config lock and run dir all stay, and it exits non-zero.
inst --prefix "$R" --no-systemd
plant_run "$R/run/pelican" "$R/etc/pelican"
exec 8<"$R/run/pelican/pelican.lock"
flock -n 8 || fail "root: cannot take the test lock"
if sh "$self" --prefix "$R" --uninstall --purge >"$T/log" 2>&1; then fail "root: purge with a held run lock exited 0"; fi
exec 8<&-
grep -q 'a daemon still holds' "$T/log" || fail "root: held lock not reported: $(cat "$T/log")"
grep -q 'removed' "$T/log" && fail "root: a held lock still removed something: $(cat "$T/log")"
[[ "$(left "$R/run")" == "./pelican ./pelican/payloads ./pelican/payloads/a1.json ./pelican/pelican.lock ./pelican/pelican.pid ./pelican/pelican.sock " ]] \
  || fail "root: purge touched the run dir of a live daemon: $(left "$R/run")"
[[ -x "$R/usr/local/bin/pelican" && -f "$R/var/lib/pelican/.install-state" && -f "$self" && -f "$R/etc/pelican/pelican.toml.lock" ]] \
  || fail "root: a held run lock did not stop the whole purge: $(left "$R")"
# Once the lock is free, the same purge (retried from the kept copy) finishes.
sinst --prefix "$R" --uninstall --purge
[[ "$(left "$R")" == "./run " ]] || fail "root: retried purge left: $(left "$R")"
# A missing run dir is created for the lock and removed again.
inst --prefix "$R" --no-systemd
rmdir "$R/run"
sinst --prefix "$R" --uninstall --purge
grep -qF "removed $R/run/pelican/pelican.lock" "$T/log" || fail "root: purge without a run dir took no lock: $(cat "$T/log")"
[[ -z "$(left "$R")" ]] || fail "root: purge without a run dir left: $(left "$R")"
# Without a record no run dir is known: --purge is refused, --force alone runs.
inst --prefix "$R" --no-systemd
rm "$R/var/lib/pelican/.install-state"
if sh "$T/pkg/install.sh" --prefix "$R" --uninstall --purge --force >"$T/log" 2>&1; then fail "root: --purge without a record exited 0"; fi
grep -q 'cannot tell which run dir' "$T/log" || fail "root: no-record --purge not explained: $(cat "$T/log")"
inst --prefix "$R" --uninstall --force
rm -rf "$R"
# An untrusted run dir stops the purge before anything is removed.
inst --prefix "$R" --no-systemd
plant_run "$R/run/pelican" "$R/etc/pelican"
chmod 0777 "$R/run/pelican"
if sh "$self" --prefix "$R" --uninstall --purge >"$T/log" 2>&1; then fail "root: purge with an untrusted run dir exited 0"; fi
grep -q 'group- or other-writable' "$T/log" || fail "root: untrusted run dir not reported: $(cat "$T/log")"
[[ -f "$R/run/pelican/pelican.pid" && -x "$R/usr/local/bin/pelican" && -f "$R/var/lib/pelican/.install-state" ]] \
  || fail "root: untrusted run dir: purge still removed files: $(left "$R")"
rm -rf "$R"

# A removal that fails is reported, never claimed: an immutable file in
# payloads/ and an immutable binary make rm fail even as root. The purge
# exits non-zero, prints no "removed" for them, keeps the data dir, the
# record (still listing the binary) and the kept copy; a retry finishes.
inst --prefix "$R" --no-systemd
plant_run "$R/run/pelican" "$R/etc/pelican"
if chattr +i "$R/run/pelican/payloads/a1.json" 2>/dev/null; then
  IMMUT+=("$R/run/pelican/payloads/a1.json" "$R/usr/local/bin/pelican")
  chattr +i "$R/usr/local/bin/pelican"
  if sh "$self" --prefix "$R" --uninstall --purge >"$T/log" 2>&1; then fail "root: purge with failing removals exited 0"; fi
  grep -qF "could not remove $R/run/pelican/payloads" "$T/log" || fail "root: failed payloads removal not reported: $(cat "$T/log")"
  grep -qF "removed $R/run/pelican/payloads" "$T/log" && fail "root: failed payloads removal claimed: $(cat "$T/log")"
  grep -qF "removed $R/usr/local/bin/pelican" "$T/log" && fail "root: failed binary removal claimed: $(cat "$T/log")"
  grep -q 'uninstalled, with the errors above' "$T/log" || fail "root: failed purge not summarised as failed: $(cat "$T/log")"
  [[ -f "$R/var/lib/pelican/.install-state" && -f "$self" ]] || fail "root: failed purge dropped the record or kept copy: $(left "$R")"
  grep -qxF "file $R/usr/local/bin/pelican" "$R/var/lib/pelican/.install-state" || fail "root: record forgot the binary it could not remove"
  chattr -i "${IMMUT[@]}"; IMMUT=()
  sinst --prefix "$R" --uninstall --purge
  [[ "$(left "$R")" == "./run " ]] || fail "root: purge retry left: $(left "$R")"
  rmdir "$R/run"
else
  echo "[untested] failed removals: chattr +i not supported on $(df --output=fstype "$R" | tail -1)"
  rm -rf "$R"
fi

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
# An API key file the operator added: --purge keeps it and says so (jf2-root2).
echo sk-test >"$R/etc/pelican/claude.key"
# A custom runtime.data_dir is neither recorded nor purged: the uninstall
# says it left it alone (jf2-root2 r1).
sed -i 's|^data_dir = ""|data_dir = "/srv/pelican-c10-custom"|' "$R/etc/pelican/pelican.toml"
inst --prefix "$R" --uninstall --purge
grep -qF "left /srv/pelican-c10-custom alone (runtime.data_dir in $R/etc/pelican/pelican.toml)" "$T/log" \
  || fail "uninstall did not say it left the configured data_dir alone: $(cat "$T/log")"
[[ -f "$R/etc/pelican/claude.key" ]] || fail "purge removed an operator's key file"
grep -qF "kept $R/etc/pelican (config and API keys: claude.key)" "$T/log" && grep -qF "remove it by hand" "$T/log" \
  || fail "purge did not say it kept the config dir and why: $(cat "$T/log")"
rm -rf "$R/etc/pelican"
[[ -d "$R/usr/local/bin" && -d "$R/etc/systemd/system" ]] || fail "purge removed directories it did not create"
[[ ! -e "$R/var/lib/pelican" && ! -e "$R/usr/local/bin/pelican" ]] || fail "purge left its own files: $(left "$R")"
# The data dir is removed recursively only if the install created it: a
# data dir that was already there survives --purge (the record and kept
# copy stay too, so it can be finished later); --purge-data removes it.
rm -rf "$R"
mkdir -p "$R/var/lib/pelican/mine"; echo precious >"$R/var/lib/pelican/mine/f"
inst --prefix "$R" --no-systemd
grep -q 'already existed' "$T/log" || fail "pre-existing data dir not announced: $(cat "$T/log")"
! grep -q '^data_created ' "$st" || fail "record claims a data dir the install did not create"
inst --prefix "$R" --uninstall --purge
grep -q 'purge-data removes it' "$T/log" || fail "kept data dir not explained: $(cat "$T/log")"
[[ -f "$R/var/lib/pelican/mine/f" && -f "$st" && -f "$R/usr/local/share/pelican/install.sh" ]] || fail "--purge removed a data dir it did not create: $(left "$R")"
[[ ! -e "$R/usr/local/bin/pelican" ]] || fail "--purge with a kept data dir left the binary"
sh "$R/usr/local/share/pelican/install.sh" --prefix "$R" --uninstall --purge-data >"$T/log" 2>&1 || fail "--purge-data exited $?: $(cat "$T/log")"
[[ ! -e "$R/var/lib/pelican" && ! -e "$R/usr/local/share/pelican" ]] || fail "--purge-data left: $(left "$R")"
rm -rf "$R"
# A record that claims the dir without proof (an old-style "dir" line, or a
# data_created that is not this inode) gets the same treatment.
for tamper in 's|^data_created .*|data_created 1:2|' '/^data_created /d'; do
  inst --prefix "$R" --no-systemd
  grep -q '^data_created [0-9]*:[0-9]*$' "$st" || fail "record does not say the install created the data dir"
  grep -qxF "dir $R/var/lib/pelican" "$st" || fail "record does not list the data dir"
  sed -i "$tamper" "$st"
  inst --prefix "$R" --uninstall --purge
  [[ -f "$st" ]] || fail "--purge trusted an unproven data dir claim ($tamper)"
  rm -rf "$R"
done
# No record: list, refuse without --force; --force removes only known files.
mkdir -p "$R/usr/local/bin" "$R/etc/systemd/system"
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
for bad in "file $O/victim" "dir $O" "dir $T" "dir /" "dir $R/var/lib/pelican/../../.." "file relative/path" "rm -rf /" \
    "file $R/usr/local/share/pelican/other.sh" "file $R/usr/local/share/install.sh" \
    "rundir $O" "rundir $R/run/pelican" "rundir $R/run/../run/pelican"; do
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

# Malformed records: an unterminated last line, a control character, a
# second space-separated value are each refused; nothing is removed.
mkdir -p "$O"
for bad in 'version x' 'dir /tmp\001x\n' 'bogus\n'; do
  inst --prefix "$R" --no-systemd
  printf "$bad" >>"$st"
  noun --prefix "$R" --uninstall --purge
  grep -q 'refusing install record' "$T/log" || fail "malformed record ($bad) not refused: $(cat "$T/log")"
  [[ -x "$R/usr/local/bin/pelican" ]] || fail "malformed record ($bad) removed files"
  rm -rf "$R"
done
rm -rf "$O"

# ---- 1d. trusted path chain: every directory from / down must be a real
# directory owned by root, not group/other-writable unless root sticky ----
refuse() { # refuse WHY ARGS...: install.sh must fail and say WHY
  local why="$1"; shift
  if sh "$T/pkg/install.sh" "$@" >"$T/log" 2>&1; then fail "install.sh $* accepted: $why"; fi
  grep -q "$why" "$T/log" || fail "install.sh $*: expected '$why': $(cat "$T/log")"
}
R="$T/chain"
mkdir -p "$R/usr"
chmod 0775 "$R/usr"
refuse 'group- or other-writable' --prefix "$R" --no-systemd
[[ ! -e "$R/usr/local" && ! -e "$R/etc" ]] || fail "chain: wrote below a group-writable dir: $(left "$R")"
chmod 0755 "$R/usr"; chown 65534 "$R/usr"
refuse 'owned by uid 65534' --prefix "$R" --no-systemd
[[ ! -e "$R/usr/local" ]] || fail "chain: wrote below a dir owned by 65534: $(left "$R")"
chown 0 "$R/usr"
mkdir "$T/realtop"; ln -s "$T/realtop" "$T/toplink"
refuse 'symbolic link' --prefix "$T/toplink/sub" --no-systemd
[[ -z "$(left "$T/realtop")" ]] || fail "chain: wrote through a symlink above the prefix: $(left "$T/realtop")"
rm -rf "$T/realtop" "$T/toplink"
# Sticky + root-owned (like /tmp) is fine; sticky but owned by someone else is not.
mkdir "$R/sticky"; chmod 1777 "$R/sticky"
inst --prefix "$R/sticky/p" --no-systemd
inst --prefix "$R/sticky/p" --uninstall --purge
chown 65534 "$R/sticky"
refuse 'owned by uid 65534' --prefix "$R/sticky/p" --no-systemd
# Uninstall checks the chain too: a record below an untrusted dir is refused.
inst --prefix "$R/ok" --no-systemd
chown 65534 "$R/ok/var"
refuse 'owned by uid 65534' --prefix "$R/ok" --uninstall --purge
[[ -x "$R/ok/usr/local/bin/pelican" ]] || fail "chain: uninstall removed files below an untrusted dir"
rm -rf "$R"

# ---- 1e. --purge never removes a mount point, same-device bind mounts too ----
R="$T/rootmnt"
if unshare -m --propagation private true 2>/dev/null; then
  for sub in "" /sub; do
    inst --prefix "$R" --no-systemd
    mkdir -p "$R/var/lib/pelican$sub"
    # The bind mount lives in a private mount namespace and dies with it.
    if unshare -m --propagation private sh -c 'mount --bind "$1" "$1" && exec sh "$2" --prefix "$3" --uninstall --purge' \
        _ "$R/var/lib/pelican$sub" "$T/pkg/install.sh" "$R" >"$T/log" 2>&1; then
      fail "purge removed a bind-mounted data dir ($sub)"
    fi
    grep -q 'mount point at or below' "$T/log" || fail "purge: mount point ($sub) not reported: $(cat "$T/log")"
    [[ -f "$R/var/lib/pelican/.install-state" ]] || fail "purge: touched data under a mount point ($sub)"
    # The mount check runs before teardown: a refused purge removed nothing.
    [[ -x "$R/usr/local/bin/pelican" && -f "$R/etc/pelican/pelican.toml" ]] \
      || fail "purge: refused purge ($sub) still tore down the install: $(left "$R")"
    rm -rf "$R"
  done
  # The same guard covers the run dir: a bind mount at it, at payloads/ or
  # below stops the purge before anything is removed.
  for sub in "" /payloads /payloads/inner; do
    inst --prefix "$R" --no-systemd
    plant_run "$R/run/pelican" "$R/etc/pelican"
    mkdir -p "$R/run/pelican$sub"
    if unshare -m --propagation private sh -c 'mount --bind "$1" "$1" && exec sh "$2" --prefix "$3" --uninstall --purge' \
        _ "$R/run/pelican$sub" "$T/pkg/install.sh" "$R" >"$T/log" 2>&1; then
      fail "purge cleaned a run dir with a bind mount at run/pelican$sub"
    fi
    grep -q "mount point at or below" "$T/log" || fail "purge: run dir mount point ($sub) not reported: $(cat "$T/log")"
    [[ -f "$R/run/pelican/payloads/a1.json" && -S "$R/run/pelican/pelican.sock" && -x "$R/usr/local/bin/pelican" && -f "$R/var/lib/pelican/.install-state" ]] \
      || fail "purge: run dir mount point ($sub): still removed files: $(left "$R")"
    rm -rf "$R"
  done
else
  echo "[untested] purge vs bind mount: unshare -m not usable here"
fi

# ---- 1f. the pelican subuid/subgid entry (instance host ids) ----
# Staged: the installer edits subuid/subgid under the prefix, picks a start
# clear of every subordinate range and passwd/group id under the prefix and
# on this host (the daemon checks the same), records it, and --purge removes
# only that line. The prefix has spaces and glob characters; the planted
# subuid has a CRLF line and no newline at its end.
R="$T/sub 1*[x]"
mkdir -p "$R/etc"
# Host ranges and ids count too (the staged daemon runs here): plant a
# passwd id right where the first free range would start.
hostend=$(awk -F: '$1 !~ /^#/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $2 + $3 > m { m = $2 + $3 } END { print (m > 100000 ? m : 100000) }' /etc/subuid /etc/subgid 2>/dev/null)
printf 'alice:100000:65536\r\n# comment:1:2\nwide:%s:70000' "$hostend" >"$R/etc/subuid"
printf 'alice:100000:65536\n' >"$R/etc/subgid"
printf 'root:x:0:0::/root:/bin/sh\nsvc:x:%s:%s::/:/bin/sh\n' "$((hostend + 70000 + 5))" "$((hostend + 70000 + 5))" >"$R/etc/passwd"
printf 'grp:x:%s:\n' "$((hostend + 70000 + 6))" >"$R/etc/group"
# Owner, group, mode and ACLs of the file survive every edit.
chgrp 42 "$R/etc/subuid"; chmod 0640 "$R/etc/subuid"; setfacl -m u:65534:r "$R/etc/subuid"
cp "$R/etc/subuid" "$T/subuid.orig"; cp "$R/etc/subgid" "$T/subgid.orig"
attrs() { stat -c '%a %u %g' "$1"; getfacl -cpn "$1" 2>/dev/null | grep -c '^user:65534:r--' || :; }
attrs0=$(attrs "$R/etc/subuid")
inst --prefix "$R" --no-systemd
RANGE=$(sub_range "$R/etc/subuid")
start=${RANGE%%:*}
[[ "$RANGE" == "$((hostend + 70000 + 7)):65536" ]] || fail "sub: picked $RANGE, want $((hostend + 70000 + 7)):65536 (clear of host ranges, wide, svc and grp)"
[[ "$(sub_range "$R/etc/subgid")" == "$RANGE" ]] || fail "sub: subgid entry differs from subuid"
# Every other line kept, the entry appended.
cmp -s <(cat "$T/subuid.orig"; echo; echo "pelican:$RANGE") "$R/etc/subuid" || fail "sub: subuid rewritten: $(od -c "$R/etc/subuid")"
[[ "$(attrs "$R/etc/subuid")" == "$attrs0" ]] || fail "sub: subuid owner/mode/ACL changed: $(attrs "$R/etc/subuid") (was $attrs0)"
[[ -z "$(find "$R/etc" -maxdepth 1 \( -name '*.lock' -o -name '*pelican-lock*' \))" ]] || fail "sub: lock files left: $(ls -a "$R/etc")"
# Independent overlap check against everything the daemon would reject.
python3 - "$start" 65536 "$R/etc/subuid" "$R/etc/subgid" /etc/subuid /etc/subgid -- "$R/etc/passwd" "$R/etc/group" /etc/passwd /etc/group <<'EOF' || fail "sub: picked range overlaps something"
import sys
a = sys.argv[1:]; start, n = int(a[0]), int(a[1]); i = a.index('--')
for f in a[2:i]:
    for l in open(f) if __import__('os').path.exists(f) else []:
        p = l.strip().split(':')
        if len(p) == 3 and p[0] != 'pelican' and not p[0].startswith('#') and p[1].isdigit() and p[2].isdigit():
            s, c = int(p[1]), int(p[2])
            if s < start + n and start < s + c: sys.exit(f"{f}: {l}")
for f in a[i + 1:]:
    for l in open(f) if __import__('os').path.exists(f) else []:
        p = l.split(':')
        if len(p) > 2 and p[2].isdigit() and start <= int(p[2]) < start + n: sys.exit(f"{f}: {l}")
EOF
[[ "$("$R/usr/local/bin/pelican" config get security.uid_range --config "$R/etc/pelican/pelican.toml")" == "$RANGE" ]] || fail "sub: config does not name $RANGE"
grep -q "added pelican:$RANGE" "$T/log" || fail "sub: install did not say what it added"
# Idempotent: no second entry, no second config edit.
cp "$R/etc/pelican/pelican.toml" "$T/conf.1"
inst --prefix "$R" --no-systemd
[[ "$(grep -c '^pelican:' "$R/etc/subuid")" == 1 && "$(grep -c '^pelican:' "$R/etc/subgid")" == 1 ]] || fail "sub: re-install added a second entry"
cmp -s "$T/conf.1" "$R/etc/pelican/pelican.toml" || fail "sub: re-install changed the config"
grep -q "kept pelican:$RANGE" "$T/log" || fail "sub: re-install did not keep the recorded entry"
# A shadow tool's lock (FILE.lock) stops the install before anything changes,
# and the locks this run took are gone again.
grep -vxF "pelican:$RANGE" "$R/etc/subgid" >"$T/sg" || true; cat "$T/sg" >"$R/etc/subgid"
cp "$R/etc/subuid" "$T/subuid.1"; cp "$R/etc/subgid" "$T/subgid.1"
: >"$R/etc/subgid.lock"
if sh "$T/pkg/install.sh" --prefix "$R" --no-systemd >"$T/log" 2>&1; then fail "sub: install ran past a held subgid.lock"; fi
grep -q 'subgid.lock exists' "$T/log" || fail "sub: lock refusal does not name the lock"
cmp -s "$T/subuid.1" "$R/etc/subuid" && cmp -s "$T/subgid.1" "$R/etc/subgid" || fail "sub: files changed under a held lock"
[[ "$(cd "$R/etc" && ls -a | grep -c 'lock')" == 1 ]] || fail "sub: lock files after a refusal: $(ls -a "$R/etc")"
rm "$R/etc/subgid.lock"
# A one-sided entry recorded as ours (an install stopped between the files)
# is completed.
inst --prefix "$R" --no-systemd
grep -q "completed pelican:$RANGE" "$T/log" || fail "sub: re-install did not complete the recorded entry"
[[ "$(sub_range "$R/etc/subgid")" == "$RANGE" ]] || fail "sub: subgid entry not completed"
# A purge that fails part way keeps the claim; a re-run finishes.
chattr +i "$R/etc/subgid"; IMMUT+=("$R/etc/subgid")
if sh "$T/pkg/install.sh" --prefix "$R" --uninstall --purge >"$T/log" 2>&1; then fail "sub: purge with an immutable subgid exited 0"; fi
grep -qxF "subid_created $RANGE" "$R/var/lib/pelican/.install-state" || fail "sub: failed purge dropped the claim"
[[ "$(sub_range "$R/etc/subgid")" == "$RANGE" ]] || fail "sub: immutable subgid changed"
chattr -i "$R/etc/subgid"
# --purge removes only the recorded line; the files stay (they existed), with
# their attributes; the unterminated last line now ends in a newline.
inst --prefix "$R" --uninstall --purge
cmp -s <(cat "$T/subuid.orig"; echo) "$R/etc/subuid" && cmp -s "$T/subgid.orig" "$R/etc/subgid" || fail "sub: purge did not restore subuid/subgid: $(od -c "$R/etc/subuid"; cat "$R/etc/subgid")"
[[ "$(attrs "$R/etc/subuid")" == "$attrs0" ]] || fail "sub: purge changed subuid owner/mode/ACL: $(attrs "$R/etc/subuid")"
{ cat "$T/subuid.orig"; echo; } >"$R/etc/subuid"

# An existing pelican entry (the admin's) is used, never recorded or removed,
# and the config is left alone.
printf 'pelican:500000:1000\n' >>"$R/etc/subuid"; printf 'pelican:600000:1000\n' >>"$R/etc/subgid"
cp "$R/etc/subuid" "$T/subuid.admin"
inst --prefix "$R" --no-systemd
cmp -s "$T/subuid.admin" "$R/etc/subuid" || fail "sub: install changed an existing pelican entry"
! grep -q '^subid_created' "$R/var/lib/pelican/.install-state" || fail "sub: recorded an entry it did not add"
grep -q 'using the existing pelican entries' "$T/log" || fail "sub: did not say it uses the existing entry"
[[ -z "$("$R/usr/local/bin/pelican" config get security.uid_range --config "$R/etc/pelican/pelican.toml")" ]] || fail "sub: set uid_range over an admin's entry"
inst --prefix "$R" --uninstall --purge
cmp -s "$T/subuid.admin" "$R/etc/subuid" || fail "sub: purge removed the admin's pelican entry"
# Only one of the pair: warned, nothing added.
cp "$T/subgid.orig" "$R/etc/subgid"
inst --prefix "$R" --no-systemd
grep -q 'only one of' "$T/log" || fail "sub: a lone subuid entry was not warned about"
cmp -s "$T/subgid.orig" "$R/etc/subgid" || fail "sub: added to subgid next to a lone subuid entry"
inst --prefix "$R" --uninstall --purge
rm -rf "$R"

# Fresh files under an empty prefix: created, then removed by --purge (the
# record says this script created them). A config that already sets
# uid_range keeps its value; one that leaves it unset gets the range, and an
# edited config stays edited (only the key is filled in).
R="$T/sub2"
mkdir -p "$R/etc/pelican"
printf '[security]\nuid_range = "400000:2000"\n' >"$R/etc/pelican/pelican.toml"
inst --prefix "$R" --no-systemd
RANGE=$(sub_range "$R/etc/subuid")
[[ -n "$RANGE" ]] || fail "sub2: no entry added to a fresh subuid"
grep -qx 'uid_range = "400000:2000"' "$R/etc/pelican/pelican.toml" || fail "sub2: overwrote a set uid_range"
grep -qxF "subuid_newfile 1" "$R/var/lib/pelican/.install-state" || fail "sub2: record does not say it created subuid"
printf "# mine\n[runtime]\nmax_instances = 100\n" >"$R/etc/pelican/pelican.toml"
inst --prefix "$R" --no-systemd
[[ "$("$R/usr/local/bin/pelican" config get security.uid_range --config "$R/etc/pelican/pelican.toml")" == "$RANGE" ]] || fail "sub2: unset uid_range not filled in: $(cat "$R/etc/pelican/pelican.toml")"
[[ "$("$R/usr/local/bin/pelican" config get runtime.max_instances --config "$R/etc/pelican/pelican.toml")" == 100 ]] || fail "sub2: config edit lost"
# Header comments, indentation and inline comments are kept.
C="$R/etc/pelican/pelican.toml"
printf '[security] # mine\n  uid_range = ""   # keep me\n' >"$C"
inst --prefix "$R" --no-systemd
[[ "$(cat "$C")" == "$(printf '[security] # mine\n  uid_range = "%s"   # keep me' "$RANGE")" ]] || fail "sub2: comment-preserving edit: $(cat "$C")"
# Layouts not trivially safe to edit (dotted or quoted keys, a second
# [security]) and an edit the config check rejects: untouched, the line to add
# is printed.
for body in 'security.uid_range = ""\n' '[security]\n"uid_range" = ""\n' '[security]\n[security]\n' '[security]\nx = """\n"""\n'; do
  printf "$body" >"$C"; cp "$C" "$T/conf.b"
  inst --prefix "$R" --no-systemd
  cmp -s "$T/conf.b" "$C" || fail "sub2: edited an unsafe layout: $(cat "$C")"
  grep -qF "add under [security]: uid_range = \"$RANGE\"" "$T/log" || fail "sub2: did not print the line to add for: $body"
done
printf '[runtime]\nmax_instances = 7\n' >"$C"; cp "$C" "$T/conf.b"
inst --prefix "$R" --no-systemd
cmp -s "$T/conf.b" "$C" || fail "sub2: wrote a config that fails the check"
grep -q 'does not pass the config check' "$T/log" || fail "sub2: no warning for a config that fails the check"
inst --prefix "$R" --uninstall --purge
[[ ! -e "$R/etc/subuid" && ! -e "$R/etc/subgid" ]] || fail "sub2: purge left the subuid/subgid files it created"
# A duplicate of the recorded line: --purge removes only the first, and a
# file it created stays while anything else is in it.
inst --prefix "$R" --no-systemd
RANGE=$(sub_range "$R/etc/subuid" | head -n 1)
echo "pelican:$RANGE" >>"$R/etc/subuid"
inst --prefix "$R" --uninstall --purge
[[ "$(cat "$R/etc/subuid")" == "pelican:$RANGE" && ! -e "$R/etc/subgid" ]] || fail "sub2: duplicate purge: $(cat "$R/etc/subuid" 2>&1)"
rm -rf "$R"

# jf2-quota: the uid_range line added to a config this script did not
# install is recorded, and --purge takes exactly it (and a [security] header
# it added with it) back out; the admin's config is byte-for-byte as before.
for body in '# mine\n[runtime]\nmax_instances = 100\n' '[security]\nnetwork = "deny"\n\n[runtime]\nmax_instances = 90\n'; do
  R="$T/sub3"
  mkdir -p "$R/etc/pelican"
  printf "$body" >"$R/etc/pelican/pelican.toml"; cp "$R/etc/pelican/pelican.toml" "$T/conf.orig"
  inst --prefix "$R" --no-systemd
  RANGE=$(sub_range "$R/etc/subuid")
  grep -qF "uid_range = \"$RANGE\"   # set by install.sh" "$R/etc/pelican/pelican.toml" || fail "sub3: range not added: $(cat "$R/etc/pelican/pelican.toml")"
  grep -qxF "config_range_added $RANGE" "$R/var/lib/pelican/.install-state" || fail "sub3: added line not recorded"
  inst --prefix "$R" --uninstall --purge
  grep -q "removed the uid_range line install.sh added" "$T/log" || fail "sub3: purge did not say it removed the line"
  cmp -s "$T/conf.orig" "$R/etc/pelican/pelican.toml" || fail "sub3: purge left the config changed: $(diff "$T/conf.orig" "$R/etc/pelican/pelican.toml")"
  rm -rf "$R"
done
# jf2-quota r1: the admin's own `uid_range = ""` filled in place is put
# back by --purge (comment and indentation too); a plain --uninstall keeps
# the record so a later --purge still can; a config without a final newline
# keeps it that way through install and purge.
for body in '[security]\n  uid_range = ""   # mine\nnetwork = "deny"\n' '[security]\nuid_range = ""' '# x\n[runtime]\nmax_instances = 100'; do
  R="$T/sub4"
  mkdir -p "$R/etc/pelican"
  printf "$body" >"$R/etc/pelican/pelican.toml"; cp "$R/etc/pelican/pelican.toml" "$T/conf.orig"
  inst --prefix "$R" --no-systemd
  RANGE=$(sub_range "$R/etc/subuid")
  [[ "$("$R/usr/local/bin/pelican" config get security.uid_range --config "$R/etc/pelican/pelican.toml")" == "$RANGE" ]] || fail "sub4: range not set: $(cat "$R/etc/pelican/pelican.toml")"
  grep -qxF "config_range_added $RANGE" "$R/var/lib/pelican/.install-state" || fail "sub4: change not recorded: $body"
  if [[ -n "$(tail -c 1 "$T/conf.orig")" ]]; then
    [[ -n "$(tail -c 1 "$R/etc/pelican/pelican.toml")" ]] || fail "sub4: install added a final newline: $body"
  fi
  inst --prefix "$R" --uninstall
  grep -qxF "config_range_added $RANGE" "$R/var/lib/pelican/.install-state" || fail "sub4: plain --uninstall dropped the range record: $(cat "$R/var/lib/pelican/.install-state")"
  inst --prefix "$R" --uninstall --purge
  cmp -s "$T/conf.orig" "$R/etc/pelican/pelican.toml" || fail "sub4: purge did not restore the config byte for byte ($body): $(diff <(od -c "$T/conf.orig") <(od -c "$R/etc/pelican/pelican.toml"))"
  rm -rf "$R"
done

# ---- 2. root, staged, with units and the AppArmor profile ----
# The prefix has a space, & and % in it: units and profile must still be valid.
R="$T/root 2&x%y"
inst --prefix "$R" --apparmor-userns
unit="$R/etc/systemd/system/pelican.service"
[[ -f "$unit" ]] || fail "root2: unit not installed"
grep -qxF "ExecStart=\"${R//%/%%}/usr/local/bin/pelican\" daemon --foreground" "$unit" || fail "root2: ExecStart not quoted/rewritten: $(grep ^ExecStart "$unit")"
grep -q '^Delegate=yes' "$unit" || fail "root2: no Delegate=yes"
! grep -q '^ConfigurationDirectory=' "$unit" || fail "root2: unit sets ConfigurationDirectory= (systemd would chown /etc/pelican)"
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
# Any mode inside 0755 is kept as is; anything wider is reset to 0755, group 0.
for m in 711:711 550:550 500:500 775:755 4755:755 757:755; do
  chmod "${m%%:*}" "$R/usr/local/bin/pelican"
  inst --prefix "$R" --no-systemd
  got="$(stat -c %a "$R/usr/local/bin/pelican")"
  [[ "$got" == "${m#*:}" ]] || fail "root2: reinstall over mode ${m%%:*} gave $got, want ${m#*:}"
done
[[ "$(stat -c %g "$R/usr/local/bin/pelican")" == 0 ]] || fail "root2: a reset mode kept a foreign group"
# Unchanged config goes with uninstall; data and the subuid/subgid entry (--purge) stay.
inst --prefix "$R" --uninstall
[[ "$(left "$R")" == "./etc ./etc/subgid ./etc/subuid ./usr ./usr/local ./usr/local/share ./usr/local/share/pelican ./usr/local/share/pelican/install.sh ./var ./var/lib ./var/lib/pelican ./var/lib/pelican/.install-state " ]] \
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
# The user's runtime dir: what the daemon (and the installer) resolve the run
# dir from, so it lands in the install record.
mkdir -m 0700 "$U/xrun"; chown 65534:65534 "$U/xrun"
asuser() {
  env -i HOME="$U" XDG_RUNTIME_DIR="$U/xrun" PATH=/usr/local/bin:/usr/bin:/bin "$@" \
    /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups sh "${UI:-$T/pkg/install.sh}" "${extra[@]}" >"$T/log" 2>&1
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
# The shipped install.sh looks tools up on a fixed PATH; a test-only copy
# looks on $PELICAN_TEST_PATH first, so the fake is found.
cp -a "$T/pkg" "$T/tpkg"
sed 's|^PATH=/usr/sbin:/usr/bin:/sbin:/bin$|PATH=${PELICAN_TEST_PATH:+$PELICAN_TEST_PATH:}/usr/sbin:/usr/bin:/sbin:/bin|' \
  "$T/pkg/install.sh" >"$T/tpkg/install.sh"
[[ "$(grep -c PELICAN_TEST_PATH "$T/tpkg/install.sh")" == 1 ]] || fail "test copy of install.sh: PATH line moved"
fpath="PELICAN_TEST_PATH=$T/fake"
extra=(--start)
UI="$T/tpkg/install.sh"
if asuser "$fpath" PELICAN_START_WAIT=0 PELICAN_START_SETTLE=0; then fail "user --start: dead unit reported as success"; fi
grep -q 'did not stay running' "$T/log" || fail "user --start: failure not reported: $(cat "$T/log")"
# The fake manager runs no daemon: skip the status check here (the
# systemd section checks it against a stand-in that answers).
asuser "$fpath" PELICAN_START_WAIT=0 PELICAN_START_SETTLE=0 PELICAN_START_HEALTH=0 FAKE_ACTIVE_RC=0 || fail "user --start: active unit reported as failure"
UI=
grep -q 'enabled and active' "$T/log" || fail "user --start: success not reported"
[[ -f "$U/.config/systemd/user/pelican.service" ]] || fail "user --start: unit not installed"

# --start with no user bus (and so no unit) is an error, not a silent skip.
extra=(--start); if asuser; then fail "user --start without a user bus exited 0"; fi
grep -q 'not started' "$T/log" || fail "user --start without a bus: not reported: $(cat "$T/log")"

# Root-only flag is refused.
extra=(--apparmor-userns); if asuser; then fail "user: --apparmor-userns accepted"; fi

# The kept copy lives in the data dir; uninstall runs from it, keeps it with
# the data, and --purge from it also cleans the daemon's run dir
# ($XDG_RUNTIME_DIR/pelican, as the daemon resolves it).
ucopy="$U/.local/share/pelican/install.sh"
[[ -f "$ucopy" && "$(stat -c %u "$ucopy")" == 65534 ]] || fail "user: no kept copy of install.sh at $ucopy"
grep -qxF "file $ucopy" "$U/.local/share/pelican/.install-state" || fail "user: kept copy not in the install record"
grep -qxF "rundir $U/xrun/pelican" "$U/.local/share/pelican/.install-state" || fail "user: run dir not recorded"
# A re-install that would resolve another run dir is refused, not guessed.
mkdir -m 0700 "$U/other"; chown 65534:65534 "$U/other"
extra=(--no-systemd); if asuser XDG_RUNTIME_DIR="$U/other"; then fail "user: re-install with another run dir accepted"; fi
grep -q 'this run resolves' "$T/log" || fail "user: run dir change not explained: $(cat "$T/log")"
plant_run "$U/xrun/pelican" "$U/.config/pelican" 65534
mkdir -m 0700 "$U/other/pelican"; echo 1 >"$U/other/pelican/pelican.pid"; chown -R 65534:65534 "$U/other"
extra=(--uninstall); UI="$ucopy"; asuser || fail "user: uninstall from the kept copy exited $?"
[[ ! -e "$U/.local/bin/pelican" && -f "$ucopy" ]] || fail "user: plain uninstall: wrong removals: $(left "$U")"
[[ -f "$U/xrun/pelican/pelican.pid" ]] || fail "user: plain uninstall touched the run dir"
grep -qxF "rundir $U/xrun/pelican" "$U/.local/share/pelican/.install-state" || fail "user: rewritten record dropped the run dir"
# --purge cleans the recorded run dir even when this caller's
# XDG_RUNTIME_DIR points elsewhere, and leaves that other dir alone.
extra=(--uninstall --purge); asuser XDG_RUNTIME_DIR="$U/other" || fail "user: uninstall exited $?"
UI=
[[ "$(left "$U")" == "./other ./other/pelican ./other/pelican/pelican.pid ./xrun " ]] || fail "user: purge left: $(left "$U")"
rm -rf "$U/other"

# XDG dirs are honoured.
extra=(--no-systemd); asuser XDG_CONFIG_HOME="$U/cfg" XDG_DATA_HOME="$U/dat" || fail "user xdg: install"
[[ -f "$U/cfg/pelican/pelican.toml" && -d "$U/dat/pelican" ]] || fail "user xdg: wrong dirs: $(left "$U")"
extra=(--uninstall --purge); asuser XDG_CONFIG_HOME="$U/cfg" XDG_DATA_HOME="$U/dat" || fail "user xdg: uninstall"
[[ "$(left "$U")" == "./xrun " ]] || fail "user xdg: purge left: $(left "$U")"
rmdir "$U/xrun"

# ---- 4. from a local build dir (packaging/ in the repo) with --binary ----
R="$T/root3"
sh "$repo/packaging/install.sh" --prefix "$R" --no-systemd --binary "$PELICAN" >"$T/log" 2>&1 || fail "local: install"
[[ -x "$R/usr/local/bin/pelican" ]] || fail "local: binary not installed"
sh "$repo/packaging/install.sh" --prefix "$R" --uninstall --purge >"$T/log" 2>&1 || fail "local: uninstall"
[[ -z "$(left "$R")" ]] || fail "local: purge left: $(left "$R")"

# ---- 5. --start against the real systemd, with a transient runtime unit ----
# A staged --start is documented as a no-op and exits 0.
R="$T/sdstaged"
inst --prefix "$R" --start
grep -q 'start ignored for a staged install' "$T/log" || fail "staged --start: not reported as ignored"
inst --prefix "$R" --uninstall --purge
if [[ -d /run/systemd/system ]] && systemctl show-environment >/dev/null 2>&1; then
  SDNAME="pelican-e2e-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  for p in "/run/systemd/system/$SDNAME.service" "/run/systemd/system/$SDNAME.service.d" "/etc/systemd/system/$SDNAME.service"; do
    [[ ! -e "$p" ]] || fail "unit name $SDNAME already taken ($p)"
  done
  SD_CREATED=1
  R="$T/sd"
  # Isolation from live state. The real daemon never runs here: --binary is
  # a stand-in script that only records each exec in $T/sd-ran (its pid and
  # argv) and then exits 3 or stays up, as $T/sd-mode says. A drop-in this
  # test owns strips the unit's shared state: no RuntimeDirectory=pelican,
  # or StateDirectory=pelican (systemd would create or chown /run and
  # /var/lib/pelican), no Group=pelican, and
  # PrivateTmp=no so the staged binary under /tmp is reachable at all.
  live_state() { local d; for d in /run/pelican /var/lib/pelican /etc/pelican; do
    if [[ -e "$d" ]]; then stat -c "%n %i %U:%G %a %Y" "$d"; else echo "$d absent"; fi; done; }
  live_before="$(live_state)"
  cat >"$T/sd-bin" <<EOF
#!/bin/sh
case "\$1" in version) echo "pelican 0.0.0-e2e"; exit 0 ;; config) exit 1 ;;
  status) cat "$T/sd-status" 2>/dev/null; exit "\$(cat "$T/sd-status-rc" 2>/dev/null || echo 0)" ;; esac
echo "\$\$ \$*" >>"$T/sd-ran"
[ "\$(cat "$T/sd-mode")" = stay ] && exec sleep 600
exit 3
EOF
  chmod 0755 "$T/sd-bin"
  mkdir "/run/systemd/system/$SDNAME.service.d"
  cat >"/run/systemd/system/$SDNAME.service.d/e2e-isolation.conf" <<EOF
[Service]
RuntimeDirectory=
StateDirectory=
Group=root
PrivateTmp=no
EOF
  sdinst() { sh "$T/pkg/install.sh" --prefix "$R" --binary "$T/sd-bin" --unit-name "$SDNAME" --runtime-unit "$@" >"$T/log" 2>&1; }
  waitfor() { local i; for i in $(seq 100); do if eval "$1"; then return 0; fi; sleep 0.2; done; return 1; }

  # A unit whose daemon exits: the installer polls, sees it, exits non-zero,
  # and the exec really happened (not a 203/EXEC or a group error).
  echo exit >"$T/sd-mode"
  if PELICAN_START_WAIT=12 sdinst --start; then
    fail "systemd --start: a unit that cannot run was reported as started: $(cat "$T/log")"
  fi
  grep -q "$SDNAME.service did not stay running" "$T/log" || fail "systemd --start: failure not explained: $(cat "$T/log")"
  [[ -f "/run/systemd/system/$SDNAME.service" ]] || fail "systemd --start: runtime unit not installed"
  grep -q " daemon --foreground$" "$T/sd-ran" 2>/dev/null \
    || fail "systemd --start: the unit's ExecStart never ran: $(systemctl status "$SDNAME.service" 2>&1 | tail -n 5)"
  # Its daemon resolved the live /run/pelican (recorded): --purge is refused
  # before anything changes, so the live run dir is never cleaned.
  grep -qxF 'rundir /run/pelican' "$R/var/lib/pelican/.install-state" || fail "systemd: runtime unit's run dir not recorded as /run/pelican"
  if sh "$T/pkg/install.sh" --prefix "$R" --unit-name "$SDNAME" --runtime-unit --uninstall --purge >"$T/log" 2>&1; then
    fail "systemd: staged --runtime-unit --purge exited 0"
  fi
  grep -q 'used the live run dir /run/pelican' "$T/log" || fail "systemd: shared run dir refusal not explained: $(cat "$T/log")"
  [[ -f "/run/systemd/system/$SDNAME.service" ]] || fail "systemd: refused purge still removed the unit"
  inst --prefix "$R" --unit-name "$SDNAME" --runtime-unit --uninstall
  rm -rf "$R"

  # A unit that stays up: --start succeeds; an upgrade try-restarts it (a new
  # exec, new pid); uninstall stops it and the process is gone.
  # jf2-quota: up is not healthy. A daemon that reports a degraded uid range,
  # or does not answer status, fails --start with the reason.
  : >"$T/sd-ran"; echo stay >"$T/sd-mode"
  # jf2-quota r1: decided by status --json `launch.ok`, not by the text.
  printf '{\n  "rung": "full",\n  "degraded": ["isolation: security.uid_range (100:5) contains the uid of account daemon; full launches are refused"],\n  "launch": {"ok": false, "reason": "uid range: security.uid_range (100:5) contains the uid of account daemon"}\n}\n' >"$T/sd-status"
  if PELICAN_START_SETTLE=1 sdinst --start; then fail "systemd --start: a degraded uid range was reported as done: $(cat "$T/log")"; fi
  grep -q "uid range is unusable" "$T/log" && grep -q "daemon degraded: isolation: security.uid_range" "$T/log" \
    || fail "systemd --start: degraded uid range not explained: $(cat "$T/log")"
  ! grep -q "^pelican-install: done" "$T/log" || fail "systemd --start: printed done although unhealthy"
  inst --prefix "$R" --unit-name "$SDNAME" --runtime-unit --uninstall
  rm -rf "$R"
  # Any refusal of full launches fails, whatever the wording (a failed launch probe).
  : >"$T/sd-ran"
  printf '{"rung":"full","degraded":[],"launch":{"ok":false,"reason":"full: startup launch probe failed: EPERM"}}\n' >"$T/sd-status"
  if PELICAN_START_SETTLE=1 sdinst --start; then fail "systemd --start: refused launches (probe) reported as done: $(cat "$T/log")"; fi
  grep -q "refuses every full-rung instance launch: full: startup launch probe failed" "$T/log" || fail "systemd --start: probe refusal not explained: $(cat "$T/log")"
  inst --prefix "$R" --unit-name "$SDNAME" --runtime-unit --uninstall
  rm -rf "$R"
  # PELICAN_START_WAIT bounds the whole wait (settle + health), not each part.
  # Install time itself varies, so compare WAIT=1 with WAIT=4: the extra
  # time must be about 3 s (bounded), not settle + health stacked.
  timed_start() { # $1 = PELICAN_START_WAIT; prints elapsed seconds
    : >"$T/sd-ran"; echo "no daemon at the socket" >"$T/sd-status"; echo 1 >"$T/sd-status-rc"
    local t0; t0=$(date +%s)
    PELICAN_START_WAIT=$1 PELICAN_START_SETTLE=1 sdinst --start >/dev/null 2>&1 || true
    echo $(($(date +%s) - t0))
    inst --prefix "$R" --unit-name "$SDNAME" --runtime-unit --uninstall >/dev/null 2>&1
    rm -rf "$R" "$T/sd-status-rc"
  }
  el1=$(timed_start 1); el4=$(timed_start 4)
  [[ $((el4 - el1)) -le 6 ]] || fail "systemd --start: PELICAN_START_WAIT=4 took ${el4}s vs ${el1}s for WAIT=1 (wait not bounded)"
  : >"$T/sd-ran"; echo "no daemon at the socket" >"$T/sd-status"; echo 1 >"$T/sd-status-rc"
  if PELICAN_START_WAIT=2 PELICAN_START_SETTLE=1 sdinst --start; then fail "systemd --start: a daemon not answering status was reported as done"; fi
  grep -q "does not answer \`pelican status\`" "$T/log" || fail "systemd --start: silent daemon not explained: $(cat "$T/log")"
  inst --prefix "$R" --unit-name "$SDNAME" --runtime-unit --uninstall
  rm -rf "$R" "$T/sd-status-rc"
  printf '{"rung":"full","degraded":[],"launch":{"ok":true}}\n' >"$T/sd-status"

  : >"$T/sd-ran"; echo stay >"$T/sd-mode"
  PELICAN_START_SETTLE=1 sdinst --start || fail "systemd --start: a running unit was reported as failed: $(cat "$T/log")"
  grep -q "$SDNAME.service is enabled and active" "$T/log" || fail "systemd --start: success not reported"
  grep -q "pelican status: daemon healthy" "$T/log" || fail "systemd --start: health not checked: $(cat "$T/log")"
  pid1="$(sed -n '1s/ .*//p' "$T/sd-ran")"
  [[ -n "$pid1" ]] && kill -0 "$pid1" 2>/dev/null || fail "systemd --start: daemon stand-in not running"
  echo "# upgraded" >>"$T/sd-bin"
  sdinst || fail "systemd upgrade: install failed: $(cat "$T/log")"
  grep -q "restarted $SDNAME.service if it was running" "$T/log" || fail "systemd upgrade: no try-restart: $(cat "$T/log")"
  waitfor '[[ "$(wc -l <"$T/sd-ran")" -ge 2 ]]' || fail "systemd upgrade: try-restart did not exec the new binary: $(cat "$T/sd-ran")"
  pid2="$(sed -n '2s/ .*//p' "$T/sd-ran")"
  [[ "$pid2" != "$pid1" ]] && ! kill -0 "$pid1" 2>/dev/null || fail "systemd upgrade: old process survived the restart"
  inst --prefix "$R" --unit-name "$SDNAME" --runtime-unit --uninstall
  rm -rf "$R"

  # Teardown: unit file, links and loaded unit gone; no process survived;
  # the live pelican dirs are exactly as before.
  waitfor '! kill -0 "$pid2" 2>/dev/null' || fail "systemd: uninstall left the daemon stand-in running (pid $pid2)"
  ! pgrep -f "$T/sd-bin" >/dev/null || fail "systemd: stand-in processes survived: $(pgrep -af "$T/sd-bin")"
  [[ ! -e "/run/systemd/system/$SDNAME.service" ]] || fail "systemd: uninstall left the runtime unit"
  rm -rf "/run/systemd/system/$SDNAME.service.d"
  systemctl daemon-reload
  [[ -z "$(find /run/systemd/system /etc/systemd/system -name "$SDNAME*" 2>/dev/null)" ]] \
    || fail "systemd: uninstall left links: $(find /run/systemd/system /etc/systemd/system -name "$SDNAME*")"
  [[ -z "$(systemctl list-units --all --no-legend "$SDNAME.service" 2>/dev/null)" ]] \
    || fail "systemd: unit still loaded: $(systemctl list-units --all --no-legend "$SDNAME.service")"
  [[ -z "$(left "$R")" ]] || fail "systemd: purge left: $(left "$R")"
  [[ "$(live_state)" == "$live_before" ]] || fail "systemd: live pelican dirs changed: before: $live_before after: $(live_state)"
  SD_CREATED=0
else
  echo "[untested] --start against real systemd: no usable system manager here"
fi

# ---- 6. a staged root install runs: doctor and the integrated daemon ----
# The installed binary with its staged config and data dir, a temp run dir
# and a test cgroup root this run creates. Never /sys/fs/cgroup/pelican or
# /etc/pelican: both must look exactly as before.
R="$T/live"
inst --prefix "$R" --no-systemd
IB="$R/usr/local/bin/pelican"
# The run dir the install recorded, so --purge meets the real daemon's lock.
RUN="$R/run/pelican"; mkdir -m 0755 "$R/run"; mkdir -m 0700 "$RUN"
grep -qxF "rundir $RUN" "$R/var/lib/pelican/.install-state" || fail "live: run dir not recorded"
CG="/sys/fs/cgroup/pelican-test-h2-c10-$$"
[[ ! -e "$CG" ]] || fail "live: test cgroup $CG already exists"
CG_CREATED=1   # absent now: whatever appears there is this run's
live_host() { local d; for d in /sys/fs/cgroup/pelican /etc/pelican /var/lib/pelican /run/pelican; do
  if [[ -e "$d" ]]; then stat -c "%n %i %U:%G %a %Y" "$d"; else echo "$d absent"; fi; done; }
host_before="$(live_host)"
denv=(env -u PELICAN_SOCKET -u PELICAN_CONFIG -u PELICAN_CGROUP_BASE
  PELICAN_CONFIG_DIR="$R/etc/pelican" PELICAN_DATA_DIR="$R/var/lib/pelican" PELICAN_RUN_DIR="$RUN")
"${denv[@]}" "$IB" doctor >"$T/log" 2>&1 || fail "live: installed pelican doctor failed"
grep -q '^isolation rung: ' "$T/log" || fail "live: doctor printed no isolation rung"
"$IB" daemon --help 2>&1 | grep -q -- '--cgroup-root' || fail "live: daemon has no --cgroup-root; refusing to run it as root"
"${denv[@]}" "$IB" daemon --foreground --config-dir "$R/etc/pelican" --data-dir "$R/var/lib/pelican" \
  --run-dir "$RUN" --cgroup-root "$CG" >"$T/daemon.log" 2>&1 </dev/null &
DPID=$!
up=0
for _ in $(seq 100); do
  if "${denv[@]}" timeout 10 "$IB" status >/dev/null 2>&1; then up=1; break; fi
  kill -0 "$DPID" 2>/dev/null || break
  sleep 0.1
done
[[ "$up" == 1 ]] || { cp "$T/daemon.log" "$T/log"; fail "live: installed daemon not answering status within 10s"; }
sleep 3
kill -0 "$DPID" 2>/dev/null || { cp "$T/daemon.log" "$T/log"; fail "live: installed daemon exited within 3s"; }
# The installed config's uid range is what the daemon uses (full rung);
# never the shared-sandbox-user WARNING.
LR=$(awk -F: '$1 == "pelican" { print $2 }' "$R/etc/subuid")
if grep -q 'own host uid/gid from' "$T/daemon.log"; then
  grep -q "own host uid/gid from security.uid_range: uids $LR\.\." "$T/daemon.log" || { cp "$T/daemon.log" "$T/log"; fail "live: daemon did not use the installed uid range $LR"; }
fi
! grep -q 'WARNING: no uid range' "$T/daemon.log" || { cp "$T/daemon.log" "$T/log"; fail "live: daemon fell back to the shared sandbox user despite the installed range"; }
"${denv[@]}" timeout 10 "$IB" status >"$T/log" 2>&1 || fail "live: status failed after 3s"
[[ -d "$CG" ]] || fail "live: daemon did not use the test cgroup root $CG"
# --purge takes the same lock file and inode as the running daemon: it is
# refused, nothing is removed, and the daemon keeps answering.
if sh "$R/usr/local/share/pelican/install.sh" --prefix "$R" --uninstall --purge >"$T/log" 2>&1; then fail "live: purge under a running daemon exited 0"; fi
grep -q 'a daemon still holds' "$T/log" || fail "live: running daemon's lock not seen: $(cat "$T/log")"
[[ -S "$RUN/pelican.sock" && -x "$IB" && -f "$R/var/lib/pelican/.install-state" ]] || fail "live: purge under a running daemon removed files: $(left "$R")"
"${denv[@]}" timeout 10 "$IB" status >"$T/log" 2>&1 || fail "live: daemon stopped answering after a refused purge"
kill -TERM "$DPID"
for _ in $(seq 100); do kill -0 "$DPID" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$DPID" 2>/dev/null; then cp "$T/daemon.log" "$T/log"; fail "live: daemon still running 10s after SIGTERM"; fi
wait "$DPID" 2>/dev/null || true
DPID=
# Only the daemon's own (empty) runtime/ cgroup may remain.
if [[ -d "$CG/runtime" && -z "$(cat "$CG/runtime/cgroup.procs" 2>/dev/null)" ]]; then rmdir "$CG/runtime"; fi
[[ -z "$(find "$CG" -mindepth 1 -type d 2>/dev/null)" ]] || fail "live: cgroups left: $(find "$CG" -mindepth 1 -type d)"
rmdir "$CG" && CG_CREATED=0 || fail "live: cannot remove test cgroup root $CG"
[[ "$(live_host)" == "$host_before" ]] || fail "live: host pelican paths changed: before: $host_before after: $(live_host)"
inst --prefix "$R" --uninstall --purge
[[ "$(left "$R")" == "./run " ]] || fail "live: purge left: $(left "$R")"
rmdir "$R/run"

# r107 races: the lock identity is checked again after flock, the recorded
# data-dir inode again right before the rm, and INT/TERM run the EXIT cleanup.
sh -n "$T/pkg/install.sh" || fail "install.sh does not parse"
[[ "$(grep -c 'changed while it was' "$T/pkg/install.sh")" -ge 2 ]] || fail "lock identity not re-checked after flock"
grep -q 'no longer the directory this script created' "$T/pkg/install.sh" || fail "data_created not re-verified before removal"
grep -qx "trap 'exit 130' INT" "$T/pkg/install.sh" && grep -qx "trap 'exit 143' TERM" "$T/pkg/install.sh" || fail "INT/TERM traps missing"

# Bad flag: usage error, nothing installed.
if sh "$T/pkg/install.sh" --prefix "$T/bad" --bogus >"$T/log" 2>&1; then fail "bad flag accepted"; fi
[[ ! -e "$T/bad" ]] || fail "bad flag still installed something"
[[ "$(host_subid)" == "$subid_before" ]] || fail "host /etc/subuid or /etc/subgid changed"
echo "c10 install: ok"
