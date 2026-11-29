#!/bin/sh
# Pelican Core installer. POSIX sh, idempotent. Run from an unpacked release
# tarball, or from packaging/ in a source tree after `zig build`.
#
#   sh install.sh [--start] [--no-systemd] [--prefix DIR] [--binary PATH]
#   sh install.sh --apparmor-userns          (root only, opt-in)
#   sh install.sh --uninstall [--purge]
#
# As root it installs a system service; as any other user it installs into
# your home directory. Run with --help for details.
set -eu

PROG=pelican-install
say() { printf '%s: %s\n' "$PROG" "$*"; }
warn() { printf '%s: warning: %s\n' "$PROG" "$*" >&2; }
die() { printf '%s: error: %s\n' "$PROG" "$*" >&2; exit 1; }

usage() {
	cat <<'EOF'
Usage: sh install.sh [options]

Installs Pelican Core. As root: a system service. As a normal user: into your
home directory with a systemd --user service (rootless).

Options:
  --start            enable and start the service after installing
  --no-systemd       do not install a systemd unit
  --prefix DIR       stage the install under DIR instead of / (root) or
                     $HOME (user); a staged install never runs systemctl,
                     groupadd or apparmor_parser
  --binary PATH      install this pelican binary (default: bin/pelican next to
                     this script, or ../zig-out/bin/pelican in a source tree)
  --apparmor-userns  root only, opt-in: install an AppArmor profile that lets
                     the pelican binary create user namespaces, so rootless
                     users get the full isolation rung (see the note it prints)
  --uninstall        remove only what <data dir>/.install-state records; keeps
                     data and a config you edited
  --purge            with --uninstall: also remove the data dir, config and
                     pelican group, if this script created them
  --force            with --uninstall and no install record: remove the
                     known files anyway (it lists them first without --force)
  -h, --help         show this help

Root:  /usr/local/bin/pelican, /etc/pelican/pelican.toml, /var/lib/pelican,
       /etc/systemd/system/pelican.service, group 'pelican'
User:  ~/.local/bin/pelican, $XDG_CONFIG_HOME/pelican/pelican.toml,
       $XDG_DATA_HOME/pelican, ~/.config/systemd/user/pelican.service
EOF
}

# ---- arguments ----
PREFIX= SRC_BIN= START=0 SYSTEMD=1 APPARMOR=0 UNINSTALL=0 PURGE=0 FORCE=0
while [ $# -gt 0 ]; do
	case "$1" in
	--prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; PREFIX=$2; shift ;;
	--prefix=*) PREFIX=${1#--prefix=} ;;
	--binary) [ $# -ge 2 ] || die "--binary needs a path"; SRC_BIN=$2; shift ;;
	--binary=*) SRC_BIN=${1#--binary=} ;;
	--start) START=1 ;;
	--no-systemd) SYSTEMD=0 ;;
	--apparmor-userns) APPARMOR=1 ;;
	--uninstall) UNINSTALL=1 ;;
	--purge) PURGE=1 ;;
	--force) FORCE=1 ;;
	-h | --help) usage; exit 0 ;;
	*) printf '%s: error: unknown option %s\n\n' "$PROG" "$1" >&2; usage >&2; exit 64 ;;
	esac
	shift
done
[ "$PURGE" = 0 ] || [ "$UNINSTALL" = 1 ] || { echo "$PROG: error: --purge needs --uninstall" >&2; exit 64; }

if [ "$(id -u)" = 0 ]; then MODE=root; else MODE=user; fi
if [ "$APPARMOR" = 1 ] && [ "$MODE" != root ]; then
	echo "$PROG: error: --apparmor-userns changes host security policy and needs root" >&2
	exit 64
fi

# Staged: files only, no changes to the running system.
STAGED=0
case "$PREFIX" in
"" | /) PREFIX= ;;
/*) STAGED=1; PREFIX=${PREFIX%/} ;;
*) PREFIX=$(pwd)/$PREFIX; STAGED=1 ;;
esac
case "$PREFIX" in
*/../* | */.. | */./* | */.) die "--prefix must not contain . or .. components: $PREFIX" ;;
esac
if [ "$STAGED" = 1 ] && [ -L "$PREFIX" ]; then die "refusing --prefix $PREFIX: it is a symbolic link"; fi

# ---- layout ----
if [ "$MODE" = root ]; then
	BINDIR=$PREFIX/usr/local/bin
	CONFDIR=$PREFIX/etc/pelican
	DATADIR=$PREFIX/var/lib/pelican
	UNITDIR=$PREFIX/etc/systemd/system
	UNIT_SRC=pelican.service
	AAFILE=$PREFIX/etc/apparmor.d/pelican
else
	[ -n "${HOME:-}" ] || die "HOME is not set"
	case "$HOME" in /*) ;; *) die "HOME must be an absolute path" ;; esac
	HOME=${HOME%/}
	if [ "$STAGED" = 1 ]; then
		base=$PREFIX cfg=$PREFIX/.config dat=$PREFIX/.local/share
	else
		base=$HOME cfg=${XDG_CONFIG_HOME:-$HOME/.config} dat=${XDG_DATA_HOME:-$HOME/.local/share}
	fi
	BINDIR=$base/.local/bin
	CONFDIR=$cfg/pelican
	DATADIR=$dat/pelican
	UNITDIR=$cfg/systemd/user
	UNIT_SRC=pelican-user.service
	AAFILE=
fi
BIN=$BINDIR/pelican
CONF=$CONFDIR/pelican.toml
UNIT=$UNITDIR/pelican.service
STATE=$DATADIR/.install-state

HERE=$(cd "$(dirname "$0")" && pwd)

# Symlink checks start below this directory: the prefix for a staged install,
# HOME for a user install, / for a root install.
if [ "$STAGED" = 1 ]; then ANCHOR=$PREFIX
elif [ "$MODE" = user ]; then ANCHOR=$HOME
else ANCHOR=/; fi
NL='
'
case "$BIN$CONF$UNIT$DATADIR" in *"$NL"*) die "install paths must not contain a newline" ;; esac

# ---- helpers ----
# no_links PATH: refuse if PATH or any directory above it, up to the anchor,
# is a symbolic link. Root writes through a planted link would land anywhere.
no_links() {
	p=$1
	while [ -n "$p" ]; do
		case "$p" in "$ANCHOR" | / | .) return 0 ;; esac
		[ -L "$p" ] && die "refusing to write through symbolic link $p"
		p=$(dirname "$p")
	done
}

NEWDIRS=
# mkd DIR: mkdir -p, remembering every directory this run created.
mkd() {
	no_links "$1"
	[ -d "$1" ] && return 0
	if [ "$STAGED" = 1 ]; then
		case "$1/" in "$PREFIX"/*) ;; *) die "the parent of --prefix $PREFIX does not exist" ;; esac
	fi
	mkd "$(dirname "$1")"
	mkdir -m 0755 "$1"
	if [ "$MODE" = root ]; then chown 0:0 "$1"; fi
	NEWDIRS="$NEWDIRS
$1"
}

# put SRC DEST MODE [GID]: install SRC (or stdin for -) as DEST, through a
# fresh mktemp file in DEST's directory, with an explicit mode (and owner
# root, group GID or 0, as root), then rename it into place.
TMPF=
trap 'if [ -n "$TMPF" ]; then rm -f "$TMPF"; fi' EXIT
put() {
	no_links "$2"
	TMPF=$(mktemp "$(dirname "$2")/.pelican.XXXXXX") || die "cannot create a temp file next to $2"
	if [ "$1" = - ]; then cat >"$TMPF"; else cat "$1" >"$TMPF"; fi
	if [ "$MODE" = root ]; then chown "0:${4:-0}" "$TMPF"; fi
	chmod "$3" "$TMPF"
	mv -f "$TMPF" "$2"
	TMPF=
}

sum() { cksum <"$1" | awk '{print $1 "-" $2}'; }

# ok_dir DIR: DIR is one of our directories or a parent of one, inside the
# expected root: the prefix (staged), below HOME or the XDG base dirs (user),
# or at least two levels deep (root: /usr/local, never /usr or /).
ok_dir() {
	known=0
	for k in "$BINDIR" "$CONFDIR" "$DATADIR" "$UNITDIR" ${AAFILE:+"$(dirname "$AAFILE")"}; do
		case "$k/" in "$1"/*) known=1 ;; esac
	done
	[ "$known" = 1 ] || return 1
	if [ "$STAGED" = 1 ]; then
		case "$1/" in "$PREFIX"/*) return 0 ;; esac
	elif [ "$MODE" = root ]; then
		case "$1" in /*/*) return 0 ;; esac
	else
		case "$1" in "$HOME"/* | "$cfg" | "$cfg"/* | "$dat" | "$dat"/*) return 0 ;; esac
	fi
	return 1
}

# state_check: the record decides what --uninstall deletes, so trust it only
# if it is a regular file owned by us, not group/other-writable, and every
# path in it is one this script could have created.
STATE_OK=0
state_check() {
	[ "$STATE_OK" = 1 ] && return 0
	no_links "$STATE"
	[ -f "$STATE" ] || return 0
	[ "$(stat -c %u "$STATE")" = "$(id -u)" ] || die "refusing install record $STATE: not owned by uid $(id -u)"
	case "$(stat -c %A "$STATE")" in
	?????w???? | ????????w?) die "refusing install record $STATE: group or other writable" ;;
	esac
	while IFS= read -r line; do
		key=${line%% *} val=${line#* }
		case "$key" in
		"" | "#"*) continue ;;
		file | dir) ;;
		config_sum | group_created | version) continue ;;
		*) die "refusing install record $STATE: unknown line: $line" ;;
		esac
		case "$val" in
		/*) ;;
		*) die "refusing install record $STATE: not an absolute path: $val" ;;
		esac
		case "$val/" in
		*/../* | */./* | *//*) die "refusing install record $STATE: . or .. in $val" ;;
		esac
		if [ "$key" = file ]; then
			case "$val" in
			"$BIN" | "$CONF" | "$UNIT") ;;
			*) [ -n "$AAFILE" ] && [ "$val" = "$AAFILE" ] ||
				die "refusing install record $STATE: unexpected file $val" ;;
			esac
		else
			ok_dir "$val" || die "refusing install record $STATE: unexpected directory $val"
		fi
	done <"$STATE"
	STATE_OK=1
}

state_get() { # state_get KEY -> values, one per line
	state_check
	[ -f "$STATE" ] || return 0
	awk -v k="$1" '$1 == k { sub(/^[^ ]+ /, ""); print }' "$STATE"
}

have_systemd_system() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }
have_user_bus() { command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; }

foreground_hint() {
	say "start the daemon by hand with:"
	say "    $BIN daemon --foreground"
}

apparmor_note() {
	cat <<EOF
$PROG: AppArmor profile installed: $AAFILE
$PROG:   It allows $BIN to create user namespaces with full capabilities
$PROG:   inside them, which Ubuntu otherwise blocks for unprivileged users
$PROG:   (kernel.apparmor_restrict_unprivileged_userns=1). Rootless users then
$PROG:   reach the 'full' isolation rung: private rootfs, overlay, pivot_root.
$PROG: Security tradeoff:
$PROG:   Any local user who can run $BIN, and every process an instance
$PROG:   starts, can reach kernel code that user namespaces expose. Kernel bugs
$PROG:   in that code have led to local privilege escalation. Install this only
$PROG:   if you trust the users of this machine or need rootless 'full'
$PROG:   isolation; a root daemon does not need it. To limit who can use it:
$PROG:     chgrp pelican $BIN && chmod 0750 $BIN
$PROG:   Remove it with: sh install.sh --uninstall (or delete the file and run
$PROG:   apparmor_parser -R).
$PROG: Only $BIN is covered. A rootless install's own copy in
$PROG:   ~/.local/bin gets no exception; rootless users must run $BIN.
EOF
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/pelican-install.XXXXXX") || die "cannot create a temp dir"
trap 'if [ -n "$TMPF" ]; then rm -f "$TMPF"; fi; rm -rf "$WORK"' EXIT
UNIT_TMP=$WORK/unit

# ---- uninstall ----
RC=0
# rm_recorded FILE: remove a file the state says we installed, unless it has
# since become something else.
rm_recorded() {
	if [ -L "$1" ]; then
		warn "not removing $1: it is now a symbolic link"
	elif [ -f "$1" ]; then
		rm -f "$1"
		say "removed $1"
	elif [ -e "$1" ]; then
		warn "not removing $1: it is not a regular file"
	fi
}

# purge_data: rm -rf the data dir only if it is exactly the expected path,
# a real directory on the same filesystem as its parent, and not /.
purge_data() {
	[ -e "$DATADIR" ] || [ -L "$DATADIR" ] || return 0
	[ ! -L "$DATADIR" ] || die "refusing to purge $DATADIR: it is a symbolic link"
	[ -d "$DATADIR" ] || die "refusing to purge $DATADIR: not a directory"
	parent=$(dirname "$DATADIR")
	real=$(realpath "$DATADIR") || die "cannot resolve $DATADIR"
	want=$(realpath "$parent")/pelican || die "cannot resolve $parent"
	[ "$real" = "$want" ] && [ "$real" != / ] && [ "${real##*/}" = pelican ] ||
		die "refusing to purge $DATADIR: resolves to $real, expected $want"
	[ "$(stat -c %d "$real")" = "$(stat -c %d "$parent")" ] ||
		die "refusing to purge $DATADIR: it is a mount point (other filesystem than $parent)"
	if rm --help 2>&1 | grep -q one-file-system; then
		rm -rf --one-file-system "$real"
	else
		rm -rf "$real"
	fi
	say "removed $DATADIR"
}

if [ "$UNINSTALL" = 1 ]; then
	[ "$STAGED" = 1 ] && say "staged uninstall under $PREFIX"
	state_check
	if [ -f "$STATE" ]; then
		# Read the state first: --purge deletes it with the data dir.
		files=$(state_get file)
		dirs=$(state_get dir)
		config_sum=$(state_get config_sum)
		group_created=$(state_get group_created)
	else
		# No record: remove only the known files, and only when told to.
		files= dirs= config_sum= group_created=
		for f in "$BIN" "$UNIT" ${AAFILE:+"$AAFILE"}; do
			if [ -e "$f" ] || [ -L "$f" ]; then files="$files$f$NL"; fi
		done
		[ "$PURGE" = 1 ] && [ -d "$DATADIR" ] && dirs=$DATADIR
		if [ "$FORCE" = 0 ]; then
			say "no install record at $STATE; would remove:"
			printf '%s\n%s\n' "$files" "$dirs" | awk 'NF { print "    " $0 }'
			die "re-run with --force to remove these"
		fi
		warn "no install record; --force: removing the files listed above"
	fi
	recorded() { printf '%s\n' "$files" | grep -qxF "$1"; }

	if [ "$STAGED" = 0 ] && recorded "$UNIT" && [ -f "$UNIT" ]; then
		if [ "$MODE" = root ] && have_systemd_system; then
			systemctl disable --now pelican.service >/dev/null 2>&1 || warn "could not stop pelican.service"
		elif [ "$MODE" = user ] && have_user_bus; then
			systemctl --user disable --now pelican.service >/dev/null 2>&1 || warn "could not stop the pelican user unit"
		fi
	fi
	if [ -n "$AAFILE" ] && recorded "$AAFILE" && [ -f "$AAFILE" ] && [ ! -L "$AAFILE" ]; then
		if [ "$STAGED" = 0 ] && command -v apparmor_parser >/dev/null 2>&1; then
			# Unload only a loaded profile, and report a failed unload.
			if grep -q '^pelican (' /sys/kernel/security/apparmor/profiles 2>/dev/null; then
				apparmor_parser -R "$AAFILE" ||
					{ warn "could not unload AppArmor profile pelican; it stays active until reboot (apparmor_parser -R $AAFILE)"; RC=1; }
			fi
		fi
	fi
	for f in "$BIN" "$UNIT" ${AAFILE:+"$AAFILE"}; do
		if recorded "$f"; then rm_recorded "$f"; fi
	done
	if [ "$STAGED" = 0 ] && [ "$MODE" = root ] && have_systemd_system; then
		systemctl daemon-reload >/dev/null 2>&1 || true
	elif [ "$STAGED" = 0 ] && [ "$MODE" = user ] && have_user_bus; then
		systemctl --user daemon-reload >/dev/null 2>&1 || true
	fi
	conf_kept=0
	if recorded "$CONF" && { [ -e "$CONF" ] || [ -L "$CONF" ]; }; then
		if [ ! -L "$CONF" ] && { [ "$PURGE" = 1 ] || [ "$config_sum" = "$(sum "$CONF")" ]; }; then
			rm_recorded "$CONF"
		else
			conf_kept=1
			say "kept $CONF (changed since install; --purge removes it)"
		fi
	elif [ -e "$CONF" ]; then
		say "kept $CONF (not installed by this script)"
	fi
	if [ "$PURGE" = 1 ]; then
		if printf '%s\n' "$dirs" | grep -qxF "$DATADIR"; then
			purge_data
		elif [ -d "$DATADIR" ]; then
			say "kept $DATADIR (not created by this script)"
		fi
	elif [ -d "$DATADIR" ] && [ -f "$STATE" ]; then
		# Rewrite the record to what is left, so a later uninstall never
		# removes files someone else put at the same paths.
		{
			printf '# pelican install state; read by install.sh --uninstall\n'
			printf '%s\n' "$dirs" | while IFS= read -r d; do
				if [ -n "$d" ] && [ -d "$d" ]; then printf 'dir %s\n' "$d"; fi
			done
			if [ "$conf_kept" = 1 ]; then printf 'file %s\nconfig_sum %s\n' "$CONF" "$config_sum"; fi
			if [ "$group_created" = 1 ]; then printf 'group_created 1\n'; fi
		} >"$WORK/state"
		put "$WORK/state" "$STATE" 0644
		say "kept data in $DATADIR (--purge removes it)"
	fi
	# Remove only directories this script recorded creating, deepest first,
	# and only if empty.
	printf '%s\n' "$dirs" | awk 'NF { print length($0) " " $0 }' | sort -rn | cut -d' ' -f2- |
		while IFS= read -r d; do
			if [ -d "$d" ] && [ ! -L "$d" ]; then rmdir "$d" 2>/dev/null || true; fi
		done
	if [ "$PURGE" = 1 ] && [ "$STAGED" = 0 ] && [ "$MODE" = root ] && [ "$group_created" = 1 ]; then
		if command -v groupdel >/dev/null 2>&1; then groupdel pelican || true; else delgroup pelican || true; fi
		say "removed group pelican"
	fi
	if [ "$RC" = 0 ]; then say "uninstalled"; else warn "uninstalled, with the errors above"; fi
	exit "$RC"
fi

# ---- install ----
if [ -z "$SRC_BIN" ]; then
	for c in "$HERE/bin/pelican" "$HERE/../zig-out/bin/pelican"; do
		if [ -f "$c" ]; then SRC_BIN=$c; break; fi
	done
	[ -n "$SRC_BIN" ] || die "no pelican binary next to this script; pass --binary PATH (or run 'zig build')"
fi
[ -f "$SRC_BIN" ] || die "no binary at $SRC_BIN"
"$SRC_BIN" version >/dev/null 2>&1 ||
	die "$SRC_BIN does not run on this machine (wrong architecture? $(uname -m) here)"
for f in pelican.toml "$UNIT_SRC"; do
	[ -f "$HERE/$f" ] || die "missing $HERE/$f; run install.sh from the release tree or packaging/"
done

VERSION=$("$SRC_BIN" version | head -n 1)
if [ "$STAGED" = 1 ]; then
	say "staged $MODE install of $VERSION under $PREFIX (no systemctl, groupadd or AppArmor load)"
else
	say "$MODE install of $VERSION"
fi

state_check
OLD_DIRS=$(state_get dir)
OLD_FILES=$(state_get file)
NEWFILES=
CONFIG_SUM=$(state_get config_sum)
GROUP_CREATED=$(state_get group_created)

mkd "$BINDIR"
# An upgrade keeps a restricted mode and group on the binary (the AppArmor
# note suggests chgrp pelican + chmod 0750), so reinstalling never widens who
# may use the user-namespace exception.
BIN_MODE=0755 BIN_GID=0
if [ "$MODE" = root ] && [ -f "$BIN" ] && [ ! -L "$BIN" ]; then
	case "$(stat -c %a "$BIN")" in
	750 | 710 | 700) BIN_MODE=0$(stat -c %a "$BIN") BIN_GID=$(stat -c %g "$BIN")
		say "keeping restricted mode $BIN_MODE and group $BIN_GID on $BIN" ;;
	esac
fi
put "$SRC_BIN" "$BIN" "$BIN_MODE" "$BIN_GID"
NEWFILES="$NEWFILES$BIN$NL"
say "installed $BIN"

mkd "$CONFDIR"
if [ -L "$CONF" ]; then
	say "kept existing $CONF (a symbolic link; not followed or replaced)"
elif [ -e "$CONF" ]; then
	if cmp -s "$HERE/pelican.toml" "$CONF"; then
		say "config $CONF is current"
	else
		say "kept existing $CONF (new defaults: $HERE/pelican.toml)"
	fi
else
	put "$HERE/pelican.toml" "$CONF" 0644
	NEWFILES="$NEWFILES$CONF$NL"
	CONFIG_SUM=$(sum "$CONF")
	say "installed $CONF"
fi

mkd "$DATADIR"
if [ "$MODE" = root ]; then
	chmod 0750 "$DATADIR"
	if [ "$STAGED" = 0 ]; then
		if ! getent group pelican >/dev/null 2>&1; then
			if command -v groupadd >/dev/null 2>&1; then
				groupadd --system pelican
			else
				addgroup -S pelican
			fi
			GROUP_CREATED=1
			say "created group pelican (members may use the daemon socket)"
		fi
		chgrp pelican "$DATADIR"
	fi
else
	chmod 0700 "$DATADIR"
fi
say "data in $DATADIR"

# systemd unit
UNIT_INSTALLED=0
if [ "$SYSTEMD" = 1 ]; then
	if [ "$STAGED" = 1 ] || { [ "$MODE" = root ] && have_systemd_system; } || { [ "$MODE" = user ] && have_user_bus; }; then
		# systemd rejects these in an executable name, even quoted.
		case "$BIN" in *[\"\'\\]*) die "cannot write a systemd unit for $BIN: systemd allows no quotes or backslashes in an ExecStart path (use --no-systemd or another --prefix)" ;; esac
		mkd "$UNITDIR"
		# Quote ExecStart per systemd.service(5): "..." around the path, % as %%.
		# awk takes the path from the environment, so & # and spaces need no
		# sed escaping.
		EXEC=$(printf '%s' "$BIN" | sed 's/%/%%/g') awk '
			/^ExecStart=/ { print "ExecStart=\"" ENVIRON["EXEC"] "\" daemon --foreground"; next }
			{ print }' "$HERE/$UNIT_SRC" >"$UNIT_TMP"
		grep -q '^ExecStart="' "$UNIT_TMP" || die "$HERE/$UNIT_SRC has no ExecStart line"
		put "$UNIT_TMP" "$UNIT" 0644
		NEWFILES="$NEWFILES$UNIT$NL"
		UNIT_INSTALLED=1
		say "installed $UNIT"
	elif [ "$MODE" = user ]; then
		say "no systemd user session (no user bus); not installing a user unit"
	else
		say "systemd is not running; not installing a unit"
	fi
fi

# AppArmor (root, opt-in)
if [ "$APPARMOR" = 1 ]; then
	mkd "$(dirname "$AAFILE")"
	# Quoted attachment path; AppArmor glob characters escaped so a path with
	# spaces, braces or * matches only itself.
	# AppArmor attaches by the resolved path of the executable.
	REAL_BIN=$(realpath "$BIN" 2>/dev/null || readlink -f "$BIN" 2>/dev/null || printf '%s' "$BIN")
	AA_BIN=$(printf '%s' "$REAL_BIN" | sed 's/[][\\"*?{}^]/\\&/g')
	NEWFILES="$NEWFILES$AAFILE$NL"
	put - "$AAFILE" 0644 <<EOF
# Installed by pelican install.sh --apparmor-userns. Lets the pelican binary
# create user namespaces under kernel.apparmor_restrict_unprivileged_userns=1.
abi <abi/4.0>,
include <tunables/global>

profile pelican "$AA_BIN" flags=(unconfined) {
  userns,

  include if exists <local/pelican>
}
EOF
	if [ "$STAGED" = 0 ]; then
		if command -v apparmor_parser >/dev/null 2>&1; then
			apparmor_parser -r "$AAFILE" || die "apparmor_parser could not load $AAFILE"
		else
			warn "apparmor_parser not found; profile written but not loaded"
		fi
	fi
	apparmor_note
fi

# Record what we did, for --uninstall.
state_body() {
	printf '# pelican install state; read by install.sh --uninstall\n'
	printf '%s\n%s\n' "$OLD_DIRS" "$NEWDIRS" | awk 'NF && !seen[$0]++ { print "dir " $0 }'
	# Files from earlier runs stay recorded while they still exist.
	printf '%s\n' "$OLD_FILES" | while IFS= read -r f; do
		if [ -n "$f" ] && { [ -e "$f" ] || [ -L "$f" ]; }; then printf '%s\n' "$f"; fi
	done >"$WORK/oldfiles"
	printf '%s' "$NEWFILES" | cat "$WORK/oldfiles" - | awk 'NF && !seen[$0]++ { print "file " $0 }'
	[ -n "$CONFIG_SUM" ] && printf 'config_sum %s\n' "$CONFIG_SUM"
	[ "$GROUP_CREATED" = 1 ] && printf 'group_created 1\n'
	printf 'version %s\n' "$VERSION"
}
state_body >"$WORK/state"
put "$WORK/state" "$STATE" 0644

# start_unit [--user]: enable --now, wait, then check the unit is still
# active. The daemon is Type=simple until it sends READY=1, so systemd calls
# it started as soon as it forks; only a later is-active shows a crash.
START_RC=0
start_unit() {
	if ! systemctl ${1:+"$1"} enable --now pelican.service; then
		warn "systemctl ${1:+$1 }enable --now pelican.service failed"
		START_RC=1
		return 0
	fi
	sleep "${PELICAN_START_WAIT:-3}"
	if systemctl ${1:+"$1"} is-active --quiet pelican.service; then
		say "pelican.service is enabled and active"
	else
		warn "pelican.service did not stay running; see: systemctl ${1:+$1 }status pelican.service"
		warn "and: journalctl ${1:+$1 }-u pelican.service -n 50"
		START_RC=1
	fi
}

# Start, or say how.
if [ "$STAGED" = 1 ]; then
	[ "$START" = 1 ] && say "--start ignored for a staged install"
elif [ "$UNIT_INSTALLED" = 1 ] && [ "$MODE" = root ]; then
	systemctl daemon-reload
	if [ "$START" = 1 ]; then
		start_unit
	else
		say "start it with: systemctl enable --now pelican"
	fi
elif [ "$UNIT_INSTALLED" = 1 ]; then
	systemctl --user daemon-reload
	if [ "$START" = 1 ]; then
		start_unit --user
	else
		say "start it with: systemctl --user enable --now pelican"
	fi
	if command -v loginctl >/dev/null 2>&1 &&
		! loginctl show-user "$(id -un)" -p Linger 2>/dev/null | grep -q 'Linger=yes'; then
		say "to keep it running after you log out, an admin runs once:"
		say "    sudo loginctl enable-linger $(id -un)"
	fi
else
	[ "$START" = 1 ] && warn "--start needs systemd; not started"
	foreground_hint
fi

if [ "$MODE" = user ]; then
	case ":${PATH:-}:" in
	*":$BINDIR:"*) ;;
	*) say "note: $BINDIR is not on your PATH; add it to use 'pelican' directly" ;;
	esac
	if [ "$APPARMOR" = 0 ] && [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null)" = 1 ]; then
		say "note: this host restricts unprivileged user namespaces; rootless"
		say "      instances get the 'light' isolation rung (see 'pelican doctor')"
	fi
elif [ "$APPARMOR" = 0 ] && [ "$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null)" = 1 ]; then
	say "note: the root daemon gets the 'full' isolation rung. Rootless users on this"
	say "      host get 'light' unless you re-run with --apparmor-userns (read its note)"
fi
[ "$START_RC" = 0 ] && say "done. Check the host with: $BIN doctor"
if [ "$START_RC" != 0 ]; then
	warn "installed, but the service is not running (see above)"
	exit 1
fi
