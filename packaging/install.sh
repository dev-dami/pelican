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
# Trusted tool lookup: every command below (id, getent, useradd, systemctl,
# apparmor_parser, ...) is found here, never through the caller's PATH, which
# sudo -E or su may carry over from an unprivileged account. The caller's PATH
# is kept only to say whether the user bin dir is on it.
CALLER_PATH=${PATH:-}
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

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
  --unit-name NAME   install the unit as NAME.service (default: pelican);
                     letters, digits, '-' and '_' only
  --runtime-unit     root only: put the unit in /run/systemd/system (gone at
                     reboot) and enable it with --runtime. Works with --prefix:
                     the files stay staged, but systemctl runs for this unit,
                     so you can try a staged tree under systemd
  --apparmor-userns  root only, opt-in: install an AppArmor profile that lets
                     the pelican binary create user namespaces, so rootless
                     users get the full isolation rung (see the note it prints)
  --uninstall        remove only what <data dir>/.install-state records; keeps
                     data and a config you edited
  --purge            with --uninstall: also remove the config and pelican
                     group, if this script created them; the data dir, only
                     if the record shows this script created that very
                     directory (else it is kept); the kept copy of this
                     script; and what the daemon leaves in its run dir
                     (pelican.lock, .pid, .sock, notices.json, payloads/). It holds the
                     daemon's lock while it removes, and stops before
                     removing anything if a daemon holds it. (The
                     pelican-sandbox user goes with any --uninstall, again
                     only if this script created it. The pelican entry in
                     /etc/subuid and /etc/subgid goes with --purge, only if
                     this script added it.)
  --purge-data       --purge, and remove the data dir even if this script did
                     not create it (all instances, images and checkpoints)
  --force            with --uninstall and no install record: remove the
                     known files anyway (it lists them first without --force)
  -h, --help         show this help

Root:  /usr/local/bin/pelican, /etc/pelican/pelican.toml, /var/lib/pelican,
       /etc/systemd/system/pelican.service, group 'pelican',
       user 'pelican-sandbox' (system, nologin, no home),
       'pelican:<start>:65536' in /etc/subuid and /etc/subgid (one host id per
       instance; a free range; only if there is no pelican entry yet),
       /usr/local/share/pelican/install.sh (this script, for --uninstall)
User:  ~/.local/bin/pelican, $XDG_CONFIG_HOME/pelican/pelican.toml,
       $XDG_DATA_HOME/pelican, ~/.config/systemd/user/pelican.service,
       $XDG_DATA_HOME/pelican/install.sh (this script, for --uninstall)

Uninstall later from the kept copy:
  sudo sh /usr/local/share/pelican/install.sh --uninstall [--purge | --purge-data]
  sh "${XDG_DATA_HOME:-$HOME/.local/share}/pelican/install.sh" --uninstall [--purge]
EOF
}

# ---- arguments ----
PREFIX= SRC_BIN= START=0 SYSTEMD=1 APPARMOR=0 UNINSTALL=0 PURGE=0 PURGE_DATA=0 FORCE=0
UNIT_NAME=pelican RUNTIME_UNIT=0
while [ $# -gt 0 ]; do
	case "$1" in
	--prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; PREFIX=$2; shift ;;
	--prefix=*) PREFIX=${1#--prefix=} ;;
	--binary) [ $# -ge 2 ] || die "--binary needs a path"; SRC_BIN=$2; shift ;;
	--binary=*) SRC_BIN=${1#--binary=} ;;
	--start) START=1 ;;
	--unit-name) [ $# -ge 2 ] || die "--unit-name needs a name"; UNIT_NAME=$2; shift ;;
	--unit-name=*) UNIT_NAME=${1#--unit-name=} ;;
	--runtime-unit) RUNTIME_UNIT=1 ;;
	--no-systemd) SYSTEMD=0 ;;
	--apparmor-userns) APPARMOR=1 ;;
	--uninstall) UNINSTALL=1 ;;
	--purge) PURGE=1 ;;
	--purge-data) PURGE=1 PURGE_DATA=1 ;;
	--force) FORCE=1 ;;
	-h | --help) usage; exit 0 ;;
	*) printf '%s: error: unknown option %s\n\n' "$PROG" "$1" >&2; usage >&2; exit 64 ;;
	esac
	shift
done
[ "$PURGE" = 0 ] || [ "$UNINSTALL" = 1 ] || { echo "$PROG: error: --purge and --purge-data need --uninstall" >&2; exit 64; }

if [ "$(id -u)" = 0 ]; then MODE=root; else MODE=user; fi
if [ "$APPARMOR" = 1 ] && [ "$MODE" != root ]; then
	echo "$PROG: error: --apparmor-userns changes host security policy and needs root" >&2
	exit 64
fi
if [ "$RUNTIME_UNIT" = 1 ] && [ "$MODE" != root ]; then
	echo "$PROG: error: --runtime-unit needs root" >&2
	exit 64
fi
case "$UNIT_NAME" in
"" | *[!A-Za-z0-9_-]* | -*) echo "$PROG: error: bad --unit-name '$UNIT_NAME': use letters, digits, - and _" >&2; exit 64 ;;
esac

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
# LIVE: this run may call systemctl. A staged install never does, except for
# the one --runtime-unit it was asked to put under /run/systemd/system.
LIVE=1
if [ "$STAGED" = 1 ] && [ "$RUNTIME_UNIT" = 0 ]; then LIVE=0; fi
# ACCOUNTS: this run may add or remove the pelican group and the sandbox user.
# Only a real (unstaged) root install does; no environment variable changes
# that.
ACCOUNTS=0
if [ "$MODE" = root ] && [ "$STAGED" = 0 ]; then ACCOUNTS=1; fi
# Unprivileged account instances drop to; no login, no home.
SANDBOX_USER=pelican-sandbox

# ---- layout ----
if [ "$MODE" = root ]; then
	BINDIR=$PREFIX/usr/local/bin
	CONFDIR=$PREFIX/etc/pelican
	DATADIR=$PREFIX/var/lib/pelican
	UNITDIR=$PREFIX/etc/systemd/system
	if [ "$RUNTIME_UNIT" = 1 ]; then UNITDIR=/run/systemd/system; fi
	UNIT_SRC=pelican.service
	AAFILE=$PREFIX/etc/apparmor.d/pelican
	SHAREDIR=$PREFIX/usr/local/share/pelican
	# The daemon's run dir. A --runtime-unit runs the staged binary under
	# systemd with no PELICAN_RUN_DIR, so it uses the live /run/pelican.
	if [ "$STAGED" = 1 ] && [ "$RUNTIME_UNIT" = 0 ]; then RUNDIR=$PREFIX/run/pelican; else RUNDIR=/run/pelican; fi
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
	SHAREDIR=$DATADIR
	# The daemon's run dir (src/platform/paths.zig): $XDG_RUNTIME_DIR/pelican
	# when that is a directory we own, else /tmp/pelican-<uid>.
	if [ "$STAGED" = 1 ]; then
		RUNDIR=$PREFIX/run/pelican
	elif [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -d "$XDG_RUNTIME_DIR" ] && [ "$(stat -c %u "$XDG_RUNTIME_DIR")" = "$(id -u)" ]; then
		RUNDIR=${XDG_RUNTIME_DIR%/}/pelican
	else
		RUNDIR=/tmp/pelican-$(id -u)
	fi
fi
BIN=$BINDIR/pelican
CONF=$CONFDIR/pelican.toml
UNIT=$UNITDIR/$UNIT_NAME.service
SVC=$UNIT_NAME.service
STATE=$DATADIR/.install-state
# A copy of this script, kept so --uninstall works without the release tree.
SELF=$SHAREDIR/install.sh

HERE=$(cd "$(dirname "$0")" && pwd)

NL='
'
for p in "$BIN" "$CONF" "$UNIT" "$DATADIR" "$SELF" "$RUNDIR"; do
	case "$p" in *"$NL"*) die "install paths must not contain a newline" ;; esac
	case "$p" in /*) ;; *) die "install path is not absolute: $p (check HOME and XDG_*_HOME)" ;; esac
	case "$p/" in */../* | */./* | *//*) die "install path has . or .. or // in it: $p" ;; esac
done

# ---- helpers ----
# Trusted path chain (the sudo/sshd secure-path rule). A POSIX shell cannot
# open a directory and work relative to it, so a check-then-write is only safe
# if nobody else can change the path between the two. That holds when every
# existing directory from / down is a real directory (not a symlink), owned by
# root (or, for a user install, by you), and not group- or other-writable
# unless it is sticky and root-owned like /tmp. trusted_chain runs before every
# mkdir, mv, chown, chmod and rm below.
MYUID=$(id -u)
trusted_dir() {
	_td=$1
	[ ! -L "$_td" ] || die "refusing $_td: it is a symbolic link; every directory above an install path must be a real directory"
	[ -d "$_td" ] || die "refusing $_td: not a directory"
	_tdst=$(stat -c '%u %a' "$_td") || die "cannot stat $_td"
	_tdu=${_tdst% *} _tdm=${_tdst#* }
	if [ "$_tdu" != 0 ] && { [ "$MODE" != user ] || [ "$_tdu" != "$MYUID" ]; }; then
		if [ "$MODE" = user ]; then _tdw="root or uid $MYUID"; else _tdw=root; fi
		die "refusing $_td: owned by uid $_tdu, not $_tdw; another user could swap paths under the installer"
	fi
	if [ $((0$_tdm & 022)) != 0 ] && { [ $((0$_tdm & 01000)) = 0 ] || [ "$_tdu" != 0 ]; }; then
		die "refusing $_td: group- or other-writable (mode $_tdm) and not a root-owned sticky dir; another user could swap paths under the installer"
	fi
}
# trusted_chain PATH: check every existing directory from / down to PATH,
# PATH included (so pass a directory, or the parent of a file).
trusted_chain() {
	case "$1" in /*) ;; *) die "internal error: trusted_chain needs an absolute path, got $1" ;; esac
	_tcrest=${1#/} _tccur=
	trusted_dir /
	while [ -n "$_tcrest" ]; do
		_tccomp=${_tcrest%%/*}
		case "$_tcrest" in */*) _tcrest=${_tcrest#*/} ;; *) _tcrest= ;; esac
		[ -n "$_tccomp" ] || continue
		_tccur=$_tccur/$_tccomp
		if [ -e "$_tccur" ] || [ -L "$_tccur" ]; then trusted_dir "$_tccur"; else return 0; fi
	done
}

NEWDIRS=
# mkd DIR: mkdir -p, remembering every directory this run created.
mkd() {
	trusted_chain "$1"
	[ -d "$1" ] && return 0
	if [ "$STAGED" = 1 ]; then
		case "$1/" in "$PREFIX"/*) ;; *) die "the parent of --prefix $PREFIX does not exist" ;; esac
	fi
	mkd "$(dirname "$1")"
	trusted_chain "$(dirname "$1")"
	mkdir -m 0755 "$1"
	if [ "$MODE" = root ]; then chown 0:0 "$1"; fi
	NEWDIRS="$NEWDIRS
$1"
}

# A rename that never lands inside a directory at the destination.
if mv --help 2>&1 | grep -q -- --no-target-directory; then MV_T=-T; else MV_T=; fi

# leaf_ok PATH: PATH is missing or a regular file; never a symlink, directory,
# fifo or device.
leaf_ok() {
	[ ! -L "$1" ] || die "refusing to replace $1: it is a symbolic link"
	if [ -e "$1" ] && [ ! -f "$1" ]; then die "refusing to replace $1: not a regular file"; fi
}

# put SRC DEST MODE [GID]: install SRC (or stdin for -) as DEST, through a
# fresh mktemp file in DEST's directory, with an explicit mode (and owner
# root, group GID or 0, as root), then rename it onto exactly DEST.
TMPF=
trap 'if [ -n "$TMPF" ]; then rm -f "$TMPF"; fi' EXIT
put() {
	trusted_chain "$(dirname "$2")"
	leaf_ok "$2"
	TMPF=$(mktemp "$(dirname "$2")/.pelican.XXXXXX") || die "cannot create a temp file next to $2"
	if [ "$1" = - ]; then cat >"$TMPF"; else cat "$1" >"$TMPF"; fi
	if [ "$MODE" = root ]; then chown "0:${4:-0}" "$TMPF"; fi
	chmod "$3" "$TMPF"
	if [ -z "$MV_T" ] && [ -d "$2" ]; then die "refusing to replace $2: it is a directory"; fi
	mv -f $MV_T "$TMPF" "$2" || die "cannot rename into $2"
	TMPF=
}

sum() { cksum <"$1" | awk '{print $1 "-" $2}'; }

# ---- install record ----
# The record decides what --uninstall deletes. It is read exactly once: after
# checking the chain, owner and mode, it is copied to a private snapshot and
# one awk parser validates every line of the snapshot (a line it does not
# know, a control character, an unterminated last line, or a path this script
# could not have created rejects the whole record). Everything later reads
# only the parsed copy.
STATE_LOADED=0 PARSED=
load_state() {
	[ "$STATE_LOADED" = 1 ] && return 0
	STATE_LOADED=1
	trusted_chain "$(dirname "$STATE")"
	[ ! -L "$STATE" ] || die "refusing install record $STATE: it is a symbolic link"
	[ -e "$STATE" ] || return 0
	[ -f "$STATE" ] || die "refusing install record $STATE: not a regular file"
	[ "$(stat -c %u "$STATE")" = "$MYUID" ] || die "refusing install record $STATE: not owned by uid $MYUID"
	case "$(stat -c %A "$STATE")" in
	?????w???? | ????????w?) die "refusing install record $STATE: group or other writable" ;;
	esac
	snap=$(mktemp "$WORK/state.XXXXXX") || die "cannot snapshot $STATE"
	cp "$STATE" "$snap" || die "cannot snapshot $STATE"
	PARSED=$WORK/state.parsed
	# The \001 sentinel line catches an unterminated last line: it merges into
	# that line, which then holds a control character.
	# Paths reach awk through ENVIRON: awk -v would turn backslashes in them
	# into escape sequences.
	if ! { cat "$snap"; printf '\001end\n'; } | KNOWN="$BINDIR$NL$CONFDIR$NL$DATADIR$NL$UNITDIR$NL$SHAREDIR${AAFILE:+$NL$(dirname "$AAFILE")}" \
		P_BIN="$BIN" P_CONF="$CONF" P_UNIT="$UNIT" P_AA="$AAFILE" P_SELF="$SELF" \
		P_STAGED="$STAGED" P_PREFIX="$PREFIX" P_MODE="$MODE" P_UID="$MYUID" \
		P_HOME="${HOME:-}" P_CFG="${cfg:-}" P_DAT="${dat:-}" awk '
		BEGIN {
			bin = ENVIRON["P_BIN"]; conf = ENVIRON["P_CONF"]; unit = ENVIRON["P_UNIT"]; aa = ENVIRON["P_AA"]
			self = ENVIRON["P_SELF"]
			staged = ENVIRON["P_STAGED"]; prefix = ENVIRON["P_PREFIX"]; mode = ENVIRON["P_MODE"]
			home = ENVIRON["P_HOME"]; cfg = ENVIRON["P_CFG"]; dat = ENVIRON["P_DAT"]
			uid = ENVIRON["P_UID"]
		}
		function bad(why) { printf "refusing install record: line %d: %s\n", NR, why > "/dev/stderr"; failed = 1; exit 1 }
		function under(p, d) { return d != "" && substr(p "/", 1, length(d) + 1) == d "/" }
		function okdir(p,   i, n, k, known) {
			n = split(ENVIRON["KNOWN"], k, "\n"); known = 0
			for (i = 1; i <= n; i++) if (under(k[i], p)) known = 1
			if (!known) return 0
			if (staged == 1) return under(p, prefix)
			if (mode == "root") return p ~ /^\/[^\/]+\/./
			return (under(p, home) && p != home) || under(p, cfg) || under(p, dat)
		}
		done { bad("data after the end marker") }
		$0 == "\001end" { done = 1; next }
		/[\001-\037\177]/ { bad("control character or unterminated last line") }
		/^#/ { next }
		{
			sp = index($0, " ")
			if (sp < 2) bad("no key")
			key = substr($0, 1, sp - 1); val = substr($0, sp + 1)
			if (key == "file" || key == "dir") {
				if (val !~ /^\//) bad("not an absolute path: " val)
				if ((val "/") ~ /\/\.\.?\// || val ~ /\/\// || val ~ /\/$/) bad(". or .. or // in " val)
				if (key == "file" && val != bin && val != conf && val != unit && val != self && (aa == "" || val != aa)) bad("unexpected file " val)
				if (key == "dir" && !okdir(val)) bad("unexpected directory " val)
			} else if (key == "rundir") {
				# The run dir the daemon resolved at install time: one line, and
				# only a path this script could have recorded.
				if (nrun++) bad("more than one rundir line")
				if (val !~ /^\// || (val "/") ~ /\/\.\.?\// || val ~ /\/\// || val ~ /\/$/) bad("bad rundir " val)
				if (staged == 1) { if (val != prefix "/run/pelican" && !(mode == "root" && val == "/run/pelican")) bad("unexpected rundir " val) }
				else if (mode == "root") { if (val != "/run/pelican") bad("unexpected rundir " val) }
				else if (val != "/tmp/pelican-" uid && val !~ /^\/.+\/pelican$/) bad("unexpected rundir " val)
			} else if (key == "data_created") {
				# device:inode of the data dir, recorded only when this script
				# created it: the one thing that lets --purge rm -rf it.
				if (ndata++) bad("more than one data_created line")
				if (val !~ /^[0-9]+:[0-9]+$/ || length(val) > 41) bad("bad data_created " val)
			} else if (key == "subid_created") {
				# The pelican:<start>:<count> entry this script added to
				# subuid and subgid: the one thing that lets --purge remove it.
				if (nsub++) bad("more than one subid_created line")
				if (val !~ /^[0-9]+:[0-9]+$/ || length(val) > 21) bad("bad subid_created " val)
			} else if (key == "config_range_added") {
				# The uid_range line this script added to a config it did not
				# install: --purge removes exactly that line.
				if (ncra++) bad("more than one config_range_added line")
				if (val !~ /^[0-9]+:[0-9]+$/ || length(val) > 21) bad("bad config_range_added " val)
			} else if (key == "config_range_orig") {
				# The original uid_range line (hex) of a config this script
				# filled in place: --purge puts it back.
				if (ncro++) bad("more than one config_range_orig line")
				if (val !~ /^([0-9a-f][0-9a-f])+$/ || length(val) > 2048) bad("bad config_range_orig")
			} else if (key == "config_section_added") {
				if (val != "1") bad("bad " key " " val)
			} else if (key == "subuid_newfile" || key == "subgid_newfile") {
				if (val != "1") bad("bad " key " " val)
			} else if (key == "config_sum") {
				if (val !~ /^[0-9]+-[0-9]+$/) bad("bad config_sum " val)
			} else if (key == "group_created" || key == "sandbox_user_created") {
				if (val != "1") bad("bad " key " " val)
			} else if (key == "group_gid" || key == "sandbox_uid" || key == "sandbox_gid") {
				if (val !~ /^[0-9]+$/ || length(val) > 10) bad("bad " key " " val)
			} else if (key != "version") {
				bad("unknown line: " $0)
			}
			print key " " val
		}
		END { if (!failed && !done) bad("missing end of record") }' >"$PARSED"; then
		die "refusing install record $STATE (see above)"
	fi
}

state_get() { # state_get KEY -> values, one per line
	load_state
	[ -n "$PARSED" ] || return 0
	K="$1" awk 'BEGIN { k = ENVIRON["K"] } substr($0, 1, length(k) + 1) == k " " { print substr($0, length(k) + 2) }' "$PARSED"
}

have_systemd_system() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }
have_user_bus() { command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; }

# Account identity. The record keeps the uid/gid of every account this script
# created; an account is removed only while its name still maps to exactly
# those ids, so a same-named account made later by someone else is left alone.
# user_ids NAME: print "UID GID", or nothing if there is no such user.
user_ids() {
	_ue=$(getent passwd "$1" 2>/dev/null) || return 0
	printf '%s\n' "$_ue" | N="$1" awk -F: 'NR == 1 && $1 == ENVIRON["N"] && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ { print $3 " " $4; ok = 1 } END { exit !ok }' ||
		die "cannot parse the passwd entry for $1: $_ue"
}
# group_id NAME: print the GID, or nothing if there is no such group.
group_id() {
	_ge=$(getent group "$1" 2>/dev/null) || return 0
	printf '%s\n' "$_ge" | N="$1" awk -F: 'NR == 1 && $1 == ENVIRON["N"] && $3 ~ /^[0-9]+$/ { print $3; ok = 1 } END { exit !ok }' ||
		die "cannot parse the group entry for $1: $_ge"
}

# ---- subordinate ids (root) ----
# The pelican entry in SUBID_ETC/subuid and subgid gives every full-rung
# instance its own host uid/gid (src/daemon/uidpool.zig). A staged install
# edits, locks and reads the files under its prefix and never writes or locks
# the host's.
SUBID_ETC=$PREFIX/etc SUBID_COUNT=65536
SUBID_LOCKS= LOCKTMP= SQ="'"

# Locks, the way shadow's tools (useradd, usermod, vipw) take one for each
# file they edit: FILE.lock, a hard link to a file holding our pid, made with
# ln, which fails if it exists. Held over the whole read, pick and rename, for
# passwd, group, subuid and subgid in that order (shadow's order). shadow also
# takes an fcntl lock on /etc/.pwd.lock (lckpwdf); no shell tool can take an
# fcntl lock, and every shadow tool takes the per-file locks as well, so
# these keep a concurrent useradd out. An existing lock stops the run: it is
# never broken, not even a stale one.
subid_lock_one() {
	_lk=$1.lock
	LOCKTMP=$1.pelican-lock.$$
	(set -C && printf '%s' "$$" >"$LOCKTMP") 2>/dev/null || die "cannot create $LOCKTMP to lock $1"
	if ln "$LOCKTMP" "$_lk" 2>/dev/null; then
		SUBID_LOCKS="$_lk$NL$SUBID_LOCKS"
		rm -f "$LOCKTMP"
		LOCKTMP=
		return 0
	fi
	rm -f "$LOCKTMP"
	LOCKTMP=
	die "$_lk exists: a user or group tool (useradd, usermod, vipw, ...) is editing $1; retry when it is done (remove $_lk by hand only if no such tool runs). Nothing was changed in $SUBID_ETC"
}
subid_lock_all() {
	trusted_chain "$SUBID_ETC"
	for _f in passwd group subuid subgid; do subid_lock_one "$SUBID_ETC/$_f"; done
}
# subid_unlock: remove the locks this run took (also from the EXIT trap).
subid_unlock() {
	while [ -n "$SUBID_LOCKS" ]; do
		_l=${SUBID_LOCKS%%"$NL"*}
		SUBID_LOCKS=${SUBID_LOCKS#*"$NL"}
		rm -f "$_l"
	done
}
# subid_line FILE: the pelican line(s) of FILE ("pelican:S:C"), CR stripped.
subid_line() {
	[ -f "$1" ] || return 0
	awk -F: '{ sub(/\r$/, "") } $1 == "pelican"' "$1"
}
# subid_overlap FILE START COUNT: print the owner of another entry of FILE
# (a subuid/subgid file) that overlaps [START, START+COUNT).
subid_overlap() {
	[ -f "$1" ] || return 0
	awk -F: -v s0="$2" -v n="$3" '{ sub(/\r$/, "") }
		$1 != "pelican" && $1 !~ /^[ \t]*#/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $2 + 0 < s0 + n && s0 + 0 < $2 + $3 { print $1; exit }' "$1"
}
# subid_pick COUNT FILE...: the lowest start >= 100000 such that
# [start, start+COUNT) overlaps no subuid/subgid range (files named sub?id)
# and no passwd/group id (any other file): the checks the daemon makes at
# startup (uidpool resolve, accountInRange, subidOverlap). Exits 1 if none
# fits below 2^32-1.
subid_pick() {
	_n=$1
	shift
	awk -F: -v n="$_n" '
		{ sub(/\r$/, "") }
		FNR == 1 { sub_file = (FILENAME ~ /\/sub[ug]id$/) }
		/^[ \t]*#/ || NF < 3 { next }
		sub_file { if ($2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/) { k++; s[k] = $2 + 0; e[k] = $2 + $3 }; next }
		$3 ~ /^[0-9]+$/ { k++; s[k] = $3 + 0; e[k] = $3 + 1 }
		END {
			c = 100000
			for (moved = 1; moved; ) {
				moved = 0
				for (i = 1; i <= k; i++) if (s[i] < c + n && c < e[i]) { c = e[i]; moved = 1 }
			}
			if (c + n > 4294967295) exit 1
			printf "%d\n", c
		}' "$@"
}
# subid_pick_start: subid_pick over SUBID_ETC's files, the host's when staged
# (the staged daemon runs here), and every account NSS enumerates (getent:
# LDAP, SSSD, ... only if that source allows enumeration; the daemon itself
# reads the flat files only).
subid_pick_start() {
	getent passwd >"$WORK/nss-passwd" 2>/dev/null || :
	getent group >"$WORK/nss-group" 2>/dev/null || :
	set -- "$SUBID_ETC/subuid" "$SUBID_ETC/subgid" "$SUBID_ETC/passwd" "$SUBID_ETC/group" "$WORK/nss-passwd" "$WORK/nss-group"
	if [ "$STAGED" = 1 ]; then set -- "$@" /etc/subuid /etc/subgid /etc/passwd /etc/group; fi
	_k=$#
	while [ "$_k" -gt 0 ]; do
		_p=$1
		shift
		if [ -f "$_p" ]; then set -- "$@" "$_p"; fi
		_k=$((_k - 1))
	done
	subid_pick "$SUBID_COUNT" /dev/null "$@"
}
# subid_replace FILE NEW: rename a copy of NEW onto FILE, through a temp file
# in FILE's directory that carries FILE's owner, group, mode, ACLs and SELinux
# context (a new FILE: root 0644). Returns 1, with a warning, on failure;
# FILE is then unchanged.
subid_replace() {
	trusted_chain "$(dirname "$1")"
	leaf_ok "$1"
	TMPF=$(mktemp "$(dirname "$1")/.pelican.XXXXXX") || { warn "cannot create a temp file next to $1"; return 1; }
	_rok=1
	cat "$2" >"$TMPF" || _rok=0
	if [ "$_rok" = 1 ] && [ -f "$1" ]; then
		if ! cp --attributes-only --preserve=all "$1" "$TMPF" 2>/dev/null; then
			{ chown "$(stat -c %u:%g "$1")" "$TMPF" && chmod "$(stat -c %a "$1")" "$TMPF"; } || _rok=0
			if [ "$_rok" = 1 ] && command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
				chcon --reference="$1" "$TMPF" || _rok=0
			fi
		fi
		[ "$(stat -c '%u %g %a' "$TMPF")" = "$(stat -c '%u %g %a' "$1")" ] || _rok=0
	elif [ "$_rok" = 1 ]; then
		{ chown 0:0 "$TMPF" && chmod 0644 "$TMPF"; } || _rok=0
	fi
	cmp -s "$2" "$TMPF" || _rok=0
	if [ "$_rok" = 1 ] && mv -f $MV_T "$TMPF" "$1"; then
		TMPF=
		return 0
	fi
	rm -f "$TMPF"
	TMPF=
	warn "could not replace $1; it is unchanged"
	return 1
}

# The pelican entry this run adds or keeps (root install). Called with the
# record's claim in SUBID_CREATED/SUBUID_NEWFILE/SUBGID_NEWFILE. The claim is
# written to the record before either file changes, so an install stopped
# between the two is completed by the next one and undone by --purge.
subid_install() {
	mkd "$SUBID_ETC"
	subid_lock_all
	_su=$(subid_line "$SUBID_ETC/subuid")
	_sg=$(subid_line "$SUBID_ETC/subgid")
	if [ -n "$SUBID_CREATED" ]; then
		for _l in "$_su" "$_sg"; do
			if [ -n "$_l" ] && [ "$_l" != "pelican:$SUBID_CREATED" ]; then
				warn "the pelican entries of $SUBID_ETC/subuid and subgid are not the recorded pelican:$SUBID_CREATED; they are no longer recorded as added by this script"
				SUBID_CREATED= SUBUID_NEWFILE= SUBGID_NEWFILE=
				break
			fi
		done
	fi
	# Ours, but both lines gone (removed by hand): pick afresh.
	if [ -n "$SUBID_CREATED" ] && [ -z "$_su$_sg" ]; then SUBID_CREATED= SUBUID_NEWFILE= SUBGID_NEWFILE=; fi
	if [ -z "$SUBID_CREATED" ]; then
		if [ -n "$_su" ] && [ -n "$_sg" ]; then
			subid_unlock
			say "using the existing pelican entries of $SUBID_ETC/subuid ($_su) and subgid ($_sg)"
			return 0
		elif [ -n "$_su$_sg" ]; then
			subid_unlock
			warn "only one of $SUBID_ETC/subuid and subgid has a pelican entry; not adding one: set security.uid_range or complete the pair, or instances share the uid of $SANDBOX_USER"
			return 0
		fi
		_start=$(subid_pick_start) || die "no free range of $SUBID_COUNT ids for the pelican entry of $SUBID_ETC/subuid; add one by hand or set security.uid_range"
		SUBID_CREATED=$_start:$SUBID_COUNT
		[ -e "$SUBID_ETC/subuid" ] || SUBUID_NEWFILE=1
		[ -e "$SUBID_ETC/subgid" ] || SUBGID_NEWFILE=1
		write_state
		_what="added" _prep=to
	elif [ -n "$_su" ] && [ -n "$_sg" ]; then
		subid_unlock
		say "kept pelican:$SUBID_CREATED in $SUBID_ETC/subuid and subgid (added by this script)"
		return 0
	else
		_what="completed" _prep=in
	fi
	for _f in subuid subgid; do
		_sf=$SUBID_ETC/$_f
		if [ "$_f" = subuid ]; then _l=$_su; else _l=$_sg; fi
		[ -z "$_l" ] || continue
		_o=$(subid_overlap "$_sf" "${SUBID_CREATED%%:*}" "${SUBID_CREATED#*:}")
		[ -z "$_o" ] || die "cannot add pelican:$SUBID_CREATED to $_sf: it overlaps the entry of '$_o'; remove the pelican line from $SUBID_ETC/subuid and subgid and re-run"
		leaf_ok "$_sf"
		: >"$WORK/$_f"
		if [ -f "$_sf" ]; then
			cat "$_sf" >"$WORK/$_f"
			# A last line without a newline would merge with ours.
			if [ -s "$_sf" ] && [ -n "$(tail -c 1 "$_sf")" ]; then echo >>"$WORK/$_f"; fi
		fi
		printf 'pelican:%s\n' "$SUBID_CREATED" >>"$WORK/$_f"
		subid_replace "$_sf" "$WORK/$_f" || die "could not add pelican:$SUBID_CREATED to $_sf; the record keeps the claim, so a re-run completes it and --uninstall --purge undoes it"
	done
	subid_unlock
	say "$_what pelican:$SUBID_CREATED $_prep $SUBID_ETC/subuid and $SUBID_ETC/subgid (host ids for instances; --uninstall --purge removes it)"
}

# --purge: remove the recorded pelican line (its first exact match) from
# subuid and subgid, under the locks. Every check runs on both files before
# either changes; a failed check or edit changes nothing more, keeps the claim
# in the record (RC=1, FAILED=1) and a re-run retries. A file the record says
# this script created is unlinked only if it holds nothing but that line.
subid_purge() {
	subid_lock_all
	_ok=1
	for _f in subuid subgid; do
		_sf=$SUBID_ETC/$_f
		: >"$WORK/$_f.act"
		if [ ! -e "$_sf" ] && [ ! -L "$_sf" ]; then continue; fi
		if [ -L "$_sf" ] || [ ! -f "$_sf" ]; then
			warn "not editing $_sf: not a regular file"
			_ok=0
			continue
		fi
		_n0=$(awk 'END { print NR }' "$_sf") || { warn "cannot read $_sf"; _ok=0; continue; }
		_arc=0
		R="pelican:$subid_created" awk '{ l = $0; sub(/\r$/, "", l) }
			!done && l == ENVIRON["R"] { done = 1; next }
			{ print }
			END { exit !done }' "$_sf" >"$WORK/$_f.new" || _arc=$?
		if [ "$_arc" = 1 ]; then
			[ -z "$(subid_line "$_sf")" ] || warn "not removing the pelican entry of $_sf: it is not the recorded pelican:$subid_created"
			continue
		elif [ "$_arc" != 0 ]; then
			warn "cannot filter $_sf (awk exited $_arc); nothing removed"
			_ok=0
			continue
		fi
		_n1=$(awk 'END { print NR }' "$WORK/$_f.new") || { _ok=0; continue; }
		if [ "$_n1" != $((_n0 - 1)) ]; then
			warn "filtering $_sf gave $_n1 lines from $_n0; nothing removed"
			_ok=0
			continue
		fi
		if [ "$_f" = subuid ]; then _new=$subuid_newfile; else _new=$subgid_newfile; fi
		if [ "$_new" = 1 ] && [ "$_n0" = 1 ]; then echo unlink >"$WORK/$_f.act"; else echo edit >"$WORK/$_f.act"; fi
	done
	if [ "$_ok" = 1 ]; then
		for _f in subuid subgid; do
			_sf=$SUBID_ETC/$_f
			case "$(cat "$WORK/$_f.act")" in
			unlink) rm_path "$_sf" || _ok=0 ;;
			edit)
				if subid_replace "$_sf" "$WORK/$_f.new"; then say "removed pelican:$subid_created from $_sf"; else _ok=0; fi
				;;
			esac
		done
	fi
	subid_unlock
	if [ "$_ok" = 1 ]; then
		subid_created= subuid_newfile= subgid_newfile=
	else
		warn "the pelican entry of $SUBID_ETC/subuid and subgid was not (fully) removed; the record keeps it, re-run --uninstall --purge"
		RC=1 FAILED=1
	fi
}

# config_uid_plan FILE RANGE: print FILE with security.uid_range = RANGE.
# Exit 0: printed; 3: the key is already set (leave it); 2: the layout is not
# one that is trivially safe to edit (CR line ends, multi-line strings, a
# second [security], a quoted or dotted key, an inline table, uid_range in any
# other form), so nothing is printed. Inline comments are kept.
config_uid_plan() {
	R="$2" Q3=$SQ$SQ$SQ awk '
		{ L[NR] = $0; t = $0 }
		/\r/ || index(t, "\"\"\"") || index(t, ENVIRON["Q3"]) { unsafe = 1 }
		t ~ /^[ \t]*(#|$)/ { next }
		t ~ /^[ \t]*\[/ {
			if (t ~ /^[ \t]*\[[ \t]*security[ \t]*\][ \t]*(#.*)?$/) { nsec++; secline = NR; sec = 1 }
			else if (t ~ /security/) unsafe = 1
			else sec = 0
			next
		}
		t ~ /^[ \t]*["\047]?security["\047]?[ \t]*[.=]/ { unsafe = 1 }
		index(t, "uid_range") {
			if (sec && t ~ /^[ \t]*uid_range[ \t]*=[ \t]*"[^"\\]*"[ \t]*(#.*)?$/) {
				nkey++; keyline = NR
				v = t; sub(/^[^"]*"/, "", v); sub(/".*$/, "", v)
			} else unsafe = 1
		}
		END {
			if (unsafe || nsec > 1 || nkey > 1) exit 2
			if (nkey == 1 && v != "") exit 3
			for (i = 1; i <= NR; i++) {
				l = L[i]
				if (i == keyline) sub(/"[^"\\]*"/, "\"" ENVIRON["R"] "\"", l)
				print l
				if (!nkey && i == secline) print "uid_range = \"" ENVIRON["R"] "\"   # set by install.sh: the pelican entry it added to /etc/subuid and /etc/subgid"
			}
			if (!nsec) printf "\n[security]\nuid_range = \"%s\"   # set by install.sh: the pelican entry it added to /etc/subuid and /etc/subgid\n", ENVIRON["R"]
		}' "$1"
}
# range_line RANGE: the uid_range line config_uid_plan adds (kept in step).
range_line() {
	printf 'uid_range = "%s"   # set by install.sh: the pelican entry it added to /etc/subuid and /etc/subgid' "$1"
}

# hex_enc STRING / hex_dec HEX: a config line kept in the install record
# (one key value per line, so any byte of the line goes as hex).
hex_enc() { printf '%s' "$1" | od -An -v -tx1 | tr -d ' \n'; }
hex_dec() {
	H="$1" LC_ALL=C awk 'BEGIN {
		h = ENVIRON["H"]; d = "0123456789abcdef"
		for (i = 1; i < length(h); i += 2) printf "%c", (index(d, substr(h, i, 1)) - 1) * 16 + index(d, substr(h, i + 1, 1)) - 1
	}'
}

# no_eol FILE: FILE does not end in a newline (and is not empty).
no_eol() { [ -s "$1" ] && [ -n "$(tail -c 1 "$1")" ]; }

# config_range_purge: take the recorded uid_range line (and the [security]
# header this script added with it, if nothing else went into that section)
# back out of a config that stays, or, where this script filled the admin's
# own `uid_range = ""` line in place, put that line back as it was. A config
# edited since keeps any line that is no longer exactly ours. A config
# without a final newline keeps it that way.
range_purged=0
config_range_purge() {
	[ -n "$conf_range_added" ] || return 0
	[ -f "$CONF" ] && [ ! -L "$CONF" ] || return 0
	_orig=
	[ -z "$conf_range_orig" ] || _orig=$(hex_dec "$conf_range_orig")
	_prc=0
	L=$(range_line "$conf_range_added") S=$conf_section_added O=$_orig R=$conf_range_added awk '
		{ l[NR] = $0 }
		END {
			want = ENVIRON["L"]; o = ENVIRON["O"]
			if (o != "") { want = o; sub(/"[^"\\]*"/, "\"" ENVIRON["R"] "\"", want) }
			for (i = 1; i <= NR; i++) if (l[i] == want) { k = i; break }
			if (!k) exit 3
			if (o != "") l[k] = o
			else {
				drop[k] = 1
				if (ENVIRON["S"] == "1" && k > 1 && l[k - 1] == "[security]" && (k == NR || l[k + 1] ~ /^[ \t]*\[/)) {
					drop[k - 1] = 1
					if (k > 2 && l[k - 2] == "") drop[k - 2] = 1
				}
			}
			for (i = 1; i <= NR; i++) if (!drop[i]) print l[i]
		}' "$CONF" >"$WORK/conf.purged" || _prc=$?
	if [ "$_prc" = 3 ]; then
		say "$CONF no longer has the uid_range line install.sh added; nothing to take out"
		range_purged=1
		return 0
	fi
	[ "$_prc" = 0 ] || { warn "could not read $CONF to remove the uid_range line install.sh added"; RC=1; return 0; }
	if no_eol "$CONF" && [ -s "$WORK/conf.purged" ]; then truncate -s -1 "$WORK/conf.purged"; fi
	if subid_replace "$CONF" "$WORK/conf.purged"; then
		range_purged=1
		if [ -n "$_orig" ]; then say "restored the uid_range line install.sh filled in $CONF"; else say "removed the uid_range line install.sh added from $CONF"; fi
	else
		warn "could not remove the uid_range line install.sh added from $CONF; remove it by hand: $(range_line "$conf_range_added")"
		RC=1
	fi
}

# config_set_range: set security.uid_range in CONF to SUBID_CREATED when the
# config is a plain file that leaves it unset, the edit is safe, and the
# edited file passes the binary's own config check; else say what to add.
config_set_range() {
	[ -f "$CONF" ] && [ ! -L "$CONF" ] || return 0
	_crc=0
	config_uid_plan "$CONF" "$SUBID_CREATED" >"$WORK/conf" || _crc=$?
	case "$_crc" in
	0) ;;
	3) return 0 ;;
	*)
		say "not editing $CONF (a layout this script does not edit safely); to give instances the range, add under [security]: uid_range = \"$SUBID_CREATED\""
		return 0
		;;
	esac
	# Bounded: a binary that does not answer is a failed check.
	if command -v timeout >/dev/null 2>&1; then _to="timeout 30"; else _to=; fi
	_got=$($_to "$BIN" config get security.uid_range --config "$WORK/conf" 2>"$WORK/conf.err" </dev/null) || _got=
	if [ "$_got" != "$SUBID_CREATED" ]; then
		warn "not editing $CONF: with uid_range set it does not pass the config check ($(head -n 1 "$WORK/conf.err")); add under [security] by hand: uid_range = \"$SUBID_CREATED\""
		return 0
	fi
	_was_sum=$(sum "$CONF")
	# A line (and maybe a [security] section) this script adds is recorded,
	# so --purge can take exactly that back out of a config it keeps.
	_added=0 _sec=0
	if grep -qxF "$(range_line "$SUBID_CREATED")" "$WORK/conf" && ! grep -qxF "$(range_line "$SUBID_CREATED")" "$CONF"; then
		_added=1
		grep -Eq '^[ 	]*\[[ 	]*security[ 	]*\]' "$CONF" || _sec=1
	fi
	# The admin's own `uid_range = ""` filled in place: the original line
	# is recorded, so --purge puts it back.
	_orig=
	if [ "$_added" = 0 ]; then
		_orig=$(grep -E '^[ 	]*uid_range[ 	]*=' "$CONF" | head -n 1)
		if [ -n "$_orig" ] && grep -qxF -- "$_orig" "$WORK/conf"; then _orig=; fi
	fi
	# A config without a final newline keeps it that way.
	if no_eol "$CONF"; then truncate -s -1 "$WORK/conf"; fi
	subid_replace "$CONF" "$WORK/conf" || die "could not write $CONF"
	if [ "$_added" = 1 ]; then
		CONF_RANGE_ADDED=$SUBID_CREATED CONF_SECTION_ADDED=$_sec CONF_RANGE_ORIG=
		write_state
	elif [ -n "$_orig" ]; then
		CONF_RANGE_ADDED=$SUBID_CREATED CONF_SECTION_ADDED=0 CONF_RANGE_ORIG=$(hex_enc "$_orig")
		write_state
	fi
	# A config unchanged since install stays "unchanged" for --uninstall.
	if [ -n "$CONFIG_SUM" ] && [ "$CONFIG_SUM" = "$_was_sum" ]; then CONFIG_SUM=$(sum "$CONF"); fi
	say "set security.uid_range = \"$SUBID_CREATED\" in $CONF"
}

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
$PROG:   Remove it with: sh $SELF --uninstall (or delete the file and run
$PROG:   apparmor_parser -R).
$PROG: Only $BIN is covered. A rootless install's own copy in
$PROG:   ~/.local/bin gets no exception; rootless users must run $BIN.
EOF
}

# Scratch space: TMPDIR only if its whole chain passes the trusted-path rule
# (otherwise someone could swap a parent and reach the record snapshot or the
# unit we build), else /tmp, which must pass it too. The new dir must be a
# real directory owned by us.
TMPBASE=/tmp
if [ -n "${TMPDIR:-}" ] && [ "$TMPDIR" != /tmp ]; then
	case "$TMPDIR" in
	*"$NL"*) _why="it contains a newline" ;;
	/*) if [ -d "$TMPDIR" ]; then _why=$( (trusted_chain "$TMPDIR") 2>&1 >/dev/null) || :; else _why="not a directory"; fi ;;
	*) _why="not an absolute path" ;;
	esac
	if [ -z "$_why" ]; then
		TMPBASE=${TMPDIR%/}
	else
		warn "ignoring TMPDIR=$TMPDIR: ${_why#"$PROG: error: "}; using /tmp"
	fi
fi
trusted_chain "$TMPBASE"
WORK=$(mktemp -d "$TMPBASE/pelican-install.XXXXXX") || die "cannot create a temp dir in $TMPBASE"
[ ! -L "$WORK" ] && [ -d "$WORK" ] && [ "$(stat -c '%u %a' "$WORK")" = "$MYUID 700" ] ||
	die "temp dir $WORK is not a private directory owned by uid $MYUID"
trap 'if [ -n "$TMPF" ]; then rm -f "$TMPF"; fi; if [ -n "$LOCKTMP" ]; then rm -f "$LOCKTMP"; fi; subid_unlock; rm -rf "$WORK"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
UNIT_TMP=$WORK/unit

# ---- uninstall ----
RC=0
# Every removal goes through rm_path, which checks rm's status and that the
# path is really gone before it says "removed". A failure warns, sets RC=1
# and FAILED=1 (the uninstall then keeps the record so a re-run can finish)
# and returns 1. Nothing here runs in a subshell or as an `if` condition, so
# no failure is lost to set -e being off.
FAILED=0 KEEPFILES=
if rm --help 2>&1 | grep -q one-file-system; then RM_ONEFS=1; else RM_ONEFS=0; fi
rm_path() { # rm_path PATH [-r]
	_rc=0
	if [ "${2:-}" = -r ] && [ "$RM_ONEFS" = 1 ]; then
		rm -rf --one-file-system -- "$1" || _rc=$?
	elif [ "${2:-}" = -r ]; then
		rm -rf -- "$1" || _rc=$?
	else
		rm -f -- "$1" || _rc=$?
	fi
	if [ "$_rc" = 0 ] && [ ! -e "$1" ] && [ ! -L "$1" ]; then
		say "removed $1"
		return 0
	fi
	warn "could not remove $1 (rm exited $_rc)"
	RC=1 FAILED=1
	return 1
}
# rm_recorded FILE: remove a file the record says we installed, after checking
# the chain above it, and only while it is still a regular file. One that
# cannot be removed stays in the record.
rm_recorded() {
	trusted_chain "$(dirname "$1")"
	if [ -L "$1" ]; then
		warn "not removing $1: it is now a symbolic link"
	elif [ -f "$1" ]; then
		rm_path "$1" || KEEPFILES="$KEEPFILES$1$NL"
	elif [ -e "$1" ]; then
		warn "not removing $1: it is not a regular file"
	fi
}

# mounts_at_or_below DIR: print every mount point at DIR or below it, from
# /proc/self/mountinfo, so same-device bind mounts count too. Exit 2 if the
# table cannot be read: the caller then fails closed.
mounts_at_or_below() {
	[ -r /proc/self/mountinfo ] || return 2
	MNT_P="$1" awk '
		BEGIN { p = ENVIRON["MNT_P"] }
		function unesc(s,   o, i, c, d) {
			o = ""
			for (i = 1; i <= length(s); i++) {
				c = substr(s, i, 1); d = substr(s, i + 1, 3)
				if (c == "\\" && d ~ /^[0-7][0-7][0-7]$/) {
					o = o sprintf("%c", substr(d, 1, 1) * 64 + substr(d, 2, 1) * 8 + substr(d, 3, 1)); i += 3
				} else o = o c
			}
			return o
		}
		{ m = unesc($5); if (m == p || substr(m, 1, length(p) + 1) == p "/") print m; n++ }
		END { if (n == 0) exit 2 }' /proc/self/mountinfo
}

# purge_check: the data dir may be purged: its chain is trusted, it is a real
# directory, and neither it nor anything below it is a mount point. Run once
# before --uninstall changes anything, and again right before the rm.
purge_check() {
	trusted_chain "$(dirname "$DATADIR")"
	[ -e "$DATADIR" ] || [ -L "$DATADIR" ] || return 0
	[ ! -L "$DATADIR" ] || die "refusing to purge $DATADIR: it is a symbolic link"
	[ -d "$DATADIR" ] || die "refusing to purge $DATADIR: not a directory"
	trusted_chain "$DATADIR"
	[ "${DATADIR##*/}" = pelican ] || die "refusing to purge $DATADIR: not a pelican data dir"
	no_mounts "$DATADIR"
}
# no_mounts DIR: die unless /proc/self/mountinfo is readable and lists no
# mount point at DIR or below it (fail closed).
no_mounts() {
	if mnt=$(mounts_at_or_below "$1"); then :; else
		die "refusing to purge $1: cannot read /proc/self/mountinfo to rule out mount points"
	fi
	[ -z "$mnt" ] || die "refusing to purge $1: mount point at or below it: $(printf '%s' "$mnt" | tr '\n' ' ')"
}
# purge_data: rm -rf the data dir after purge_check passes again. Returns 1
# if anything of it is left.
purge_data() {
	purge_check
	[ -e "$DATADIR" ] || return 0
	rm_path "$DATADIR" -r
}

# The daemon lock. --purge takes the very lock the daemon takes at startup
# (src/daemon/rundir.zig: flock LOCK_EX|LOCK_NB on <run dir>/pelican.lock,
# opened O_CREAT|O_NOFOLLOW) and holds it on fd 9 from before the first
# removal until after the last, data dir included. A daemon that starts in
# between finds the lock taken and exits; one already running makes the
# whole purge stop before anything is removed.
LOCKED=0 LOCK_ID=
run_dir_check() {
	command -v flock >/dev/null 2>&1 || die "flock not found: --purge cannot hold the daemon lock while it removes files"
	trusted_chain "$RUNDIR"
	[ -e "$RUNDIR" ] || [ -L "$RUNDIR" ] || return 0
	[ ! -L "$RUNDIR" ] || die "refusing run dir $RUNDIR: it is a symbolic link"
	[ -d "$RUNDIR" ] || die "refusing run dir $RUNDIR: not a directory"
	trusted_chain "$RUNDIR"
	# payloads/ or anything else in the run dir may be a bind mount.
	no_mounts "$RUNDIR"
	[ ! -L "$RUNDIR/pelican.lock" ] || die "refusing run dir $RUNDIR: pelican.lock is a symbolic link"
	if [ -e "$RUNDIR/pelican.lock" ] && [ ! -f "$RUNDIR/pelican.lock" ]; then
		die "refusing run dir $RUNDIR: pelican.lock is not a regular file"
	fi
}
take_lock() {
	run_dir_check
	# A missing run dir is created (and removed again at the end), so a
	# daemon starting now meets our lock instead of making its own.
	if [ ! -e "$RUNDIR" ]; then
		mkd "$RUNDIR"
		chmod 0700 "$RUNDIR"
		run_dir_check
	fi
	_l=$RUNDIR/pelican.lock
	_um=$(umask)
	umask 077
	exec 9<>"$_l"
	umask "$_um"
	LOCK_ID=$(stat -L -c %d:%i /proc/self/fd/9) || die "cannot stat the lock on fd 9"
	[ ! -L "$_l" ] && [ "$(stat -c %d:%i "$_l")" = "$LOCK_ID" ] || die "$_l changed while it was opened; nothing was removed"
	if ! flock -n 9; then
		die "a daemon still holds $_l: stop it and re-run --uninstall --purge. The purge stopped before removing anything; the install record and $SELF are kept"
	fi
	# Repeat the identity check now that the lock is held: a path swapped
	# between the first check and flock would leave us holding an orphan.
	[ ! -L "$_l" ] && [ "$(stat -c %d:%i "$_l")" = "$LOCK_ID" ] || die "$_l changed while it was locked; nothing was removed"
	LOCKED=1
}
# release_lock: unlink pelican.lock (still the inode we hold), close fd 9,
# and rmdir the run dir, and any parent take_lock made, if empty.
release_lock() {
	[ "$LOCKED" = 1 ] || return 0
	_l=$RUNDIR/pelican.lock
	trusted_chain "$RUNDIR"
	if [ -f "$_l" ] && [ ! -L "$_l" ] && [ "$(stat -c %d:%i "$_l")" = "$LOCK_ID" ]; then
		rm_path "$_l" || :
	fi
	exec 9>&-
	LOCKED=0
	if rmdir "$RUNDIR" 2>/dev/null; then say "removed $RUNDIR"; fi
}

# purge_runtime: what the daemon leaves behind, which no record lists:
# CONFDIR/pelican.toml.lock, and in the run dir pelican.pid, pelican.sock,
# notices.json and payloads/ (pelican.lock goes last, in release_lock). Each path passes the
# trusted-path check first; the caller holds the daemon lock. Runs in the
# main shell: a failed check stops the uninstall (die), a failed removal sets
# FAILED and the caller keeps the data dir and record.
purge_runtime() {
	trusted_chain "$CONFDIR"
	_l=$CONFDIR/pelican.toml.lock
	if [ -L "$_l" ]; then
		warn "not removing $_l: it is a symbolic link"
	elif [ -f "$_l" ]; then
		rm_path "$_l" || :
	fi
	[ "$LOCKED" = 1 ] || die "internal error: run dir cleanup without the daemon lock"
	# Checked again (chain, type, no mount point at or below) right before
	# the removals.
	run_dir_check
	for _f in pelican.sock pelican.pid notices.json .tmp-notices.json drift.json .tmp-drift.json; do
		_p=$RUNDIR/$_f
		if [ -L "$_p" ]; then
			warn "not removing $_p: it is a symbolic link"
		elif [ -f "$_p" ] || [ -S "$_p" ]; then
			rm_path "$_p" || :
		fi
	done
	_p=$RUNDIR/payloads
	if [ -L "$_p" ]; then
		warn "not removing $_p: it is a symbolic link"
	elif [ -d "$_p" ]; then
		trusted_dir "$_p"
		no_mounts "$_p"
		rm_path "$_p" -r || :
	fi
}

# rm_dir DIR: rmdir a directory the record says we created, if still empty.
rm_dir() {
	trusted_chain "$(dirname "$1")"
	if [ -d "$1" ] && [ ! -L "$1" ]; then
		trusted_dir "$1"
		rmdir "$1" 2>/dev/null || true
	fi
}

if [ "$UNINSTALL" = 1 ]; then
	[ "$STAGED" = 1 ] && say "staged uninstall under $PREFIX"
	# runtime.data_dir in the config (read before --purge removes it): the
	# daemon's data may live there, outside what this script recorded.
	CFG_DATADIR=""
	if [ -f "$CONF" ] && [ ! -L "$CONF" ]; then
		CFG_DATADIR=$(awk '/^[ \t]*\[/ { sec = $0; gsub(/[ \t]/, "", sec) } sec == "[runtime]" && /^[ \t]*data_dir[ \t]*=/ { sub(/^[^=]*=[ \t]*"/, ""); sub(/".*/, ""); print; exit }' "$CONF" 2>/dev/null)
		[ "${CFG_DATADIR%/}" = "${DATADIR%/}" ] && CFG_DATADIR=""
	fi
	load_state
	if [ -n "$PARSED" ]; then
		# Read the parsed snapshot first: --purge deletes the record.
		files=$(state_get file)
		dirs=$(state_get dir)
		config_sum=$(state_get config_sum)
		group_created=$(state_get group_created)
		group_gid=$(state_get group_gid)
		sandbox_created=$(state_get sandbox_user_created)
		sandbox_uid=$(state_get sandbox_uid)
		sandbox_gid=$(state_get sandbox_gid)
		rec_rundir=$(state_get rundir)
		data_created=$(state_get data_created)
		subid_created=$(state_get subid_created)
		subuid_newfile=$(state_get subuid_newfile)
		subgid_newfile=$(state_get subgid_newfile)
		conf_range_added=$(state_get config_range_added)
		conf_section_added=$(state_get config_section_added)
		conf_range_orig=$(state_get config_range_orig)
	else
		conf_range_added= conf_section_added= conf_range_orig=
		# No record: remove only the known files, and only when told to.
		files= dirs= config_sum= group_created= sandbox_created=
		group_gid= sandbox_uid= sandbox_gid= rec_rundir= data_created=
		subid_created= subuid_newfile= subgid_newfile=
		# Which run dir a daemon used is known only from the record.
		[ "$PURGE" = 0 ] || die "no install record at $STATE: --purge cannot tell which run dir the daemon used; run --uninstall --force, then remove the data dir by hand"
		for f in "$BIN" "$UNIT" "$SELF" ${AAFILE:+"$AAFILE"}; do
			if [ -e "$f" ] || [ -L "$f" ]; then files="$files$f$NL"; fi
		done
		if [ "$FORCE" = 0 ]; then
			say "no install record at $STATE; would remove:"
			printf '%s\n%s\n' "$files" "$dirs" | awk 'NF { print "    " $0 }'
			die "re-run with --force to remove these"
		fi
		warn "no install record; --force: removing the files listed above"
	fi
	recorded() { printf '%s\n' "$files" | grep -qxF "$1"; }
	# Validate first: every recorded file's parent chain and leaf type is
	# checked before anything acts on it (systemctl, apparmor_parser, the
	# config checksum, rm), so a bad path stops the run with nothing done.
	for f in "$BIN" "$UNIT" "$CONF" "$SELF" ${AAFILE:+"$AAFILE"}; do
		recorded "$f" || continue
		trusted_chain "$(dirname "$f")"
		if [ -L "$f" ]; then
			warn "$f is now a symbolic link; it will be left alone"
		elif [ -e "$f" ] && [ ! -f "$f" ]; then
			warn "$f is not a regular file; it will be left alone"
		fi
	done
	if [ "$PURGE" = 1 ]; then
		# The run dir comes from the record, never from this caller's
		# environment (XDG_RUNTIME_DIR may differ from the install's).
		[ -n "$rec_rundir" ] || die "the install record names no run dir (an older installer wrote it), so --purge cannot tell which one the daemon used; re-run the installer once to update the record, or use --uninstall without --purge"
		if [ "$STAGED" = 1 ]; then
			case "$rec_rundir/" in
			"$PREFIX"/*) ;;
			*) die "the staged install's daemon (--runtime-unit) used the live run dir $rec_rundir, which a real install shares; --purge would clean it. Use --uninstall without --purge, then remove $PREFIX by hand" ;;
			esac
		fi
		RUNDIR=$rec_rundir
		run_dir_check
		trusted_chain "$(dirname "$DATADIR")"
		# The data dir goes recursively only with --purge-data, or when the
		# record says this script created it and it is still that inode.
		DATA_RM=0
		if [ -d "$DATADIR" ] && [ ! -L "$DATADIR" ]; then
			if [ "$PURGE_DATA" = 1 ]; then
				DATA_RM=1
			elif [ -n "$data_created" ] && [ "$(stat -c %d:%i "$DATADIR")" = "$data_created" ]; then
				DATA_RM=1
			fi
		elif [ "$PURGE_DATA" = 1 ] && [ -L "$DATADIR" ]; then
			purge_check
		fi
		if [ "$DATA_RM" = 1 ]; then purge_check; fi
	fi

	if [ "$LIVE" = 1 ] && recorded "$UNIT" && [ -f "$UNIT" ] && [ ! -L "$UNIT" ]; then
		if [ "$MODE" = root ] && have_systemd_system; then
			rt=; [ "$RUNTIME_UNIT" = 1 ] && rt=--runtime
			systemctl disable $rt --now "$SVC" >/dev/null 2>&1 || warn "could not stop $SVC"
		elif [ "$MODE" = user ] && have_user_bus; then
			systemctl --user disable --now "$SVC" >/dev/null 2>&1 || warn "could not stop the $SVC user unit"
		fi
	fi
	# From here to release_lock, --purge holds the daemon lock.
	if [ "$PURGE" = 1 ]; then take_lock; fi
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
	if [ "$LIVE" = 1 ] && [ "$MODE" = root ] && have_systemd_system; then
		systemctl daemon-reload >/dev/null 2>&1 || true
		systemctl reset-failed "$SVC" >/dev/null 2>&1 || true
	elif [ "$LIVE" = 1 ] && [ "$MODE" = user ] && have_user_bus; then
		systemctl --user daemon-reload >/dev/null 2>&1 || true
		systemctl --user reset-failed "$SVC" >/dev/null 2>&1 || true
	fi
	# The sandbox user goes with the install, and the group with --purge, but
	# only if this script made them and they still have the recorded ids. A
	# failed removal keeps the claim and the record (ACCT_FAIL stops --purge
	# from deleting the data dir that holds it), so a re-run can finish.
	ACCT_FAIL=0
	if [ "$ACCOUNTS" = 1 ] && [ "$sandbox_created" = 1 ]; then
		cur=$(user_ids "$SANDBOX_USER")
		if [ -z "$cur" ]; then
			sandbox_created= sandbox_uid= sandbox_gid=
		elif [ -z "$sandbox_uid" ] || [ -z "$sandbox_gid" ]; then
			warn "not removing user $SANDBOX_USER: the record has no uid/gid for it; remove it by hand if it is yours"
			sandbox_created= sandbox_uid= sandbox_gid=
		elif [ "$cur" != "$sandbox_uid $sandbox_gid" ]; then
			warn "not removing user $SANDBOX_USER: it has uid/gid $cur, not the recorded $sandbox_uid $sandbox_gid (someone else's account now)"
			sandbox_created= sandbox_uid= sandbox_gid=
		else
			if command -v userdel >/dev/null 2>&1; then _ud=userdel; else _ud=deluser; fi
			if "$_ud" "$SANDBOX_USER"; then
				sandbox_created= sandbox_uid= sandbox_gid=
				say "removed user $SANDBOX_USER (uid $cur)"
			else
				warn "could not remove user $SANDBOX_USER (processes still running as it?); the record keeps it"
				ACCT_FAIL=1 RC=1
			fi
		fi
	fi
	if [ "$PURGE" = 1 ] && [ "$ACCOUNTS" = 1 ] && [ "$group_created" = 1 ]; then
		cur=$(group_id pelican)
		if [ -z "$cur" ]; then
			group_created= group_gid=
		elif [ "$cur" != "$group_gid" ]; then
			warn "not removing group pelican: it has gid $cur, not the recorded ${group_gid:-(none)}"
			group_created= group_gid=
		else
			if command -v groupdel >/dev/null 2>&1; then _gd=groupdel; else _gd=delgroup; fi
			if "$_gd" pelican; then
				group_created= group_gid=
				say "removed group pelican (gid $cur)"
			else
				warn "could not remove group pelican; the record keeps it"
				ACCT_FAIL=1 RC=1
			fi
		fi
	fi
	# The pelican subuid/subgid entry goes with --purge, only if the record
	# says this script added exactly that line.
	if [ "$PURGE" = 1 ] && [ "$MODE" = root ] && [ -n "$subid_created" ]; then subid_purge; fi
	conf_kept=0
	if recorded "$CONF" && { [ -e "$CONF" ] || [ -L "$CONF" ]; }; then
		if [ ! -L "$CONF" ] && [ -f "$CONF" ] && { [ "$PURGE" = 1 ] || [ "$config_sum" = "$(sum "$CONF")" ]; }; then
			rm_recorded "$CONF"
		else
			conf_kept=1
			say "kept $CONF (changed since install; --purge removes it)"
		fi
	elif [ -e "$CONF" ]; then
		say "kept $CONF (not installed by this script)"
	fi
	# A kept config loses the uid_range line this script added to it.
	if [ "$PURGE" = 1 ] && [ -e "$CONF" ]; then config_range_purge; fi
	if [ "$PURGE" = 1 ]; then purge_runtime; fi
	PURGED=0
	if [ "$PURGE" = 1 ] && [ "$ACCT_FAIL" = 1 ]; then
		warn "kept $DATADIR: it holds the install record, which still lists accounts to remove; re-run --uninstall --purge"
	elif [ "$PURGE" = 1 ] && [ "$FAILED" = 1 ]; then
		warn "kept $DATADIR: a removal above failed, and it holds the install record a re-run needs; fix that and re-run --uninstall --purge"
	elif [ "$PURGE" = 1 ]; then
		# The recorded-inode match was taken before the service stopped:
		# verify it again right before the removal.
		if [ "$DATA_RM" = 1 ] && [ "$PURGE_DATA" != 1 ] && [ -d "$DATADIR" ] &&
			[ "$(stat -c %d:%i "$DATADIR")" != "$data_created" ]; then
			DATA_RM=0
			warn "$DATADIR is no longer the directory this script created; not removing it"
		fi
		if [ "$DATA_RM" = 1 ]; then
			if purge_data; then PURGED=1; fi
		elif [ -d "$DATADIR" ]; then
			say "kept $DATADIR: the install record does not show this script created it; --purge-data removes it"
		fi
	fi
	# The kept copy of this script stays while a record does, so a later
	# --uninstall --purge can run from it; otherwise it goes too.
	self_kept=0
	if [ "$PURGED" = 0 ] && [ -d "$DATADIR" ] && [ -n "$PARSED" ] && recorded "$SELF" && [ -f "$SELF" ] && [ ! -L "$SELF" ]; then
		self_kept=1
	elif recorded "$SELF"; then
		rm_recorded "$SELF"
	fi
	if [ "$PURGED" = 0 ] && [ -d "$DATADIR" ] && [ -n "$PARSED" ]; then
		# Rewrite the record to what is left, so a later uninstall never
		# removes files someone else put at the same paths.
		{
			printf '# pelican install state; read by install.sh --uninstall\n'
			printf '%s\n' "$dirs" | while IFS= read -r d; do
				if [ -n "$d" ] && [ -d "$d" ]; then printf 'dir %s\n' "$d"; fi
			done
			if [ "$conf_kept" = 1 ]; then printf 'file %s\nconfig_sum %s\n' "$CONF" "$config_sum"; fi
			# Recorded files that could not be removed stay recorded.
			printf '%s' "$KEEPFILES" | while IFS= read -r f; do
				if [ -n "$f" ] && [ "$f" != "$SELF" ] && { [ "$f" != "$CONF" ] || [ "$conf_kept" = 0 ]; }; then printf 'file %s\n' "$f"; fi
				if [ "$f" = "$CONF" ] && [ "$conf_kept" = 0 ] && [ -n "$config_sum" ]; then printf 'config_sum %s\n' "$config_sum"; fi
			done
			if [ -n "$rec_rundir" ]; then printf 'rundir %s\n' "$rec_rundir"; fi
			if [ -n "$data_created" ]; then printf 'data_created %s\n' "$data_created"; fi
			# The uid_range line still in a kept config stays recorded, so
			# a later --uninstall --purge can take it out.
			if [ -n "$conf_range_added" ] && [ "$range_purged" = 0 ] && [ -e "$CONF" ]; then
				printf 'config_range_added %s\n' "$conf_range_added"
				if [ "$conf_section_added" = 1 ]; then printf 'config_section_added 1\n'; fi
				if [ -n "$conf_range_orig" ]; then printf 'config_range_orig %s\n' "$conf_range_orig"; fi
			fi
			if [ "$self_kept" = 1 ]; then printf 'file %s\n' "$SELF"; fi
			if [ -n "$subid_created" ]; then
				printf 'subid_created %s\n' "$subid_created"
				if [ "$subuid_newfile" = 1 ]; then printf 'subuid_newfile 1\n'; fi
				if [ "$subgid_newfile" = 1 ]; then printf 'subgid_newfile 1\n'; fi
			fi
			if [ "$group_created" = 1 ]; then
				printf 'group_created 1\n'
				if [ -n "$group_gid" ]; then printf 'group_gid %s\n' "$group_gid"; fi
			fi
			if [ "$sandbox_created" = 1 ]; then
				printf 'sandbox_user_created 1\n'
				if [ -n "$sandbox_uid" ]; then printf 'sandbox_uid %s\nsandbox_gid %s\n' "$sandbox_uid" "$sandbox_gid"; fi
			fi
		} >"$WORK/state"
		put "$WORK/state" "$STATE" 0644
		[ "$PURGE" = 1 ] || say "kept data in $DATADIR (--purge removes it)"
		[ "$self_kept" = 0 ] || say "kept $SELF; remove the rest later with: sh $SELF ${PREFIX:+--prefix $PREFIX }--uninstall --purge"
	fi
	release_lock
	# Remove only directories this script recorded creating (or take_lock
	# just made), deepest first, and only if empty.
	printf '%s\n%s\n' "$dirs" "$NEWDIRS" | awk 'NF && !seen[$0]++ { print length($0) " " $0 }' | sort -rn | cut -d' ' -f2- >"$WORK/dirs"
	while IFS= read -r d; do rm_dir "$d"; done <"$WORK/dirs"
	# --purge never deletes what it did not install there (API key files,
	# an edited config, extensions): say what stayed and why (jf2-root2).
	if [ "$PURGE" = 1 ] && [ -d "$CONFDIR" ] && [ ! -L "$CONFDIR" ]; then
		_left=$(cd "$CONFDIR" 2>/dev/null && ls -A 2>/dev/null | head -n 20 | tr '\n' ' ')
		if [ -n "$_left" ]; then
			say "kept $CONFDIR (config and API keys: ${_left% }); --purge removes only files this script installed; remove it by hand if you want them gone: rm -r $CONFDIR"
		else
			say "kept $CONFDIR (empty, not created by this script); remove it by hand if you want: rmdir $CONFDIR"
		fi
	fi
	# The install record and --purge cover $DATADIR only (jf2-root2 r1).
	if [ -n "$CFG_DATADIR" ]; then
		say "left $CFG_DATADIR alone (runtime.data_dir in $CONF): this script neither created nor records it, so --purge/--purge-data do not touch it; remove it by hand once its instances are no longer needed"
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
if [ "$STAGED" = 1 ] && [ "$RUNTIME_UNIT" = 1 ]; then
	say "staged $MODE install of $VERSION under $PREFIX, with runtime unit $UNIT (no groupadd or AppArmor load)"
elif [ "$STAGED" = 1 ]; then
	say "staged $MODE install of $VERSION under $PREFIX (no systemctl, groupadd or AppArmor load)"
else
	say "$MODE install of $VERSION"
fi

load_state
OLD_DIRS=$(state_get dir)
OLD_FILES=$(state_get file)
NEWFILES=
CONFIG_SUM=$(state_get config_sum)
GROUP_CREATED=$(state_get group_created)
GROUP_GID=$(state_get group_gid)
SANDBOX_CREATED=$(state_get sandbox_user_created)
SANDBOX_UID=$(state_get sandbox_uid)
SANDBOX_GID=$(state_get sandbox_gid)
# The record names the one run dir --uninstall --purge cleans. A rootless run
# dir follows XDG_RUNTIME_DIR, so a re-install from another environment
# would leave two candidates: refuse instead of guessing.
OLD_RUNDIR=$(state_get rundir)
OLD_DATA_CREATED=$(state_get data_created)
DATA_CREATED=$OLD_DATA_CREATED
SUBID_CREATED=$(state_get subid_created)
SUBUID_NEWFILE=$(state_get subuid_newfile)
SUBGID_NEWFILE=$(state_get subgid_newfile)
CONF_RANGE_ADDED=$(state_get config_range_added)
CONF_SECTION_ADDED=$(state_get config_section_added)
CONF_RANGE_ORIG=$(state_get config_range_orig)
if [ -n "$OLD_RUNDIR" ] && [ "$OLD_RUNDIR" != "$RUNDIR" ]; then
	die "the install record says the daemon's run dir is $OLD_RUNDIR, but this run resolves $RUNDIR (XDG_RUNTIME_DIR or --runtime-unit differs); re-run with the same environment and flags, or uninstall first"
fi

# Record what we did, for --uninstall. Written right after an account is
# created (so a failure later in the run never orphans it) and at the end.
state_body() {
	printf '# pelican install state; read by install.sh --uninstall\n'
	printf '%s\n%s\n' "$OLD_DIRS" "$NEWDIRS" | awk 'NF && !seen[$0]++ { print "dir " $0 }'
	# Files from earlier runs stay recorded while they still exist.
	printf '%s\n' "$OLD_FILES" | while IFS= read -r f; do
		if [ -n "$f" ] && { [ -e "$f" ] || [ -L "$f" ]; }; then printf '%s\n' "$f"; fi
	done >"$WORK/oldfiles"
	printf '%s' "$NEWFILES" | cat "$WORK/oldfiles" - | awk 'NF && !seen[$0]++ { print "file " $0 }'
	[ -n "$CONFIG_SUM" ] && printf 'config_sum %s\n' "$CONFIG_SUM"
	if [ -n "$CONF_RANGE_ADDED" ]; then
		printf 'config_range_added %s\n' "$CONF_RANGE_ADDED"
		if [ "$CONF_SECTION_ADDED" = 1 ]; then printf 'config_section_added 1\n'; fi
		if [ -n "$CONF_RANGE_ORIG" ]; then printf 'config_range_orig %s\n' "$CONF_RANGE_ORIG"; fi
	fi
	printf 'rundir %s\n' "$RUNDIR"
	if [ -n "$DATA_CREATED" ]; then printf 'data_created %s\n' "$DATA_CREATED"; fi
	if [ "$GROUP_CREATED" = 1 ] && [ -n "$GROUP_GID" ]; then printf 'group_created 1\ngroup_gid %s\n' "$GROUP_GID"; fi
	if [ "$SANDBOX_CREATED" = 1 ] && [ -n "$SANDBOX_UID" ]; then
		printf 'sandbox_user_created 1\nsandbox_uid %s\nsandbox_gid %s\n' "$SANDBOX_UID" "$SANDBOX_GID"
	fi
	if [ -n "$SUBID_CREATED" ]; then
		printf 'subid_created %s\n' "$SUBID_CREATED"
		if [ "$SUBUID_NEWFILE" = 1 ]; then printf 'subuid_newfile 1\n'; fi
		if [ "$SUBGID_NEWFILE" = 1 ]; then printf 'subgid_newfile 1\n'; fi
	fi
	printf 'version %s\n' "$VERSION"
}
write_state() {
	state_body >"$WORK/state"
	put "$WORK/state" "$STATE" 0644
}

mkd "$BINDIR"
# An upgrade keeps any mode on the binary that grants no more than 0755, and
# its group (the AppArmor note suggests chgrp pelican + chmod 0750), so
# reinstalling never widens who may use it. A wider mode is reset to 0755.
BIN_MODE=0755 BIN_GID=0
trusted_chain "$BINDIR"
leaf_ok "$BIN"
if [ -f "$BIN" ]; then
	old_mode=$(stat -c %a "$BIN") || die "cannot stat $BIN"
	if [ $((0$old_mode & ~0755)) = 0 ]; then
		BIN_MODE=0$old_mode BIN_GID=$(stat -c %g "$BIN")
		[ "$BIN_MODE" = 0755 ] || say "keeping mode $BIN_MODE and group $BIN_GID on $BIN"
	else
		say "resetting mode $old_mode on $BIN to 0755"
	fi
fi
# An upgrade (a different binary over an existing one) restarts a running
# service below, so the daemon never keeps running the old code.
BIN_CHANGED=0
if [ -f "$BIN" ] && ! cmp -s "$SRC_BIN" "$BIN"; then BIN_CHANGED=1; fi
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
trusted_chain "$DATADIR"
# Whether this script created the data dir, as its device:inode. Only then
# may --purge remove it recursively; a dir that was already there (or a
# record whose claim no longer matches the dir) needs --purge-data.
data_id=$(stat -c %d:%i "$DATADIR") || die "cannot stat $DATADIR"
if printf '%s\n' "$NEWDIRS" | grep -qxF "$DATADIR"; then
	DATA_CREATED=$data_id
elif [ -n "$OLD_DATA_CREATED" ] && [ "$OLD_DATA_CREATED" = "$data_id" ]; then
	DATA_CREATED=$OLD_DATA_CREATED
else
	DATA_CREATED=
	say "$DATADIR already existed: --uninstall --purge keeps it (--purge-data removes it)"
fi
if [ "$MODE" = root ]; then
	chmod 0750 "$DATADIR"
	if [ "$ACCOUNTS" = 1 ]; then
		# A claim on an account whose ids no longer match is dropped: the
		# account this script made is gone and the name belongs to someone else.
		cur=$(group_id pelican)
		if [ "$GROUP_CREATED" = 1 ] && [ -n "$cur" ] && [ "$cur" != "$GROUP_GID" ]; then
			warn "group pelican has gid $cur, not the recorded ${GROUP_GID:-(none)}; it is no longer recorded as created by this script"
		fi
		if [ "$GROUP_CREATED" = 1 ] && [ "$cur" != "$GROUP_GID" ]; then GROUP_CREATED= GROUP_GID=; fi
		if [ -z "$cur" ]; then
			if command -v groupadd >/dev/null 2>&1; then
				groupadd --system pelican || die "could not create group pelican"
			else
				addgroup -S pelican || die "could not create group pelican"
			fi
			GROUP_GID=$(group_id pelican)
			[ -n "$GROUP_GID" ] || die "group pelican was created but cannot be looked up"
			GROUP_CREATED=1
			write_state
			say "created group pelican (gid $GROUP_GID; members may use the daemon socket)"
		fi
		trusted_chain "$DATADIR"
		chgrp pelican "$DATADIR"
		cur=$(user_ids "$SANDBOX_USER")
		if [ "$SANDBOX_CREATED" = 1 ] && [ -n "$cur" ] && [ "$cur" != "$SANDBOX_UID $SANDBOX_GID" ]; then
			warn "user $SANDBOX_USER has uid/gid $cur, not the recorded ${SANDBOX_UID:-(none)} ${SANDBOX_GID:-}; it is no longer recorded as created by this script"
		fi
		if [ "$SANDBOX_CREATED" = 1 ] && [ "$cur" != "$SANDBOX_UID $SANDBOX_GID" ]; then SANDBOX_CREATED= SANDBOX_UID= SANDBOX_GID=; fi
		if [ -z "$cur" ]; then
			NOLOGIN=
			for c in /usr/sbin/nologin /sbin/nologin /bin/false; do
				if [ -x "$c" ]; then NOLOGIN=$c; break; fi
			done
			[ -n "$NOLOGIN" ] || NOLOGIN=/bin/false
			if command -v useradd >/dev/null 2>&1; then
				useradd --system --no-create-home --home-dir /nonexistent \
					--shell "$NOLOGIN" --user-group "$SANDBOX_USER" ||
					die "could not create user $SANDBOX_USER"
			else
				adduser -S -D -H -h /nonexistent -s "$NOLOGIN" "$SANDBOX_USER" ||
					die "could not create user $SANDBOX_USER"
			fi
			cur=$(user_ids "$SANDBOX_USER")
			[ -n "$cur" ] || die "user $SANDBOX_USER was created but cannot be looked up"
			SANDBOX_UID=${cur% *} SANDBOX_GID=${cur#* } SANDBOX_CREATED=1
			write_state
			say "created user $SANDBOX_USER (uid $SANDBOX_UID; unprivileged; instances run as it; no login, no home)"
		fi
	fi
else
	chmod 0700 "$DATADIR"
fi
say "data in $DATADIR"

# Root: a pelican entry in subuid and subgid, so every full-rung instance gets
# its own host uid/gid; the config names it when that is safe.
if [ "$MODE" = root ]; then
	subid_install
	if [ -n "$SUBID_CREATED" ]; then config_set_range; fi
fi

# Keep a copy of this script, so --uninstall needs no release tree. As root
# it goes to /usr/local/share/pelican; a user install keeps it in its data dir.
if [ -f "$0" ]; then
	mkd "$SHAREDIR"
	put "$0" "$SELF" 0644
	NEWFILES="$NEWFILES$SELF$NL"
else
	warn "cannot find this script as a file ($0); not keeping a copy for --uninstall"
fi

# systemd unit
UNIT_INSTALLED=0
if [ "$RUNTIME_UNIT" = 1 ] && { [ "$SYSTEMD" = 0 ] || ! have_systemd_system; }; then
	die "--runtime-unit needs a running systemd (and no --no-systemd)"
fi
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

write_state

# start_unit [--user]: enable --now, then poll the unit until it has been
# active, with the same main PID and no restart, for PELICAN_START_SETTLE
# seconds (default 3), or give up at PELICAN_START_WAIT seconds (default 15).
# The daemon is Type=simple until it sends READY=1, so systemd calls it active
# as soon as it forks; only a settled state shows it did not crash.
START_RC=0
start_unit() {
	_sc=${1:-} _rt=
	[ "$RUNTIME_UNIT" = 1 ] && _rt=--runtime
	if ! systemctl $_sc enable $_rt --now "$SVC"; then
		warn "systemctl ${_sc:+$_sc }enable${_rt:+ $_rt} --now $SVC failed"
		START_RC=1
		return 0
	fi
	# PELICAN_START_WAIT bounds the whole wait: settling and health check.
	_deadline=${PELICAN_START_WAIT:-15} _settle=${PELICAN_START_SETTLE:-3}
	START_T0=$(date +%s)
	_streak=0 _pid0= _r0=
	while :; do
		_show=$(systemctl $_sc show -p ActiveState -p NRestarts -p MainPID "$SVC" 2>/dev/null) || _show=
		_st=$(printf '%s\n' "$_show" | sed -n 's/^ActiveState=//p')
		_nr=$(printf '%s\n' "$_show" | sed -n 's/^NRestarts=//p')
		_pid=$(printf '%s\n' "$_show" | sed -n 's/^MainPID=//p')
		[ -n "$_r0" ] || _r0=${_nr:-0}
		case "$_st" in
		active)
			if [ "${_nr:-0}" != "$_r0" ]; then _why="it restarted"; break; fi
			if [ "$_pid" = "$_pid0" ]; then _streak=$((_streak + 1)); else _streak=1 _pid0=$_pid; fi
			if [ "$_streak" -gt "$_settle" ]; then
				say "$SVC is enabled and active"
				health_check
				return 0
			fi
			;;
		failed | inactive) _why="it is $_st"; break ;;
		"") _why="systemctl show gave no state"; break ;;
		*) _streak=0 ;;
		esac
		if [ $(($(date +%s) - START_T0)) -ge "$_deadline" ]; then _why="not settled active after ${_deadline}s (state: $_st)"; break; fi
		sleep 1
	done
	warn "$SVC did not stay running: $_why; see: systemctl ${_sc:+$_sc }status $SVC"
	warn "and: journalctl ${_sc:+$_sc }-u $SVC -n 50"
	START_RC=1
}

# health_check: a unit that stays up is not yet a working daemon. Ask it
# (`pelican status --json` on the run dir's socket, within what is left of
# PELICAN_START_WAIT since start_unit began): no answer, or `launch.ok`
# false (full instance launches are refused: an unusable uid range, a
# failed startup launch probe), fails the install with the reason. Other
# degraded notes are passed on as warnings.
START_T0=
health_check() {
	# PELICAN_START_HEALTH=0: skip (a stand-in service manager that runs no daemon).
	if [ "${PELICAN_START_HEALTH:-1}" = 0 ]; then say "skipped the daemon health check (PELICAN_START_HEALTH=0)"; return 0; fi
	_hend=$((${START_T0:-$(date +%s)} + ${PELICAN_START_WAIT:-15}))
	while :; do
		_left=$((_hend - $(date +%s)))
		[ "$_left" -ge 1 ] || _left=1
		[ "$_left" -le 10 ] || _left=10
		if command -v timeout >/dev/null 2>&1; then _hto="timeout $_left"; else _hto=; fi
		if _hout=$(PELICAN_SOCKET="$RUNDIR/pelican.sock" $_hto "$BIN" status --json 2>&1 </dev/null); then break; fi
		if [ "$(date +%s)" -ge "$_hend" ]; then
			warn "$SVC is running but its daemon does not answer \`pelican status\` on $RUNDIR/pelican.sock: $(printf '%s\n' "$_hout" | head -n 1)"
			START_RC=1
			return 0
		fi
		sleep 1
	done
	_hj=$(printf '%s' "$_hout" | tr -d '\n')
	# Degraded notes (strings of the "degraded" array) as warnings.
	printf '%s\n' "$_hj" | sed -n 's/.*"degraded"[ ]*:[ ]*\[\([^]]*\)\].*/\1/p' | sed 's/^[ ]*"//; s/"[ ]*$//; s/"[ ]*,[ ]*"/\n/g' |
		while IFS= read -r _l; do [ -z "$_l" ] || warn "daemon degraded: $_l"; done
	_hl=$(printf '%s\n' "$_hj" | sed -n 's/.*"launch"[ ]*:[ ]*{\([^}]*\)}.*/\1/p')
	case "$_hl" in
	*'"ok"'*true*)
		say "pelican status: daemon healthy (full launches work)"
		return 0
		;;
	"")
		warn "$SVC answers, but \`pelican status --json\` has no launch field: $(printf '%s\n' "$_hout" | head -n 1)"
		START_RC=1
		return 0
		;;
	esac
	_hr=$(printf '%s\n' "$_hl" | sed -n 's/.*"reason"[ ]*:[ ]*"\(.*\)"[ ]*$/\1/p')
	warn "the daemon refuses every full-rung instance launch: ${_hr:-no reason given}"
	case "$_hr" in
	"uid range"*) warn "the uid range is unusable; fix security.uid_range (or the pelican entry of /etc/subuid and /etc/subgid) and restart $SVC" ;;
	*) warn "see \`pelican doctor\` and: journalctl -u $SVC -n 50" ;;
	esac
	START_RC=1
}

# restart_if_upgraded [--user]: after a binary upgrade, restart the service
# only if it is running (try-restart never starts a stopped unit).
restart_if_upgraded() {
	[ "$BIN_CHANGED" = 1 ] || return 0
	if systemctl ${1:-} try-restart "$SVC"; then
		say "binary changed: restarted $SVC if it was running"
	else
		warn "systemctl ${1:+$1 }try-restart $SVC failed; restart it by hand"
		START_RC=1
	fi
}

# Start, or say how.
if [ "$LIVE" = 0 ]; then
	[ "$START" = 1 ] && say "--start ignored for a staged install (see --runtime-unit)"
elif [ "$UNIT_INSTALLED" = 1 ] && [ "$MODE" = root ]; then
	systemctl daemon-reload
	restart_if_upgraded
	if [ "$START" = 1 ]; then
		start_unit
	elif [ "$RUNTIME_UNIT" = 1 ]; then
		say "start it with: systemctl enable --runtime --now $UNIT_NAME"
	else
		say "start it with: systemctl enable --now $UNIT_NAME"
	fi
elif [ "$UNIT_INSTALLED" = 1 ]; then
	systemctl --user daemon-reload
	restart_if_upgraded --user
	if [ "$START" = 1 ]; then
		start_unit --user
	else
		say "start it with: systemctl --user enable --now $UNIT_NAME"
	fi
	if command -v loginctl >/dev/null 2>&1 &&
		! loginctl show-user "$(id -un)" -p Linger 2>/dev/null | grep -q 'Linger=yes'; then
		say "to keep it running after you log out, an admin runs once:"
		say "    sudo loginctl enable-linger $(id -un)"
	fi
else
	if [ "$START" = 1 ]; then
		warn "--start needs a systemd unit (systemd running, a user bus for a user install, no --no-systemd); not started"
		START_RC=1
	fi
	foreground_hint
fi

if [ "$MODE" = user ]; then
	case ":$CALLER_PATH:" in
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
if [ -f "$SELF" ]; then
	if [ "$MODE" = root ] && [ "$STAGED" = 0 ]; then _su="sudo "; else _su=; fi
	say "uninstall later with: ${_su}sh $SELF ${PREFIX:+--prefix $PREFIX }--uninstall [--purge]"
fi
[ "$START_RC" = 0 ] && say "done. Check the host with: $BIN doctor"
if [ "$START_RC" != 0 ]; then
	warn "installed, but the service is not running or not healthy (see above)"
	exit 1
fi
