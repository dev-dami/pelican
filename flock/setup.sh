#!/bin/sh
# flock setup: puts a friendly front door in front of pelican.
#
#   sudo sh setup.sh                  # do everything, ask for an AI key once
#   sudo sh setup.sh --dry-run        # say what each step would do, change nothing
#
# POSIX sh. Idempotent: run it as often as you like; every step checks first.
set -eu

PROG=flock-setup
SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

# ---- output -----------------------------------------------------------------
say()  { printf '%s\n' "$*"; }
# now: seconds with a fraction when date can say so (GNU), whole seconds if not.
now() { date +%s.%N 2>/dev/null | grep -E '^[0-9]+\.[0-9]+$' || date +%s; }
elapsed() { awk -v a="$1" -v b="$(now)" 'BEGIN { printf "%.1f", b - a }'; }
step() { STEP_NAME=$*; STEP_T0=$(now); printf '\n==> %s\n' "$*"; }
ok()   { printf '    ok: %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf '%s: warning: %s\n' "$PROG" "$*" >&2; }
die()  { printf '\n%s: %s\n' "$PROG" "$*" >&2; exit 1; }
took() {
	t=$(elapsed "$STEP_T0")
	printf '    took %ss\n' "${t%.*}"
	record_time "$STEP_NAME" "$t"
}
# record_time <name> <seconds>: one line per step in $TIMES_FILE (set up below
# once there is a work directory). Safe from background jobs: one short append.
record_time() { [ -n "${TIMES_FILE:-}" ] && printf '%s\t%s\n' "$2" "$1" >>"$TIMES_FILE"; return 0; }

usage() {
	cat <<'EOF'
Usage: sh setup.sh [options]

Installs pelican (the sandbox) and flock (the friendly layer on top) and adds
a login that drops straight into a plain-language menu.

Options:
  --dry-run           print every step and change nothing
  --desktop           also install the screen tools (sway, foot, grim, wtype,
                      wayvnc, xkb-data, fonts-dejavu-core)
  --ssh               write the sshd drop-in for the helper login (checked with
                      `sshd -t`, rolled back if the check fails)
  --user NAME         the login to create (default: helper)
  --ssh-key FILE      copy FILE into that login's authorized_keys
  --key-file FILE     read the AI key from FILE instead of asking
  --skip-key          leave the AI key for later: helpers still start, but
                      asking one anything has to wait for a key
  --provider NAME     claude (default), openai or deepseek
  --host-ip IP        print this address in the final hint
  --timings           print how long each step took, and which ones overlapped
  --sequential        run the steps one after another (no overlap; for comparing)
  --from-source       build pelican from source even if a release could be
                      downloaded
  --prerelease        take a pelican pre-release if that is all there is. Every
                      alpha tag is older than the current release, so this is
                      only for trying one out
  -h, --help          show this help

Environment: FLOCK_KEY (the AI key), PELICAN_SRC (a pelican source tree),
FLOCK_HOST_IP, PELICAN (a pelican binary to use), PELICAN_VERSION (the release
to download; default: the newest release that is not a pre-release, else 0.1.1).
EOF
}

# ---- arguments --------------------------------------------------------------
DRY=0 DESKTOP=0 SSH=0 SKIP_KEY=0 TIMINGS=0 SEQ=0 FROM_SOURCE=0 PRERELEASE=0
HELPER_USER=helper
SSH_KEY= KEY_FILE= PROVIDER=claude HOST_IP=
PELICAN_SRC=${PELICAN_SRC:-}
BIN=${PELICAN:-}

need_val() { [ $# -ge 2 ] || die "$1 needs a value"; }
while [ $# -gt 0 ]; do
	case $1 in
	--dry-run) DRY=1 ;;
	--desktop) DESKTOP=1 ;;
	--ssh) SSH=1 ;;
	--timings) TIMINGS=1 ;;
	--sequential) SEQ=1 ;;
	--from-source) FROM_SOURCE=1 ;;
	--prerelease) PRERELEASE=1 ;;
	--user) need_val "$@"; HELPER_USER=$2; shift ;;
	--user=*) HELPER_USER=${1#--user=} ;;
	--ssh-key) need_val "$@"; SSH_KEY=$2; shift ;;
	--ssh-key=*) SSH_KEY=${1#--ssh-key=} ;;
	--key-file) need_val "$@"; KEY_FILE=$2; shift ;;
	--key-file=*) KEY_FILE=${1#--key-file=} ;;
	--skip-key) SKIP_KEY=1 ;;
	--provider) need_val "$@"; PROVIDER=$2; shift ;;
	--provider=*) PROVIDER=${1#--provider=} ;;
	--host-ip) need_val "$@"; HOST_IP=$2; shift ;;
	--host-ip=*) HOST_IP=${1#--host-ip=} ;;
	-h | --help) usage; exit 0 ;;
	*) printf '%s: unknown option %s\n\n' "$PROG" "$1" >&2; usage >&2; exit 64 ;;
	esac
	shift
done
case $PROVIDER in claude | openai | deepseek) ;; *) die "--provider must be claude, openai or deepseek" ;; esac
case $HELPER_USER in
'' | [!a-z]*) die "--user must be a plain lowercase name, got '$HELPER_USER'" ;;
*[!a-z0-9_-]*) die "--user must be a plain lowercase name, got '$HELPER_USER'" ;;
esac

T_START=$(now)
# Where background jobs leave their logs, results and timings. Always removed.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/flock-setup.XXXXXX") || die "cannot make a work directory"
# kill_tree <pid>: the process and everything it started (a background step runs
# commands of its own, and they would carry on after a plain kill of the step).
kill_tree() {
	for c in $(pgrep -P "$1" 2>/dev/null); do kill_tree "$c"; done
	kill -TERM "$1" 2>/dev/null || true
}
# stop_jobs: steps still running when setup ends early are stopped and waited for
# before anything they use is removed, so none keeps changing the host, and the
# next run cannot overlap with one.
stop_jobs() {
	for pf in "$WORK"/*.pid; do
		[ -f "$pf" ] || continue
		jp=$(cat "$pf" 2>/dev/null) || continue
		[ -n "$jp" ] || continue
		kill_tree "$jp"
		i=0
		while [ "$i" -lt 50 ] && kill -0 "$jp" 2>/dev/null; do
			i=$((i + 1))
			sleep 0.1
		done
		if kill -0 "$jp" 2>/dev/null; then
			kill -KILL "$jp" 2>/dev/null || true
		fi
		wait "$jp" 2>/dev/null || true
		rm -f "$pf"
	done
}
cleanup() { stop_jobs; rm -rf "$WORK"; }
trap cleanup EXIT
trap 'exit 130' INT TERM
TIMES_FILE=$WORK/times
JOBS=
# Overlap needs real work to run; a dry run only talks, so it stays in order.
if [ "$DRY" = 1 ]; then SEQ=1; fi

# ---- jobs: steps that run side by side ---------------------------------------
# bg_start <name> <function>: run the function in the background, its words
# going to a log. bg_join <name>: wait for it, show its words, stop if it failed.
# With --sequential (or a dry run) bg_start just runs the function in place and
# bg_join does nothing, so there is one code path and one order to reason about.
bg_start() {
	job=$1
	JOBS="$JOBS $job"
	if [ "$SEQ" = 1 ]; then
		"$2"
		return 0
	fi
	(
		trap - EXIT INT TERM # a subshell must not run the parent's cleanup on its way out
		t0=$(now)
		set +e
		( trap - EXIT INT TERM; set -e; "$2" ) >"$WORK/$job.log" 2>&1
		rc=$?
		record_time "(in parallel) $job" "$(elapsed "$t0")"
		printf '%s\n' "$rc" >"$WORK/$job.rc"
	) &
	printf '%s\n' "$!" >"$WORK/$job.pid"
}
bg_join() {
	job=$1
	[ "$SEQ" = 1 ] && return 0
	[ -f "$WORK/$job.pid" ] || return 0
	wait "$(cat "$WORK/$job.pid")" 2>/dev/null || true
	rm -f "$WORK/$job.pid"
	[ -f "$WORK/$job.log" ] && cat "$WORK/$job.log"
	rc=$(cat "$WORK/$job.rc" 2>/dev/null || echo 1)
	[ "$rc" = 0 ] || die "$job did not finish (see the messages above)"
	return 0
}
# Wait for everything still running; used when a step fails and on the way out.
bg_join_all() { for j in $JOBS; do bg_join "$j"; done; JOBS=; }

# print_timings: the table --timings asks for.
print_timings() {
	[ "$TIMINGS" = 1 ] || return 0
	say ""
	say "Timings (seconds):"
	if [ -s "$TIMES_FILE" ]; then
		awk -F'\t' '{ printf "  %7.1f  %s\n", $1, $2 }' "$TIMES_FILE"
	fi
	say "  -------"
	say "  $(elapsed "$T_START")  wall clock for the whole run"
	say "  Lines marked (in parallel) ran at the same time as other steps, so they are"
	say "  not added up: the wall clock is what you waited."
}

if [ "$DRY" = 1 ]; then
	say "flock setup, dry run: I will describe every step and change nothing."
else
	say "flock setup. This takes a couple of minutes; it is safe to run again."
fi

# The pelican source tree this directory lives in supplies the pieces only it has (its
# install.sh, and contrib/desktop for the screen). An explicit PELICAN_SRC wins.
if [ -z "$PELICAN_SRC" ] && [ -f "$SELF_DIR/../build.zig" ]; then
	PELICAN_SRC=$SELF_DIR/..
fi
if [ -n "$PELICAN_SRC" ]; then
	note "pelican's source tree: $PELICAN_SRC"
fi

# ---- 1. this machine --------------------------------------------------------
check_platform() {
	step "Checking this machine"
	[ "$(uname -s)" = Linux ] || die "this needs Linux; $(uname -s) is not supported"
	kernel=$(uname -r)
	maj=${kernel%%.*}
	rest=${kernel#*.}
	min=${rest%%.*}
	case ${maj}${min} in
	'' | *[!0-9]*) die "cannot read the kernel version from '$kernel'" ;;
	esac
	if [ "$maj" -lt 6 ] || { [ "$maj" -eq 6 ] && [ "$min" -lt 5 ]; }; then
		die "this needs Linux 6.5 or newer and this machine runs $kernel: ask the host to upgrade the kernel first"
	fi
	ok "Linux $kernel"
	if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
		ok "cgroup v2 (the kernel's resource accounting) is mounted"
	else
		die "cgroup v2 is not mounted; pelican refuses to start without it (the default on Ubuntu 22.04 and newer)"
	fi
	case $(uname -m) in
	x86_64 | aarch64) ok "architecture $(uname -m)" ;;
	*) warn "architecture $(uname -m) is untested (x86_64 and aarch64 are the tested ones)" ;;
	esac
	[ "$(id -u)" = 0 ] || die "run this as root:  sudo sh setup.sh"
	took
}

# ---- 2. packages ------------------------------------------------------------
PKGS="busybox-static git ca-certificates"
if [ "$DESKTOP" = 1 ]; then
	PKGS="$PKGS sway grim wtype wayvnc foot xkb-data fonts-dejavu-core"
fi

# apt_lists_fresh: some package list under /var/lib/apt/lists is under six hours old.
apt_lists_fresh() {
	[ -n "$(find /var/lib/apt/lists -maxdepth 1 -type f -name '*Packages*' -mmin -360 2>/dev/null | sed -n '1p')" ]
}
apt_update_and_install() {
	apt-get update -q || die "apt-get update failed (no network, or apt is busy)"
	# shellcheck disable=SC2086 # a plain word list is the point here
	apt-get install -y -q --no-install-recommends $1 || die "could not install:$1"
}

pkg_present() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }

install_packages() {
	step "Making sure the small tools it needs are installed"
	[ -f /etc/debian_version ] || die "this step knows the Debian/Ubuntu package manager (`apt`); on another distribution install by hand: $PKGS"
	missing=
	for p in $PKGS; do pkg_present "$p" || missing="$missing $p"; done
	if [ -z "$missing" ]; then
		ok "all of them are already here ($PKGS)"
		took
		return 0
	fi
	note "to add:$missing"
	if [ "$DRY" = 1 ]; then
		note "would run: apt-get update"
		note "would run: apt-get install -y --no-install-recommends$missing"
		took
		return 0
	fi
	DEBIAN_FRONTEND=noninteractive
	export DEBIAN_FRONTEND
	# The package lists are skipped when they are under six hours old: on a host
	# that was just installed they are, and the update is most of a quarter minute.
	# If the install then cannot find a package, it updates once and tries again.
	if apt_lists_fresh; then
		note "package lists are fresh; not refreshing them"
		# shellcheck disable=SC2086
		apt-get install -y -q --no-install-recommends $missing >/dev/null 2>&1 ||
			{ note "that did not work with the old lists; refreshing them"; apt_update_and_install "$missing"; }
	else
		apt_update_and_install "$missing"
	fi
	for p in $missing; do
		pkg_present "$p" || die "the package manager said yes, but $p is still missing"
	done
	ok "installed$missing"
	took
}

# ---- 3. the pelican program -------------------------------------------------
# This step may run in the background, so what it finds goes to a file the
# caller reads afterwards (see read_binary).
save_binary() { printf "BIN='%s'\nREL_DIR='%s'\nPELICAN_SRC='%s'\n" "$BIN" "${REL_DIR:-}" "$PELICAN_SRC" >"$WORK/binary.env"; }
read_binary() { [ -f "$WORK/binary.env" ] && . "$WORK/binary.env"; return 0; }

# fetch_release: the release tarball, checked against sha256sums before anything
# in it is unpacked (the recipe in pelican's docs/INSTALL.md, "Quick install").
# Returns 1 for any reason it cannot, and the caller falls back to a source build.
PELICAN_REPO=${PELICAN_REPO:-dev-dami/pelican}
# The release this script knows to be the current one, for when GitHub has
# nothing newer to say. pelican's pre-release tags (v0.1.0-alpha.1 through
# v0.6.0-alpha.1) are all older than v0.1.1, the first release not marked
# pre-release (pelican's docs/ROADMAP.md, "Version numbers"), so "the newest
# tag" is not "the newest release": a pre-release is taken only for --prerelease.
PELICAN_STABLE=${PELICAN_STABLE:-0.1.1}

# release_version: which release to download, without its leading "v". An
# explicit PELICAN_VERSION wins, otherwise GitHub's /releases/latest, which is
# the newest release that is not a pre-release (and not a draft). With
# --prerelease the newest tag wins instead, whatever it is.
release_version() {
	if [ -n "${PELICAN_VERSION:-}" ]; then
		printf '%s\n' "$PELICAN_VERSION"
	elif [ "$PRERELEASE" = 1 ]; then
		gh release list --repo "$PELICAN_REPO" --limit 1 --json tagName --jq '.[0].tagName' 2>/dev/null
	else
		gh release view --repo "$PELICAN_REPO" --json tagName --jq '.tagName' 2>/dev/null
	fi | sed 's/^v//'
}

fetch_release() {
	command -v gh >/dev/null 2>&1 || { note "no gh here, so no release download"; return 1; }
	gh auth status >/dev/null 2>&1 || { note "gh is not signed in, so no release download (the repository is private)"; return 1; }
	ver=$(release_version)
	case $ver in
	'' | *[!A-Za-z0-9._-]*)
		# Nothing on GitHub answered. A PELICAN_VERSION that makes no sense is a
		# mistake worth stopping for; otherwise fall back to the known release.
		[ -z "${PELICAN_VERSION:-}" ] ||
			{ note "PELICAN_VERSION=$PELICAN_VERSION is not a version: letters, digits, . _ - only"; return 1; }
		note "no release of $PELICAN_REPO answered: trying v$PELICAN_STABLE"
		ver=$PELICAN_STABLE
		;;
	*-*)
		# A pre-release is older than the current release here, so it is taken
		# only when asked for: by --prerelease, or by naming it in PELICAN_VERSION.
		[ "$PRERELEASE" = 1 ] || [ -n "${PELICAN_VERSION:-}" ] ||
			{
				note "v$ver is a pre-release, older than v$PELICAN_STABLE; not using it (--prerelease would)"
				ver=$PELICAN_STABLE
			}
		;;
	esac
	name=pelican-$ver-$(uname -m)-linux
	if [ "$DRY" = 1 ]; then
		note "would download release v$ver ($name.tar.gz, about 1.5 MiB) and check it against sha256sums"
		return 0
	fi
	note "downloading release v$ver (about 1.5 MiB)"
	rd=$WORK/release
	mkdir -p "$rd"
	gh release download "v$ver" --repo "$PELICAN_REPO" --dir "$rd" \
		--pattern "$name.tar.gz" --pattern sha256sums >/dev/null 2>&1 ||
		{ note "the download did not work"; return 1; }
	# Exactly one line may mention our tarball, and it must be well formed.
	awk -v f="$name.tar.gz" '
		index($0, f) { n++; line = $0 }
		END {
			if (n != 1 || length(line) != 66 + length(f) || substr(line, 1, 64) !~ /^[0-9a-f]+$/ ||
			    substr(line, 65, 2) != "  " || substr(line, 67) != f) exit 1
			print line
		}' "$rd/sha256sums" >"$rd/$name.sha256" ||
		{ note "sha256sums has no single well-formed line for $name.tar.gz"; return 1; }
	( cd "$rd" && sha256sum -c --strict "$name.sha256" >/dev/null 2>&1 ) ||
		{ note "the download does not match its checksum; not using it"; return 1; }
	tar -xzf "$rd/$name.tar.gz" -C "$rd" || return 1
	[ -f "$rd/$name/install.sh" ] && [ -x "$rd/$name/bin/pelican" ] || { note "the tarball is not shaped as expected"; return 1; }
	REL_DIR=$rd/$name
	BIN=$REL_DIR/bin/pelican
	ok "release v$ver downloaded and checked"
}

find_binary() {
	step "Looking for the pelican program"
	if [ -n "$BIN" ] && [ -x "$BIN" ]; then
		ok "using $BIN (from PELICAN)"
		save_binary
		took
		return 0
	fi
	if command -v pelican >/dev/null 2>&1 && pelican --version >/dev/null 2>&1; then
		BIN=$(command -v pelican)
		ok "already installed: $BIN ($(pelican --version 2>/dev/null))"
		save_binary
		took
		return 0
	fi
	if [ -z "$PELICAN_SRC" ] && [ -f "$SELF_DIR/../build.zig" ]; then
		PELICAN_SRC=$SELF_DIR/..
		note "no source tree given: using $PELICAN_SRC"
	fi
	if [ -n "$PELICAN_SRC" ] && [ -x "$PELICAN_SRC/zig-out/bin/pelican" ]; then
		BIN=$PELICAN_SRC/zig-out/bin/pelican
		ok "using the copy already built in $PELICAN_SRC"
	elif [ "$FROM_SOURCE" != 1 ] && fetch_release; then
		:
	elif [ -n "$PELICAN_SRC" ] && [ -f "$PELICAN_SRC/build.zig" ] && command -v zig >/dev/null 2>&1; then
		if [ "$DRY" = 1 ]; then
			note "would build it: (cd $PELICAN_SRC && zig build -Doptimize=ReleaseSafe)"
		else
			note "building it from $PELICAN_SRC (a minute or two)"
			( cd "$PELICAN_SRC" && zig build -Doptimize=ReleaseSafe ) ||
				die "the build failed (see the messages above); zig 0.16 is what this tree is built with"
			BIN=$PELICAN_SRC/zig-out/bin/pelican
			[ -x "$BIN" ] || die "the build left no $BIN"
		fi
	else
		say ""
		say "  I cannot find the pelican program here, could not download a release, and there"
		say "  is no source tree (with zig) to build it from."
		say "  A release tarball ships it (private repository, so the download needs gh signed in):"
		say ""
		say "    gh release download v<VER> --repo dev-dami/pelican --dir DIR \\"
		say "      --pattern 'pelican-<VER>-<arch>-linux.tar.gz' --pattern sha256sums"
		say "    sh DIR/pelican-<VER>-<arch>-linux/install.sh --start"
		say ""
		say "  The whole recipe, with the checksum check, is in docs/INSTALL.md"
		say "  (\"Quick install\"): https://github.com/dev-dami/pelican/releases"
		say "  Or point me at a source tree:  PELICAN_SRC=/path/to/pelican sudo -E sh setup.sh"
		exit 1
	fi
	save_binary
	took
}

# ---- 4. install and start the daemon ---------------------------------------
install_daemon() {
	step "Installing pelican as a service and starting it"
	if [ -f /etc/systemd/system/pelican.service ] && [ -x /usr/local/bin/pelican ]; then
		ok "already installed (/usr/local/bin/pelican, /etc/pelican/pelican.toml)"
		if ! systemctl is-active --quiet pelican 2>/dev/null; then
			if [ "$DRY" = 1 ]; then
				note "would run: systemctl start pelican"
			else
				systemctl start pelican || die "the pelican service does not start: journalctl -u pelican -n 50"
				ok "started it"
			fi
		fi
		took
		return 0
	fi
	installer=
	if [ -n "${REL_DIR:-}" ] && [ -f "$REL_DIR/install.sh" ]; then
		installer=$REL_DIR/install.sh
	elif [ -n "$PELICAN_SRC" ] && [ -f "$PELICAN_SRC/packaging/install.sh" ]; then
		installer=$PELICAN_SRC/packaging/install.sh
	else
		for c in "$SELF_DIR/install.sh" "$SELF_DIR/pelican-install.sh"; do
			[ -f "$c" ] && installer=$c && break
		done
	fi
	[ -n "$installer" ] ||
		die "cannot find packaging/install.sh; set PELICAN_SRC to the pelican source tree, or run the release tarball's own install.sh"
	if [ "$DRY" = 1 ]; then
		note "would run: sh $installer --start${BIN:+ --binary $BIN}"
		took
		return 0
	fi
	# shellcheck disable=SC2086 # --binary goes as one option plus one path
	sh "$installer" --start ${BIN:+--binary "$BIN"} || die "the pelican installer failed (see the messages above)"
	ok "installed to /usr/local/bin/pelican, config in /etc/pelican/pelican.toml"
	took
}

# ---- 5. the socket group ----------------------------------------------------
SOCK=/run/pelican/pelican.sock

# A socket the pelican group can use: srw-rw---- (or wider).
# The mode alone is not enough: a socket the old group still owns can be 0660
# too. Its numeric group has to be the pelican group's.
socket_group_ok() {
	[ -S "$SOCK" ] || return 1
	want=$(getent group pelican 2>/dev/null | cut -d: -f3)
	[ -n "$want" ] || return 1
	set -- $(stat -c '%A %g' "$SOCK" 2>/dev/null || echo '')
	[ "$#" = 2 ] && [ "$2" = "$want" ] || return 1
	case $1 in
	srw-rw---- | srwxrwx---) return 0 ;;
	*) return 1 ;;
	esac
}

socket_group() {
	step "Letting a helper use pelican without being root"
	cur=$(pelican config get security.socket_group 2>/dev/null || true)
	if [ "$cur" != pelican ]; then
		if [ "$DRY" = 1 ]; then
			note "would run: pelican config set security.socket_group=pelican"
			note "would run: systemctl restart pelican   (a restart, not a reload: the socket is opened once)"
			took
			return 0
		fi
		note "this needs a restart of pelican; anything running right now stops, which is fine at setup time"
		# A setting the running daemon cannot take yet is written to the file and
		# reported as pending, and `config set` exits non-zero for it (3). The
		# restart below is what applies it, so the file is what gets checked.
		if ! out=$(pelican config set security.socket_group=pelican 2>&1); then
			if [ "$(pelican config get security.socket_group 2>/dev/null)" != pelican ]; then
				printf '%s\n' "$out" >&2
				die "pelican refused the setting (see the message above)"
			fi
			note "written to the config file; the restart below is what applies it"
		fi
		systemctl restart pelican || die "could not restart pelican: journalctl -u pelican -n 50"
		ok "set and restarted"
	elif socket_group_ok; then
		ok "security.socket_group is pelican and $SOCK is $(stat -c %A "$SOCK")"
		took
		return 0
	elif [ "$DRY" = 1 ]; then
		note "would run: systemctl restart pelican   (the socket was opened before the setting was added)"
		took
		return 0
	else
		note "security.socket_group is already in the config, but the socket was opened"
		note "before it was added, so it still refuses the group: restarting pelican"
		systemctl restart pelican || die "could not restart pelican: journalctl -u pelican -n 50"
		ok "restarted"
	fi
	# A restart returns before the daemon has opened its socket again.
	i=0
	while [ "$i" -lt 50 ] && [ ! -S "$SOCK" ]; do
		i=$((i + 1))
		sleep 0.1
	done
	if [ -S "$SOCK" ]; then
		mode=$(stat -c %A "$SOCK" 2>/dev/null || echo '??')
		case $mode in
		srw-rw---- | srwxrwx---)
			ok "socket $SOCK is $mode, so the pelican group may use it"
			;;
		*)
			warn "socket $SOCK is $mode: members of the pelican group still cannot use it. A reload does not change the socket; a restart does (systemctl restart pelican)."
			;;
		esac
	else
		warn "no socket at $SOCK yet; check 'pelican status'"
	fi
	took
}

# ---- 6. the agent image -----------------------------------------------------
agent_image() {
	step "Preparing the toolbox the AI runs in (pelican calls it the 'agent' image)"
	if pelican image inspect agent >/dev/null 2>&1; then
		ok "already built"
		took
		return 0
	fi
	if [ "$DRY" = 1 ]; then
		note "would run: pelican image create agent   (about 36 MiB, copied from this host)"
		took
		return 0
	fi
	pelican image create agent ||
		die "building the agent image failed: it copies busybox, git and the CA certificates from this host (see the messages above)"
	ok "built"
	took
}

# ---- 7. the AI key ----------------------------------------------------------
KEY_PATH= CREDS_KEY=
key_paths() {
	case $PROVIDER in
	claude)
		KEY_PATH=/etc/pelican/secrets/claude.key
		CREDS_KEY=agents.creds.claude_api_key_file
		;;
	openai)
		KEY_PATH=/etc/pelican/secrets/openai.key
		CREDS_KEY=agents.creds.openai_api_key_file
		;;
	deepseek)
		KEY_PATH=/etc/pelican/secrets/deepseek.key
		CREDS_KEY=
		;;
	esac
}

# The [secrets.*] and [providers.*] tables config set cannot write, so they are
# appended as one marked block. Values are pelican 0.1.1's own (see
# src/egress/secrets.zig: the openrouter preset's defaults are auth = bearer,
# calls = openai-chat, usage = tokens, output_field = max_tokens).
write_block() {
	cfg=$PELICAN_TOML
	block_start='# >>> flock: the AI provider below is written by setup.sh'
	block_end='# <<< flock: end of the AI provider block'
	if [ "$DRY" = 1 ]; then
		note "would append to $cfg:"
		say ""
		write_block_text | sed 's/^/      /'
		say ""
		note "would run: pelican config reload"
		return 0
	fi
	[ -f "$cfg" ] || die "no $cfg yet; run this after the pelican install step"
	tmp=$(mktemp "$cfg.flock-tmp.XXXXXX") || die "could not make a temporary file next to $cfg"
	bak=$WORK/pelican.toml.before
	cp -p "$cfg" "$bak" || die "could not keep a copy of $cfg"
	# Drop our old block, keep everything else, then append the fresh one.
	awk -v s="$block_start" -v e="$block_end" '
		index($0, s) { skip = 1; next }
		index($0, e) { skip = 0; next }
		!skip { print }
	' "$cfg" >"$tmp" || { rm -f "$tmp"; die "could not rewrite $cfg"; }
	# A table of the same name outside our block would be a duplicate pelican rejects.
	if grep -Eq '^[[:space:]]*\[(secrets|providers)\.deepseek\]' "$tmp"; then
		rm -f "$tmp"
		die "$cfg already has its own [secrets.deepseek] or [providers.deepseek]; left it alone. Remove or rename it, then run setup again."
	fi
	write_block_text >>"$tmp"
	chmod 644 "$tmp"
	mv "$tmp" "$cfg" || { rm -f "$tmp"; die "could not replace $cfg"; }
	ok "wrote the $PROVIDER provider into $cfg"
	if ! pelican config reload; then
		# Put the file back as it was, so a restart of the daemon still comes up.
		if cp -p "$bak" "$cfg"; then
			pelican config reload >/dev/null 2>&1 || true
			die "pelican does not accept the new config (see the message above); $cfg is back as it was"
		fi
		die "pelican does not accept the new config and $cfg could not be put back; the old copy is $bak"
	fi
	ok "pelican reloaded it"
}

write_block_text() {
	cat <<EOF

$block_start
[secrets.deepseek]
file = "/etc/pelican/secrets/deepseek.key"
grant = ["*"]

[providers.deepseek]
preset = "openrouter"
upstream = "https://api.deepseek.com/v1"
secret = "deepseek"
calls = "openai-chat"
grant = ["*"]
$block_end
EOF
}

# register_key: make pelican use the stored key file.
register_key() {
	if [ -n "$CREDS_KEY" ]; then
		if [ "$(pelican config get "$CREDS_KEY" 2>/dev/null || true)" = "$KEY_PATH" ]; then
			ok "pelican already uses it ($CREDS_KEY)"
			return 0
		fi
		pelican config set "$CREDS_KEY=$KEY_PATH" || die "pelican refused the key setting (see the message above; if another login for this AI is already set up, remove that first)"
		ok "told pelican where it is ($CREDS_KEY)"
		warn "check it with: pelican doctor   (it reads the key file as the daemon does)"
	else
		write_block
	fi
}

read_key() {
	if [ -n "$KEY_FILE" ]; then
		[ -f "$KEY_FILE" ] || die "--key-file $KEY_FILE: no such file"
		key=$(sed -n '1p' "$KEY_FILE")
	fi
	if [ -z "${key:-}" ] && [ -n "${FLOCK_KEY:-}" ]; then
		key=$FLOCK_KEY
	fi
	if [ -n "${key:-}" ]; then
		return 0
	fi
	if [ -t 0 ]; then
		printf '    Paste your %s API key and press Enter (not echoed): ' "$PROVIDER" >&2
		stty -echo 2>/dev/null || true
		trap 'stty echo 2>/dev/null || true; printf "\n" >&2; exit 130' INT TERM
		IFS= read -r key || key=
		stty echo 2>/dev/null || true
		trap - INT TERM
		printf '\n' >&2
	else
		printf '    %s API key on stdin: ' "$PROVIDER" >&2
		IFS= read -r key || key=
	fi
}

store_key() {
	key_paths
	step "Your AI key (asked for once, then kept on this machine)"
	key=
	if [ -s "$KEY_PATH" ] && [ -z "$KEY_FILE" ] && [ -z "${FLOCK_KEY:-}" ]; then
		ok "a key is already stored in $KEY_PATH (delete that file to give me a new one)"
		# A stored file proves nothing about pelican using it: check, and register it if not.
		if [ "$DRY" = 1 ]; then
			note "would check that pelican uses it, and register it if not"
		else
			register_key
		fi
		took
		return 0
	fi
	if [ "$SKIP_KEY" = 1 ]; then
		note "leaving the AI key for later (--skip-key): helpers start, but asking"
		note "one anything ends in an error until a key is stored. Add it any time"
		note "with: sh setup.sh --key-file FILE   (or run setup.sh again and paste it)"
		took
		return 0
	fi
	if [ "$DRY" = 1 ]; then
		if [ -n "$KEY_FILE" ]; then
			[ -f "$KEY_FILE" ] || die "--key-file $KEY_FILE: no such file"
			note "would read the key from $KEY_FILE"
		elif [ -n "${FLOCK_KEY:-}" ]; then
			note "would use the key in FLOCK_KEY"
		else
			note "would ask you to paste your $PROVIDER API key once (or take --key-file FILE / FLOCK_KEY)"
		fi
		note "would write it to $KEY_PATH (0600, root only)"
		if [ -n "$CREDS_KEY" ]; then
			note "would run: pelican config set $CREDS_KEY=$KEY_PATH"
		else
			write_block
		fi
		took
		return 0
	fi
	read_key
	key=$(printf '%s' "${key:-}" | tr -d '\r')
	key=$(printf '%s' "$key" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
	[ -n "$key" ] || die "no key: nothing was entered. Pass --key-file FILE, set FLOCK_KEY, or run again and paste it."
	case $key in
	*[[:space:]]*) die "that key has a space in it, so it is probably not a key; try again with just the key" ;;
	esac
	mkdir -p /etc/pelican/secrets
	( umask 077; printf '%s\n' "$key" >"$KEY_PATH" ) || die "could not write $KEY_PATH"
	chmod 600 "$KEY_PATH"
	chown root:root "$KEY_PATH"
	unset key
	ok "stored it in $KEY_PATH (0600, root only: it never enters a sandbox)"
	register_key
	took
}

# ---- 8. the login -----------------------------------------------------------
install_menu() {
	step "Installing the menu a helper sees when it logs in"
	src=$SELF_DIR/flock-menu
	[ -f "$src" ] || die "flock-menu is missing next to setup.sh (expected $src)"
	if [ -f /usr/local/bin/flock-menu ] && cmp -s "$src" /usr/local/bin/flock-menu; then
		ok "already in place (/usr/local/bin/flock-menu)"
	elif [ "$DRY" = 1 ]; then
		note "would install $src as /usr/local/bin/flock-menu (0755)"
	else
		install -m 0755 -o root -g root "$src" /usr/local/bin/flock-menu ||
			die "could not install /usr/local/bin/flock-menu"
		ok "installed /usr/local/bin/flock-menu"
	fi
	menu_agent
	desktop_wrapper
	if [ "$DESKTOP" = 1 ]; then lazy_screen; fi
	took
}

# The menu starts every helper with one agent. Which one follows --provider, and
# the menu reads it from this file (an unreadable or odd file means claude).
AGENT_FILE=${FLOCK_AGENT_FILE:-/etc/flock/agent}
menu_agent() {
	case $PROVIDER in openai) agent=codex ;; *) agent=claude ;; esac
	if [ "$DRY" = 1 ]; then
		note "would write '$agent' to $AGENT_FILE, the agent the menu starts helpers with"
		return 0
	fi
	if [ -f "$AGENT_FILE" ] && [ ! -L "$AGENT_FILE" ] && [ "$(cat "$AGENT_FILE" 2>/dev/null)" = "$agent" ]; then
		return 0
	fi
	mkdir -p "$(dirname "$AGENT_FILE")" || die "could not make $(dirname "$AGENT_FILE")"
	rm -f "$AGENT_FILE"
	( umask 022; printf '%s\n' "$agent" >"$AGENT_FILE" ) || die "could not write $AGENT_FILE"
	ok "helpers are started with the $agent agent ($AGENT_FILE)"
}

# The screen image is built the first time somebody asks for a screen, not
# here: see flock-screen-build. This puts in place what that needs: the build
# script, the network and profile settings, and a systemd path unit that starts
# the build when the menu drops a request file.
SCREEN_DIR=/run/flock
SCREEN_BUILD_DIR=/run/flock-build  # root-owned: build state and lock, out of the helpers' reach
PELICAN_TOML=${PELICAN_TOML:-/etc/pelican/pelican.toml}
screen_units() {
	cat >"$1/flock-screen.service" <<'UNIT'
[Unit]
Description=flock: build the screen image on first use

[Service]
Type=oneshot
ExecStart=/usr/local/share/flock/flock-screen-build
TimeoutStartSec=900
UNIT
	cat >"$1/flock-screen.path" <<'UNIT'
[Unit]
Description=flock: a helper asked for a screen

[Path]
PathExists=/run/flock/screen.request

[Install]
WantedBy=multi-user.target
UNIT
	{
		printf 'd %s 0775 root pelican -\n' "$SCREEN_DIR"
		printf 'd %s 0755 root root -\n' "$SCREEN_BUILD_DIR"
	} >"$1/flock-screen.tmpfiles"
}
# desktop_tables: add [networks.desktop] and [profiles.desktop] to pelican.toml, each only if missing.
desktop_tables() {
	# Each table is looked for on its own: one may exist without the other, and a
	# second copy of either makes pelican reject the whole file.
	if [ -f "$PELICAN_TOML" ]; then
		added=
		if ! grep -Eq '^[[:space:]]*\[networks\.desktop\]' "$PELICAN_TOML"; then
			cat >>"$PELICAN_TOML" <<'TOML'

# flock: a screen needs a network that lets the compositor make AF_UNIX sockets.
[networks.desktop]
mode = "isolated"
outbound = "none"
ports = []
unix_sockets = true
TOML
			added="network"
		fi
		if ! grep -Eq '^[[:space:]]*\[profiles\.desktop\]' "$PELICAN_TOML"; then
			cat >>"$PELICAN_TOML" <<'TOML'

# flock: a profile that keeps the helper from being parked in the middle of a click.
[profiles.desktop]
memory_min = "256MiB"
memory_max = "2GiB"
hibernate = false
TOML
			added="${added:+$added and }profile"
		fi
		if [ -n "$added" ]; then
			pelican config reload >/dev/null 2>&1 || warn "could not reload pelican's settings: systemctl restart pelican"
			ok "added the screen $added to $PELICAN_TOML"
		fi
	fi
}
lazy_screen() {
	src=$SELF_DIR/flock-screen-build
	[ -f "$src" ] || die "flock-screen-build is missing next to setup.sh (expected $src)"
	if [ "$DRY" = 1 ]; then
		note "would install flock-screen-build in $DESKTOP_SHARE; the screen image is built the first time a screen is asked for (about 6 s), not now"
		note "would add [networks.desktop] and [profiles.desktop] to $PELICAN_TOML if they are missing"
		note "would install flock-screen.path and flock-screen.service in /etc/systemd/system"
		return 0
	fi
	install -d -m 0755 -o root -g root "$DESKTOP_SHARE" || die "could not create $DESKTOP_SHARE"
	if ! { [ -f "$DESKTOP_SHARE/flock-screen-build" ] && cmp -s "$src" "$DESKTOP_SHARE/flock-screen-build"; }; then
		install -m 0755 -o root -g root "$src" "$DESKTOP_SHARE/flock-screen-build" ||
			die "could not install $DESKTOP_SHARE/flock-screen-build"
	fi
	ok "the screen image will be built on first use (about 6 seconds, once)"
	desktop_tables
	if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
		ud=$WORK/units
		mkdir -p "$ud"
		screen_units "$ud"
		install -d -m 0775 -o root -g pelican "$SCREEN_DIR" 2>/dev/null || install -d -m 0775 "$SCREEN_DIR"
		install -d -m 0755 -o root -g root "$SCREEN_BUILD_DIR" 2>/dev/null || install -d -m 0755 "$SCREEN_BUILD_DIR"
		install -m 0644 "$ud/flock-screen.tmpfiles" /etc/tmpfiles.d/flock-screen.conf
		changed=0
		for u in flock-screen.service flock-screen.path; do
			if ! { [ -f "/etc/systemd/system/$u" ] && cmp -s "$ud/$u" "/etc/systemd/system/$u"; }; then
				install -m 0644 "$ud/$u" "/etc/systemd/system/$u" || die "could not install /etc/systemd/system/$u"
				changed=1
			fi
		done
		if [ "$changed" = 1 ]; then systemctl daemon-reload; fi
		systemctl enable --now flock-screen.path >/dev/null 2>&1 ||
			warn "could not start flock-screen.path; the first screen request will ask to run flock-screen-build by hand"
	else
		note "no systemd here: run $DESKTOP_SHARE/flock-screen-build as root once to prepare the screen"
	fi
}

# The screen tools are pelican's contrib/desktop: flock-desktop plus the
# settings files it reads from beside itself (sway.conf, foot.ini). They are
# installed together in /usr/local/share/flock, and /usr/local/bin/flock-desktop
# is a two-line front door to them, so they are found without any environment.
DESKTOP_BIN=/usr/local/bin/flock-desktop
DESKTOP_SHARE=/usr/local/share/flock
desktop_shim() {
	cat <<'EOF'
#!/bin/sh
# Installed by flock's setup.sh. The real script and the settings it reads live
# in /usr/local/share/flock, so it finds them next to itself.
exec /usr/local/share/flock/flock-desktop "$@"
EOF
}

desktop_wrapper() {
	src=$PELICAN_SRC/contrib/desktop
	if [ -z "$PELICAN_SRC" ] || [ ! -f "$src/flock-desktop" ]; then
		note "no screen tools to install (they live in pelican's contrib/desktop;"
		note "set PELICAN_SRC to a pelican source tree to add them). Entries 2 and"
		note "5 will explain that instead of opening a screen."
		return 0
	fi
	if [ "$DRY" = 1 ]; then
		note "would install $src/flock-desktop and its settings into $DESKTOP_SHARE"
		note "would install $DESKTOP_BIN, which runs the copy there"
		return 0
	fi
	install -d -m 0755 -o root -g root "$DESKTOP_SHARE" ||
		die "could not create $DESKTOP_SHARE"
	fresh=0
	for f in "$src"/*; do
		[ -f "$f" ] || continue
		case ${f##*/} in
		README.md | *.md | *.png) continue ;; # notes and pictures: not needed
		esac
		mode=0644
		if [ "${f##*/}" = flock-desktop ]; then mode=0755; fi
		if [ -f "$DESKTOP_SHARE/${f##*/}" ] && cmp -s "$f" "$DESKTOP_SHARE/${f##*/}"; then
			continue
		fi
		install -m "$mode" -o root -g root "$f" "$DESKTOP_SHARE/${f##*/}" ||
			die "could not install $DESKTOP_SHARE/${f##*/}"
		fresh=1
	done
	if [ "$fresh" = 1 ]; then
		ok "installed the screen tools in $DESKTOP_SHARE"
	else
		ok "the screen tools in $DESKTOP_SHARE are up to date"
	fi
	want=$DESKTOP_BIN.flock-tmp
	desktop_shim >"$want" || die "could not write $want"
	if [ -f "$DESKTOP_BIN" ] && cmp -s "$want" "$DESKTOP_BIN"; then
		rm -f "$want"
		ok "already in place ($DESKTOP_BIN)"
		return 0
	fi
	chmod 0755 "$want"
	mv "$want" "$DESKTOP_BIN" || die "could not install $DESKTOP_BIN"
	ok "installed $DESKTOP_BIN"
}

create_user() {
	step "Adding the login '$HELPER_USER'"
	# Only pelican's own installer makes this group, and it is skipped when the
	# service is already installed: so a host that lost the group never gets it
	# back, and useradd --gid pelican would stop setup on every rerun.
	if ! getent group pelican >/dev/null 2>&1; then
		if [ "$DRY" = 1 ]; then
			note "would run: groupadd --system pelican   (the group is missing)"
		else
			groupadd --system pelican || die "could not create the 'pelican' group"
			ok "created the 'pelican' group (it was missing)"
		fi
	fi
	if getent passwd "$HELPER_USER" >/dev/null 2>&1; then
		note "'$HELPER_USER' already exists; making sure it is set up right"
		shell=$(getent passwd "$HELPER_USER" | cut -d: -f7)
		if [ "$shell" != /usr/local/bin/flock-menu ]; then
			if [ "$DRY" = 1 ]; then
				note "would run: usermod -s /usr/local/bin/flock-menu $HELPER_USER"
			else
				usermod -s /usr/local/bin/flock-menu "$HELPER_USER" ||
					die "could not change the login shell of $HELPER_USER"
				ok "login shell set to the menu"
			fi
		fi
	else
		if [ "$DRY" = 1 ]; then
			note "would run: useradd --create-home --gid pelican --shell /usr/local/bin/flock-menu $HELPER_USER"
		else
			useradd --create-home --gid pelican --shell /usr/local/bin/flock-menu "$HELPER_USER" ||
				die "could not create the login $HELPER_USER"
			ok "created '$HELPER_USER' (home /home/$HELPER_USER)"
		fi
	fi
	# The daemon decides who may use its socket from the connecting process's
	# own group, and the kernel's peer credentials carry the primary group only
	# (a supplementary group is invisible to it). So pelican has to be this
	# login's main group, not one of several.
	if [ "$(id -gn "$HELPER_USER" 2>/dev/null)" = pelican ]; then
		ok "its main group is pelican (that is what the service looks at)"
	elif [ "$DRY" = 1 ]; then
		note "would run: usermod -g pelican $HELPER_USER"
	else
		usermod -g pelican "$HELPER_USER" || die "could not make pelican the main group of $HELPER_USER"
		ok "pelican is its main group now"
	fi
	# Listed as a member too, so /etc/group and `id` agree with what works.
	if id -nG "$HELPER_USER" 2>/dev/null | tr ' ' '\n' | grep -qx pelican; then
		ok "listed in the pelican group"
	else
		if [ "$DRY" = 1 ]; then
			note "would run: usermod -aG pelican $HELPER_USER"
		else
			usermod -aG pelican "$HELPER_USER" || die "could not add $HELPER_USER to the pelican group"
			ok "added to the pelican group"
		fi
	fi
	if [ -n "$SSH_KEY" ]; then
		authorize_key
	else
		note "no --ssh-key given: nothing authorised yet, so nobody can log in as $HELPER_USER"
	fi
	took
}

authorize_key() {
	[ -f "$SSH_KEY" ] || die "--ssh-key $SSH_KEY: no such file"
	keyline=$(grep -v '^[[:space:]]*$' "$SSH_KEY" | sed -n '1p')
	case $keyline in
	ssh-* | ecdsa-* | sk-*) ;;
	*) die "$SSH_KEY does not start with an SSH key (ssh-ed25519, ssh-rsa, ecdsa-...); it looks like something else" ;;
	esac
	if [ "$DRY" = 1 ]; then
		note "would add the key in $SSH_KEY to /home/$HELPER_USER/.ssh/authorized_keys (0600, owned by $HELPER_USER)"
		return 0
	fi
	home=$(getent passwd "$HELPER_USER" | cut -d: -f6)
	[ -n "$home" ] || die "cannot find the home directory of $HELPER_USER"
	ak=$home/.ssh/authorized_keys
	if [ -f "$ak" ] && grep -qxF -- "$keyline" "$ak"; then
		ok "your key is already authorised for $HELPER_USER"
		return 0
	fi
	# Write as the helper itself, never as root: $home belongs to an account the
	# helper controls, so root writing there can be redirected by a symlink. As the
	# helper, the worst it can do is touch its own files. runuser does not use the
	# account's login shell (the menu), and the files get its real primary group.
	command -v runuser >/dev/null 2>&1 || die "runuser is missing; cannot write $ak as $HELPER_USER"
	runuser -u "$HELPER_USER" -- sh -c '
		umask 077
		d=$1
		[ ! -L "$d" ] && [ ! -L "$d/authorized_keys" ] || exit 3
		mkdir -p "$d" && chmod 0700 "$d" && printf "%s\n" "$2" >>"$d/authorized_keys" && chmod 0600 "$d/authorized_keys"
	' _ "$home/.ssh" "$keyline" || die "could not write $ak as $HELPER_USER (is $home/.ssh a symlink?)"
	ok "your key is authorised for $HELPER_USER ($ak)"
}

# ---- 9. the SSH front door --------------------------------------------------
# One file per login: a second --user must not replace the first one's restrictions.
sshd_conf_path() { printf '%s' "${FLOCK_SSHD_CONF:-/etc/ssh/sshd_config.d/60-flock-helper-$HELPER_USER.conf}"; }

ssh_front_door() {
	if [ "$SSH" != 1 ]; then
		note "--ssh not given: leaving sshd alone (add --ssh to open the front door)"
		return 0
	fi
	step "Opening the SSH front door for '$HELPER_USER'"
	SSHD_CONF=$(sshd_conf_path)
	if [ ! -d "$(dirname "$SSHD_CONF")" ]; then
		warn "$(dirname "$SSHD_CONF") does not exist; skipping the drop-in (add the Match block to /etc/ssh/sshd_config by hand)"
		return 0
	fi
	want=$WORK/flock-sshd-want
	sshd_conf_text >"$want"
	same=0
	if [ -f "$SSHD_CONF" ] && cmp -s "$want" "$SSHD_CONF"; then same=1; fi
	if [ "$DRY" = 1 ]; then
		if [ "$same" = 1 ]; then
			note "$SSHD_CONF is already in place; would check that sshd applies it and reload sshd again"
		else
			note "would write $SSHD_CONF:"
			sed 's/^/      /' "$want"
			say ""
			note "would check it with: sshd -t, and that the match applies   (rolled back if either fails)"
			note "would then reload sshd"
		fi
		rm -f "$want"
		took
		return 0
	fi
	backup=
	if [ "$same" = 1 ]; then
		# The file matching proves nothing about the daemon: an earlier run may have
		# failed at the reload. So the checks and the reload run again.
		ok "already in place ($SSHD_CONF); checking it is applied"
		rm -f "$want"
	else
		if [ -f "$SSHD_CONF" ]; then
			backup=$SSHD_CONF.flock-backup
			cp -p "$SSHD_CONF" "$backup" || die "could not back up the existing $SSHD_CONF"
		fi
		install -m 0644 -o root -g root "$want" "$SSHD_CONF" || die "could not write $SSHD_CONF"
		rm -f "$want"
	fi
	if ! out=$(sshd -t 2>&1); then
		printf '%s\n' "$out" >&2
		sshd_undo "sshd rejected the config"
		die "sshd -t failed: the front door is NOT in place (everything else above is done)"
	fi
	ok "sshd accepts it (sshd -t)"
	# sshd -t only checks syntax; sshd -T shows what applies to this login. If the
	# drop-in is not reached the restrictions are not in force, so this fails.
	eff=$(sshd -T -C "user=$HELPER_USER,host=localhost,addr=127.0.0.1" 2>/dev/null)
	eff_fc=$(printf '%s\n' "$eff" | sed -n 's/^forcecommand //p' | sed -n '1p')
	eff_tcp=$(printf '%s\n' "$eff" | sed -n 's/^allowtcpforwarding //p' | sed -n '1p')
	case $eff_fc:$eff_tcp in
	/usr/local/bin/flock-menu:no)
		ok "the match applies: the login lands in the menu, and cannot forward ports"
		;;
	*)
		sshd_undo "sshd does not apply it to $HELPER_USER (is the Include line in /etc/ssh/sshd_config?)"
		die "the SSH restrictions are not in force for $HELPER_USER, so the front door was not opened (everything else above is done)"
		;;
	esac
	if systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; then
		ok "reloaded sshd"
	else
		die "could not reload sshd, so the restrictions may not be live yet: run 'systemctl reload ssh', or run setup again"
	fi
	[ -n "$backup" ] && rm -f "$backup"
	took
}

# sshd_undo <why>: put the previous drop-in back, or remove the one just written.
# A file that was already identical and is simply not applied is left for the operator.
sshd_undo() {
	if [ -n "$backup" ]; then
		mv -f "$backup" "$SSHD_CONF"
		warn "$1, so I put the previous $SSHD_CONF back"
	elif [ "$same" = 0 ]; then
		rm -f "$SSHD_CONF"
		warn "$1, so I removed $SSHD_CONF again"
	else
		warn "$1"
	fi
}

sshd_conf_text() {
	cat <<EOF
# flock: the "$HELPER_USER" login goes straight into the menu and nowhere else.
# Written by setup.sh --ssh; delete this file and reload sshd to undo it.

Match User $HELPER_USER
	ForceCommand /usr/local/bin/flock-menu
	AllowTcpForwarding no
	AllowAgentForwarding no
	AllowStreamLocalForwarding no
	X11Forwarding no
	PermitTunnel no
	PermitOpen none
	GatewayPorts no
EOF
}

# ---- 10. done ---------------------------------------------------------------
host_ip() {
	if [ -n "$HOST_IP" ]; then
		printf '%s' "$HOST_IP"
		return 0
	fi
	ip=$(ip route get 1.1.1.1 2>/dev/null |
		awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')
	if [ -z "$ip" ]; then
		ip=$(hostname -I 2>/dev/null | awk '{ print $1 }')
	fi
	if [ -z "$ip" ]; then
		ip=$(ip addr 2>/dev/null | sed -n 's/.*inet \([0-9.]*\)\/.*/\1/p' |
			grep -v '^127\.' | sed -n '1p')
	fi
	printf '%s' "${ip:-this-machine}"
}

finish() {
	ip=$(host_ip)
	say ""
	if [ "$DRY" = 1 ]; then
		say "Dry run finished in $(elapsed "$T_START" | sed 's/\..*//')s. Nothing was changed."
		say ""
		say "Then it would end with:"
		say "  ssh $HELPER_USER@$ip"
		return 0
	fi
	say "Done in $(elapsed "$T_START" | sed 's/\..*//')s."
	say ""
	say "  ssh $HELPER_USER@$ip"
	say ""
	say "That lands in the menu. Pick a number; 1 starts your first helper."
	if [ -z "$SSH_KEY" ] && [ "$SSH" = 1 ]; then
		say ""
		say "Note: no SSH key was authorised (--ssh-key FILE), so that login has no way in yet."
	fi
	if [ "$SSH" != 1 ]; then
		say ""
		say "Note: sshd was left alone. Add --ssh to make that login land in the menu."
	fi
	key_paths
	if [ ! -s "$KEY_PATH" ]; then
		say ""
		say "Note: no AI key is stored yet. Helpers start and screens work; asking"
		say "one something waits until a key is there:  sh setup.sh --key-file FILE"
	fi
	say ""
	say "Run me again any time; every step checks before it changes anything."
}

# The order, and what overlaps. Packages and the pelican program do not need each
# other, so they go at the same time; the daemon waits for the program, the agent
# image waits for the packages (it copies busybox, git and the certificates) and
# builds while the AI key is asked for, since a person typing takes longer than
# the build. Nothing that is already in place is redone: every step checks.
[ -n "${FLOCK_SOURCE_ONLY:-}" ] && return 0
check_platform
bg_start packages install_packages
bg_start binary find_binary
bg_join binary
read_binary
install_daemon
socket_group
bg_join packages
bg_start agent agent_image
store_key
install_menu
create_user
ssh_front_door
bg_join agent
finish
print_timings
