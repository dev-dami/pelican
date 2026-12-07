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
step() { STEP_T0=$(date +%s); printf '\n==> %s\n' "$*"; }
ok()   { printf '    ok: %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
warn() { printf '%s: warning: %s\n' "$PROG" "$*" >&2; }
die()  { printf '\n%s: %s\n' "$PROG" "$*" >&2; exit 1; }
took() { printf '    took %ss\n' "$(( $(date +%s) - STEP_T0 ))"; }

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
  -h, --help          show this help

Environment: FLOCK_KEY (the AI key), PELICAN_SRC (a pelican source tree),
FLOCK_HOST_IP, PELICAN (a pelican binary to use).
EOF
}

# ---- arguments --------------------------------------------------------------
DRY=0 DESKTOP=0 SSH=0 SKIP_KEY=0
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

T_START=$(date +%s)
if [ "$DRY" = 1 ]; then
	say "flock setup, dry run: I will describe every step and change nothing."
else
	say "flock setup. This takes a couple of minutes; it is safe to run again."
fi

# A pelican source tree next to this repo supplies the pieces only it has (its
# install.sh, and contrib/desktop for the screen). An explicit PELICAN_SRC wins.
if [ -z "$PELICAN_SRC" ] && [ -f "$SELF_DIR/../pelican/build.zig" ]; then
	PELICAN_SRC=$SELF_DIR/../pelican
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
	apt-get update -q || die "apt-get update failed (no network, or apt is busy)"
	# shellcheck disable=SC2086 # a plain word list is the point here
	apt-get install -y -q --no-install-recommends $missing || die "could not install:$missing"
	for p in $missing; do
		pkg_present "$p" || die "the package manager said yes, but $p is still missing"
	done
	ok "installed$missing"
	took
}

# ---- 3. the pelican program -------------------------------------------------
find_binary() {
	step "Looking for the pelican program"
	if [ -n "$BIN" ] && [ -x "$BIN" ]; then
		ok "using $BIN (from PELICAN)"
		took
		return 0
	fi
	if command -v pelican >/dev/null 2>&1 && pelican --version >/dev/null 2>&1; then
		BIN=$(command -v pelican)
		ok "already installed: $BIN ($(pelican --version 2>/dev/null))"
		took
		return 0
	fi
	if [ -z "$PELICAN_SRC" ] && [ -f "$SELF_DIR/../pelican/build.zig" ]; then
		PELICAN_SRC=$SELF_DIR/../pelican
		note "no source tree given: using $PELICAN_SRC"
	fi
	if [ -n "$PELICAN_SRC" ] && [ -x "$PELICAN_SRC/zig-out/bin/pelican" ]; then
		BIN=$PELICAN_SRC/zig-out/bin/pelican
		ok "using the copy already built in $PELICAN_SRC"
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
		say "  I cannot find the pelican program here and there is no source tree to build it from."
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
	if [ -n "$PELICAN_SRC" ] && [ -f "$PELICAN_SRC/packaging/install.sh" ]; then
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
socket_group_ok() {
	[ -S "$SOCK" ] || return 1
	case $(stat -c %A "$SOCK" 2>/dev/null || echo '') in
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
	cfg=/etc/pelican/pelican.toml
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
	tmp=$cfg.flock-tmp
	# Drop our old block, keep everything else, then append the fresh one.
	awk -v s="$block_start" -v e="$block_end" '
		index($0, s) { skip = 1; next }
		index($0, e) { skip = 0; next }
		!skip { print }
	' "$cfg" >"$tmp" || die "could not rewrite $cfg"
	write_block_text >>"$tmp"
	chmod 644 "$tmp"
	mv "$tmp" "$cfg" || die "could not replace $cfg"
	ok "wrote the $PROVIDER provider into $cfg"
	pelican config reload || die "pelican does not accept the new config (see the message above; the file is $cfg)"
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
	if [ -n "$CREDS_KEY" ]; then
		pelican config set "$CREDS_KEY=$KEY_PATH" || die "pelican refused the key setting (see the message above)"
		ok "told pelican where it is ($CREDS_KEY)"
		warn "check it with: pelican doctor   (it reads the key file as the daemon does)"
	else
		write_block
	fi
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
	desktop_wrapper
	took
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
	if ! getent group pelican >/dev/null 2>&1; then
		warn "there is no 'pelican' group on this machine yet; the menu will not reach the service until there is (run this again after the pelican install step)"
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
	install -d -m 0700 -o "$HELPER_USER" -g "$HELPER_USER" "$home/.ssh" ||
		die "could not create $home/.ssh"
	{ [ -f "$ak" ] || :; printf '%s\n' "$keyline"; } >>"$ak" || die "could not write $ak"
	chmod 0600 "$ak"
	chown "$HELPER_USER:$HELPER_USER" "$ak"
	ok "your key is authorised for $HELPER_USER ($ak)"
}

# ---- 9. the SSH front door --------------------------------------------------
SSHD_CONF=/etc/ssh/sshd_config.d/60-flock-helper.conf

ssh_front_door() {
	if [ "$SSH" != 1 ]; then
		note "--ssh not given: leaving sshd alone (add --ssh to open the front door)"
		return 0
	fi
	step "Opening the SSH front door for '$HELPER_USER'"
	if [ ! -d /etc/ssh/sshd_config.d ]; then
		warn "/etc/ssh/sshd_config.d does not exist; skipping the drop-in (add the Match block to /etc/ssh/sshd_config by hand)"
		return 0
	fi
	want=/tmp/flock-sshd-want.$$
	sshd_conf_text >"$want"
	if [ -f "$SSHD_CONF" ] && cmp -s "$want" "$SSHD_CONF"; then
		ok "already in place ($SSHD_CONF)"
		rm -f "$want"
		took
		return 0
	fi
	if [ "$DRY" = 1 ]; then
		note "would write $SSHD_CONF:"
		sed 's/^/      /' "$want"
		say ""
		note "would check it with: sshd -t   (rolled back if that fails)"
		note "would then reload sshd"
		rm -f "$want"
		took
		return 0
	fi
	backup=
	if [ -f "$SSHD_CONF" ]; then
		backup=$SSHD_CONF.flock-backup
		cp "$SSHD_CONF" "$backup" || die "could not back up the existing $SSHD_CONF"
	fi
	install -m 0644 -o root -g root "$want" "$SSHD_CONF" || die "could not write $SSHD_CONF"
	rm -f "$want"
	if ! out=$(sshd -t 2>&1); then
		printf '%s\n' "$out" >&2
		if [ -n "$backup" ]; then
			mv "$backup" "$SSHD_CONF"
			warn "sshd rejected the config, so I put the previous $SSHD_CONF back"
		else
			rm -f "$SSHD_CONF"
			warn "sshd rejected the config, so I removed $SSHD_CONF again"
		fi
		die "sshd -t failed: the front door is NOT in place (everything else above is done)"
	fi
	ok "sshd accepts it (sshd -t)"
	# sshd -t only checks syntax; this shows whether the drop-in is reached.
	eff=$(sshd -T -C "user=$HELPER_USER,host=localhost,addr=127.0.0.1" 2>/dev/null |
		sed -n 's/^forcecommand //p' | sed -n '1p')
	case $eff in
	*flock-menu)
		ok "the match applies: the login lands in the menu"
		;;
	*)
		warn "sshd -t passed but the drop-in is not reached (is the Include line in /etc/ssh/sshd_config?)"
		;;
	esac
	if systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; then
		ok "reloaded sshd"
	else
		warn "could not reload sshd; do it by hand: systemctl reload ssh"
	fi
	[ -n "$backup" ] && rm -f "$backup"
	took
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
		say "Dry run finished in $(( $(date +%s) - T_START ))s. Nothing was changed."
		say ""
		say "Then it would end with:"
		say "  ssh $HELPER_USER@$ip"
		return 0
	fi
	say "Done in $(( $(date +%s) - T_START ))s."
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

check_platform
install_packages
find_binary
install_daemon
socket_group
agent_image
store_key
install_menu
create_user
ssh_front_door
finish
