#!/bin/sh
# tests/test_menu.sh: drives flock-menu with a stub pelican on PATH and checks
# the exact commands it asks for. Also parses every script and, if it is
# installed, runs shellcheck. Runs anywhere; touches nothing system-wide.
#
#   sh tests/test_menu.sh
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
MENU=$ROOT/flock-menu
SETUP=$ROOT/setup.sh
WORK=$(mktemp -d) || exit 1
trap 'rm -rf "$WORK"' EXIT INT TERM

PASSES=0
FAILS=0

pass() {
	PASSES=$((PASSES + 1))
	printf 'ok   %s\n' "$*"
}
fail() {
	FAILS=$((FAILS + 1))
	printf 'FAIL %s\n' "$*"
}
check() { # check <description> <command...>
	desc=$1
	shift
	if "$@"; then pass "$desc"; else fail "$desc"; fi
}
# contains <file> <substring>
contains() { grep -qF -- "$2" "$1" 2>/dev/null; }
missing() { ! grep -qF -- "$2" "$1" 2>/dev/null; }

# ---- the stub ---------------------------------------------------------------
BIN=$WORK/bin
mkdir -p "$BIN"
cat >"$BIN/pelican" <<'STUB'
#!/bin/sh
# A stub: records the argv it was given, answers the two calls the menu makes.
printf '%s\n' "$*" >>"$STUB_LOG"
case $1 in
list) [ -f "$STUB_LIST" ] && cat "$STUB_LIST" ;;
spawn)
	printf 'spawned\n'
	;;
turn)
	printf 'Here is the answer you asked for.\n'
	;;
hibernate | resume | destroy) : ;;
image)
	# STUB_DESKTOP_FILE set: the desktop image exists only once that file does. The
	# stub doubles as the builder systemd would start: when it finds the request
	# file it builds (creates the file) or, with STUB_BUILD_FAIL, reports failure.
	if [ "$2" = inspect ] && [ "$3" = desktop ] && [ -n "${STUB_DESKTOP_FILE:-}" ] && [ ! -f "$STUB_DESKTOP_FILE" ]; then
		if [ -f "${FLOCK_SCREEN_REQUEST:-/nonexistent}" ]; then
			rm -f "$FLOCK_SCREEN_REQUEST"
			if [ -n "${STUB_BUILD_FAIL:-}" ]; then
				printf 'failed: %s\n' "$STUB_BUILD_FAIL" >"$FLOCK_SCREEN_STATE"
			else
				: >"$STUB_DESKTOP_FILE"
			fi
		fi
		[ -f "$STUB_DESKTOP_FILE" ] && exit 0
		exit 1
	fi
	;;
*) : ;;
esac
exit 0
STUB
chmod +x "$BIN/pelican"

cat >"$BIN/desktop" <<'STUB'
#!/bin/sh
printf 'desktop %s\n' "$*" >>"$STUB_LOG"
case $1 in
watch) printf 'VNC: connect a client to 127.0.0.1 port 5901\n' ;;
shot) : >"$3" ;; # $1 shot, $2 name, $3 the picture path
esac
exit 0
STUB
chmod +x "$BIN/desktop"

LIST=$WORK/list.json
LOG=$WORK/log
OUT=$WORK/out
ERR=$WORK/err

list_with() { # list_with <state> [<more rows on stdin as name>]
	{
		printf '{"instances":['
		first=1
		for n in "$@"; do
			[ "$first" = 1 ] || printf ','
			first=0
			printf '{"name":"%s","state":"active","image":"agent","memory_current":1024,"memory_max":1048576}' "$n"
		done
		printf ']}'
	} >"$LIST"
}

# run_menu <input, \n separated> [desktop path]
run_menu() {
	: >"$LOG"
	: >"$OUT"
	: >"$ERR"
	desktop=${2:-$WORK/nonexistent}
	printf '%b' "$1" |
		PELICAN=$BIN/pelican \
			STUB_LOG=$LOG STUB_LIST=$LIST \
			FLOCK_DESKTOP=$desktop \
			sh "$MENU" >"$OUT" 2>"$ERR"
}

# ---- 1. every script parses -------------------------------------------------
for f in "$SETUP" "$MENU" "$ROOT/tests/test_menu.sh"; do
	check "sh -n $(basename "$f")" sh -n "$f"
done

if command -v shellcheck >/dev/null 2>&1; then
	for f in "$SETUP" "$MENU" "$ROOT/tests/test_menu.sh"; do
		check "shellcheck $(basename "$f")" shellcheck -s sh -S warning "$f"
	done
else
	printf 'ok   shellcheck not installed: static analysis skipped\n'
fi

# ---- 2. start a new helper --------------------------------------------------
list_with helper-1
run_menu '1\n\n9\n'
check "start: spawns helper-2, the first free number" contains "$LOG" "spawn helper-2 --agent claude"
check "start: says it is ready" contains "$OUT" "helper-2 is ready"
check "start: no stderr" missing "$ERR" "error"

# ---- 3. see what my helpers are doing --------------------------------------
list_with helper-1
run_menu '4\n\n9\n'
check "see: asks for the list" contains "$LOG" "list --json"
check "see: names the helper" contains "$OUT" "helper-1"
check "see: says what it is up to" contains "$OUT" "ready"

# ---- 4. ask a helper something ---------------------------------------------
list_with helper-1
run_menu '3\nwhat is a good name for a cat?\n\n9\n'
check "ask: one turn in the helper, waking it" contains "$LOG" "turn helper-1 what is a good name for a cat? --wake"
check "ask: the reply is shown" contains "$OUT" "Here is the answer you asked for."

# ---- 5. ask the right helper when there are two ----------------------------
list_with helper-1 helper-2
run_menu '3\n2\nadd two numbers\n\n9\n'
check "ask: number 2 means helper-2" contains "$LOG" "turn helper-2 add two numbers --wake"
check "ask: not helper-1" missing "$LOG" "turn helper-1"

# ---- 6. let a helper rest --------------------------------------------------
list_with helper-1
run_menu '6\n\n9\n'
check "rest: hibernates it" contains "$LOG" "hibernate helper-1"

# ---- 7. wake a helper ------------------------------------------------------
printf '{"instances":[{"name":"helper-1","state":"hibernated"}]}' >"$LIST"
run_menu '7\n\n9\n'
check "wake: resumes it" contains "$LOG" "resume helper-1"

# ---- 8. say goodbye: confirmed ---------------------------------------------
list_with helper-1
run_menu '8\ny\n\n9\n'
check "goodbye: destroys it after a yes" contains "$LOG" "destroy helper-1"

# ---- 9. say goodbye: refused -----------------------------------------------
run_menu '8\nn\n\n9\n'
check "goodbye: keeps it after a no" missing "$LOG" "destroy helper-1"
check "goodbye: says it kept it" contains "$OUT" "kept it"

# ---- 10. start a helper with its own screen --------------------------------
list_with helper-1
run_menu '2\n\n9\n' "$BIN/desktop"
check "screen: starts helper-2 with a screen of its own" contains "$LOG" "desktop up helper-2"
check "screen: says it is ready" contains "$OUT" "helper-2 is ready and has its own screen"
check "screen: points at the two useful entries" contains "$OUT" "Pick 3 to ask it something, or 5 to look at its screen"
run_menu '2\n\n9\n'
check "screen: without the screen tools it explains, without jargon" contains "$OUT" "screen tools are not installed"

# ---- 11. a picture of a screen now -----------------------------------------
list_with helper-1
run_menu '5\n1\n\n9\n' "$BIN/desktop"
check "picture: asks for a picture of the helper's screen" contains "$LOG" "desktop shot helper-1 "
check "picture: says where the picture is" contains "$OUT" "The picture is saved in"
check "picture: the file it names is a png" contains "$OUT" "screen-helper-1-" 
run_menu '5\n1\n\n9\n'
check "picture: without the screen tools it says so instead" missing "$LOG" "desktop shot"

# ---- 12. a live view -------------------------------------------------------
list_with helper-1
run_menu '5\n2\n\n9\n' "$BIN/desktop"
check "live view: asks the screen tools for a view" contains "$LOG" "desktop watch helper-1"
check "live view: gives the address to open" contains "$OUT" "Open a viewer at 127.0.0.1:5901"
check "live view: gives the one-line laptop tip" contains "$OUT" "ssh -L 5901:127.0.0.1:5901"
check "live view: says the laptop line is refused, and what to do instead" contains "$OUT" "may not forward ports"

# ---- 13. a screen submenu entry that is not there --------------------------
list_with helper-1
run_menu '5\n3\n\n9\n' "$BIN/desktop"
check "watch: going back changes nothing" missing "$LOG" "desktop "


# ---- 14. leave -------------------------------------------------------------
list_with helper-1
run_menu '9\n'
check "leave: exits 0" [ "$?" = 0 ]
check "leave: changes nothing" missing "$LOG" "spawn"
check "leave: changes nothing (destroy)" missing "$LOG" "destroy"

# ---- 15. no jargon, no shell ----------------------------------------------
list_with helper-1
run_menu '2\n\n5\n1\n\n9\n' "$BIN/desktop"
for word in instance container daemon ' spawn'; do
	check "menu output never says '$word'" missing "$OUT" "$word"
done
# The one exec is the vnc bridge, which is not a shell.
no_shell_exec() { ! grep -F 'exec ' "$MENU" | grep -vF 'exec "$FLOCK_DESKTOP" bridge "$2"' | grep -q .; }
check "menu never starts a shell" no_shell_exec

# ---- 16. an unreachable service is explained, not dumped -------------------
printf '' >"$LIST"
cat >"$BIN/pelican" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_LOG"
exit 1
STUB
chmod +x "$BIN/pelican"
run_menu '4\n\n9\n'
check "unreachable: says so in plain words" contains "$OUT" "cannot reach the helper service"
# put the working stub back
cat >"$BIN/pelican" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_LOG"
case $1 in
list) [ -f "$STUB_LIST" ] && cat "$STUB_LIST" ;;
spawn) printf 'spawned\n' ;;
turn) printf 'Here is the answer you asked for.\n' ;;
esac
exit 0
STUB
chmod +x "$BIN/pelican"

# ---- 17. setup.sh --dry-run changes nothing --------------------------------
if [ "$(id -u)" = 0 ]; then
	CFG=/etc/pelican/pelican.toml
	DROP=/etc/ssh/sshd_config.d/60-flock-helper.conf
	before=
	[ -f "$CFG" ] && before=$(sha256sum "$CFG" | awk '{print $1}')
	# The host may already be set up: what matters is that the dry run changes
	# nothing, so the state is taken before it runs instead of being assumed.
	had_user=$(getent passwd helper 2>/dev/null | wc -l)
	had_drop=0
	[ -f "$DROP" ] && had_drop=1
	printf '' | sh "$SETUP" --dry-run >"$OUT" 2>"$ERR"
	check "dry run: exits 0" [ "$?" = 0 ]
	check "dry run: prints the steps" contains "$OUT" "==>"
	check "dry run: says it changed nothing" contains "$OUT" "Nothing was changed"
	check "dry run: names the ssh line" contains "$OUT" "ssh helper@"
	after=
	[ -f "$CFG" ] && after=$(sha256sum "$CFG" | awk '{print $1}')
	check "dry run: pelican.toml is untouched" [ "$before" = "$after" ]
	check "dry run: the helper login is unchanged" [ "$had_user" = "$(getent passwd helper 2>/dev/null | wc -l)" ]
	drop_now=0
	[ -f "$DROP" ] && drop_now=1
	check "dry run: the sshd drop-in is unchanged" [ "$had_drop" = "$drop_now" ]
else
	printf 'ok   not root: setup.sh --dry-run checks skipped\n'
fi

# ---- 17b. the screen image is built the first time a screen is asked for -----
# A fake builder stands in for systemd + flock-screen-build: it waits for the
# request file, then reports ready (or failed) the way the real one does.
DESK_FILE=$WORK/desktop.built
REQ=$WORK/screen.request
STATE=$WORK/screen.state
SCREEN_ENV="STUB_DESKTOP_FILE=$DESK_FILE FLOCK_SCREEN_REQUEST=$REQ FLOCK_SCREEN_STATE=$STATE FLOCK_SCREEN_POLL=0.2 FLOCK_SCREEN_WAIT=20"
cat >"$BIN/pelican-lazy" <<'STUB'
#!/bin/sh
# A stub: records the argv it was given, answers the two calls the menu makes.
printf '%s\n' "$*" >>"$STUB_LOG"
case $1 in
list) [ -f "$STUB_LIST" ] && cat "$STUB_LIST" ;;
spawn)
	printf 'spawned\n'
	;;
turn)
	printf 'Here is the answer you asked for.\n'
	;;
hibernate | resume | destroy) : ;;
image)
	# STUB_DESKTOP_FILE set: the desktop image exists only once that file does. The
	# stub doubles as the builder systemd would start: when it finds the request
	# file it builds (creates the file) or, with STUB_BUILD_FAIL, reports failure.
	if [ "$2" = inspect ] && [ "$3" = desktop ] && [ -n "${STUB_DESKTOP_FILE:-}" ] && [ ! -f "$STUB_DESKTOP_FILE" ]; then
		if [ -f "${FLOCK_SCREEN_REQUEST:-/nonexistent}" ]; then
			rm -f "$FLOCK_SCREEN_REQUEST"
			if [ -n "${STUB_BUILD_FAIL:-}" ]; then
				printf 'failed: %s\n' "$STUB_BUILD_FAIL" >"$FLOCK_SCREEN_STATE"
			else
				: >"$STUB_DESKTOP_FILE"
			fi
		fi
		[ -f "$STUB_DESKTOP_FILE" ] && exit 0
		exit 1
	fi
	;;
*) : ;;
esac
exit 0
STUB
chmod +x "$BIN/pelican-lazy"
list_with
run_screen() { # run_screen <input>
	: >"$LOG"
	: >"$OUT"
	printf '%b' "$1" |
		env PELICAN="$BIN/pelican-lazy" STUB_LOG="$LOG" STUB_LIST="$LIST" FLOCK_DESKTOP="$BIN/desktop" \
			$SCREEN_ENV sh "$MENU" >"$OUT" 2>"$ERR"
}
rm -f "$DESK_FILE" "$REQ" "$STATE"
run_screen '2\n\n9\n'
check "lazy screen: first request says it is getting the screen ready" contains "$OUT" "Getting the screen ready, about"
check "lazy screen: it says this only happens once" contains "$OUT" "only happens the first time"
check "lazy screen: the helper is started once the image exists" contains "$LOG" "desktop up helper-1"
check "lazy screen: the request file was consumed by the builder" [ ! -f "$REQ" ]

run_screen '2\n\n9\n'
check "lazy screen: second request does not wait again" missing "$OUT" "Getting the screen ready"
check "lazy screen: second request leaves no request file" [ ! -f "$REQ" ]
check "lazy screen: second request starts the helper" contains "$LOG" "desktop up helper-1"

rm -f "$DESK_FILE" "$REQ" "$STATE"
STUB_BUILD_FAIL="no space left on device" run_screen '2\n\n9\n'
check "lazy screen: a failed build is explained in plain words" contains "$OUT" "could not be made ready"
check "lazy screen: the reason is shown" contains "$OUT" "no space left on device"
check "lazy screen: nothing is started after a failed build" missing "$LOG" "desktop up"

rm -f "$DESK_FILE" "$STATE"
: >"$LOG"
: >"$OUT"
printf '2\n\n9\n' |
	env PELICAN="$BIN/pelican-lazy" STUB_LOG="$LOG" STUB_LIST="$LIST" FLOCK_DESKTOP="$BIN/desktop" \
		STUB_DESKTOP_FILE="$DESK_FILE" FLOCK_SCREEN_REQUEST="$WORK/no-such-dir/screen.request" \
		FLOCK_SCREEN_STATE="$STATE" sh "$MENU" >"$OUT" 2>"$ERR"
check "lazy screen: no way to ask says who to ask" contains "$OUT" "flock-screen-build"
check "lazy screen: and starts nothing" missing "$LOG" "desktop up"

# flock-screen-build against a stub pelican: builds once, then says ready.
cat >"$BIN/pelican-builder" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_LOG"
case "$1 $2 $3" in
"image inspect desktop") [ -f "$STUB_DESKTOP_FILE" ] ;;
"image inspect agent") exit 0 ;;
"image extend agent") : >"$STUB_DESKTOP_FILE" ;;
esac
STUB
chmod +x "$BIN/pelican-builder"
rm -f "$DESK_FILE" "$STATE" "$REQ"
: >"$LOG"
: >"$REQ"
env PELICAN="$BIN/pelican-builder" STUB_LOG="$LOG" STUB_DESKTOP_FILE="$DESK_FILE" \
	FLOCK_SCREEN_STATE="$STATE" FLOCK_SCREEN_REQUEST="$REQ" sh "$ROOT/flock-screen-build"
check "screen build: ends ready" contains "$STATE" "ready"
check "screen build: extends the agent image into desktop" contains "$LOG" "image extend agent --name desktop"
check "screen build: removes the request" [ ! -f "$REQ" ]
: >"$LOG"
env PELICAN="$BIN/pelican-builder" STUB_LOG="$LOG" STUB_DESKTOP_FILE="$DESK_FILE" \
	FLOCK_SCREEN_STATE="$STATE" FLOCK_SCREEN_REQUEST="$REQ" sh "$ROOT/flock-screen-build"
check "screen build: a second run builds nothing" missing "$LOG" "image extend"

# ---- 17c. setup.sh: steps that overlap, timings, release download ------------
# setup.sh sourced with FLOCK_SOURCE_ONLY=1 defines its functions and stops.
src_setup() { FLOCK_SOURCE_ONLY=1 sh -c 'f=$1; shift; cmd=$*; set --; . "$f"; eval "$cmd"' _ "$SETUP" "$@"; }

# Overlap is proved with a handshake, not a clock: each job says it started, then
# waits (bounded) until the other has started too. Run one after the other, the
# first would never see the second and says so.
HS=$WORK/handshake
export HS
rm -rf "$HS"
mkdir -p "$HS"
src_setup 'SEQ=0
fa() { : >"$HS/a"; i=0; while [ ! -f "$HS/b" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done; [ -f "$HS/b" ] && echo A-done || echo A-alone; }
fb() { : >"$HS/b"; i=0; while [ ! -f "$HS/a" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done; [ -f "$HS/a" ] && echo B-done || echo B-alone; }
bg_start a fa; bg_start b fb; bg_join a; bg_join b' >"$OUT" 2>"$ERR"
check "parallel: both jobs ran and their words are shown in order" sh -c "grep -n done '$OUT' | tr '\n' ' ' | grep -q 'A-done.*B-done'"
check "parallel: each job saw the other running at the same time" missing "$OUT" "alone"

now_s=$(date +%s.%N)
src_setup 'SEQ=1
fa() { sleep 0.4; echo A-done; }
fb() { sleep 0.4; echo B-done; }
bg_start a fa; bg_start b fb; bg_join a; bg_join b' >"$OUT" 2>"$ERR"
took_s=$(awk -v a="$now_s" -v b="$(date +%s.%N)" 'BEGIN { printf "%.2f", b - a }')
check "sequential: --sequential runs them one after the other (took ${took_s}s, over 0.75)" awk -v t="$took_s" 'BEGIN { exit !(t > 0.75) }'

src_setup 'SEQ=0
fc() { echo about-to-fail; exit 3; }
bg_start c fc; bg_join c; echo SHOULD-NOT-REACH' >"$OUT" 2>"$ERR"
rc=$?
check "parallel: a failed job stops setup" [ "$rc" != 0 ]
check "parallel: the failed job's words are shown" contains "$OUT" "about-to-fail"
check "parallel: and setup says which job failed" contains "$ERR" "c did not finish"
check "parallel: nothing runs after the failure" missing "$OUT" "SHOULD-NOT-REACH"

src_setup 'SEQ=0
fd() { false; echo AFTER-FALSE; }
bg_start d fd; bg_join d' >"$OUT" 2>"$ERR"
check "parallel: a job keeps stopping at its first failing command" missing "$OUT" "AFTER-FALSE"

src_setup 'SEQ=0 TIMINGS=1
fe() { step "slow thing"; sleep 0.2; took; }
bg_start e fe; bg_join e; print_timings' >"$OUT" 2>"$ERR"
check "timings: --timings lists the step" contains "$OUT" "slow thing"
check "timings: parallel jobs are marked" contains "$OUT" "(in parallel) e"
check "timings: it prints the wall clock" contains "$OUT" "wall clock"
src_setup 'SEQ=0 TIMINGS=0; fe() { step "slow thing"; took; }; fe; print_timings' >"$OUT" 2>"$ERR"
check "timings: nothing extra without --timings" missing "$OUT" "wall clock"

# a release download against a stub gh: checked before anything is unpacked
GH=$WORK/ghbin
mkdir -p "$GH"
REL=$WORK/relsrc
NAME=pelican-9.9.9-$(uname -m)-linux
mkdir -p "$REL/$NAME/bin"
printf '#!/bin/sh\necho pelican 9.9.9\n' >"$REL/$NAME/bin/pelican"
chmod +x "$REL/$NAME/bin/pelican"
printf '#!/bin/sh\n' >"$REL/$NAME/install.sh"
tar -C "$REL" -czf "$REL/$NAME.tar.gz" "$NAME"
( cd "$REL" && sha256sum "$NAME.tar.gz" >sha256sums )
cat >"$GH/gh" <<'STUB'
#!/bin/sh
case "$1 $2" in
"auth status") exit 0 ;;
"release list") echo v9.9.9 ;;
"release view") echo v9.9.9 ;;
"release download")
	while [ $# -gt 0 ]; do [ "$1" = --dir ] && d=$2; shift; done
	cp "$GH_REL/$GH_NAME.tar.gz" "$GH_REL/sha256sums" "$d/"
	[ -z "${GH_TAMPER:-}" ] || printf 'x' >>"$d/$GH_NAME.tar.gz"
	;;
esac
STUB
chmod +x "$GH/gh"
rel_env="PATH=$GH:$PATH GH_REL=$REL GH_NAME=$NAME"
env $rel_env sh -c 'FLOCK_SOURCE_ONLY=1; export FLOCK_SOURCE_ONLY; f=$1; set --; . "$f"; DRY=0; fetch_release && echo "BIN=$BIN" && echo "REL_DIR=$REL_DIR"' _ "$SETUP" >"$OUT" 2>"$ERR"
check "release: a good tarball is downloaded and checked" contains "$OUT" "downloaded and checked"
check "release: the binary comes from the tarball" sh -c "grep -q '^BIN=.*/$NAME/bin/pelican\$' '$OUT'"
env $rel_env GH_TAMPER=1 sh -c 'FLOCK_SOURCE_ONLY=1; export FLOCK_SOURCE_ONLY; f=$1; set --; . "$f"; DRY=0; fetch_release || echo "rc=$?"' _ "$SETUP" >"$OUT" 2>"$ERR"
check "release: a tampered tarball is refused" contains "$OUT" "does not match its checksum"
check "release: and the caller is told no" contains "$OUT" "rc=1"
check "release: --from-source is a known option" sh -c "sh '$SETUP' --help | grep -q -- --from-source"

# The repository's newest tag was a pre-release (v0.6.0-alpha.1) while the newest
# release that is not one is the older v0.1.1, so "newest tag" is the wrong
# question: /releases/latest has to answer it.
GH2=$WORK/gh2bin
mkdir -p "$GH2"
cat >"$GH2/gh" <<'STUB'
#!/bin/sh
case "$1 $2" in
"auth status") exit 0 ;;
"release list") printf 'v0.6.0-alpha.1\n' ;;
"release view") printf 'v0.1.1\n' ;;
esac
exit 0
STUB
chmod +x "$GH2/gh"
env PATH=$GH2:$PATH sh -c 'FLOCK_SOURCE_ONLY=1; export FLOCK_SOURCE_ONLY; f=$1; set --; . "$f"; release_version' _ "$SETUP" >"$OUT" 2>"$ERR"
check "release: the newest release is asked for by name" contains "$OUT" "0.1.1"
check "release: a pre-release tag listed first is not chosen" missing "$OUT" "alpha"
env PATH=$GH2:$PATH sh -c 'FLOCK_SOURCE_ONLY=1; export FLOCK_SOURCE_ONLY; f=$1; set --; . "$f"; PRERELEASE=1; release_version' _ "$SETUP" >"$OUT" 2>"$ERR"
check "release: --prerelease does take the pre-release tag" contains "$OUT" "0.6.0-alpha.1"
check "release: --prerelease is a known option" sh -c "sh '$SETUP' --help | grep -q -- --prerelease"

# A registry that has nothing but pre-releases: the loader says so and takes the
# release it knows (0.1.1) instead, checksum check and all.
REL2=$WORK/rel2
NAME2=pelican-0.1.1-$(uname -m)-linux
mkdir -p "$REL2/$NAME2/bin"
printf '#!/bin/sh\necho "pelican 0.1.1"\n' >"$REL2/$NAME2/bin/pelican"
chmod +x "$REL2/$NAME2/bin/pelican"
printf '#!/bin/sh\n' >"$REL2/$NAME2/install.sh"
tar -C "$REL2" -czf "$REL2/$NAME2.tar.gz" "$NAME2"
( cd "$REL2" && sha256sum "$NAME2.tar.gz" >sha256sums )
GH3=$WORK/gh3bin
mkdir -p "$GH3"
cat >"$GH3/gh" <<'STUB'
#!/bin/sh
case "$1 $2" in
"auth status") exit 0 ;;
"release view") printf 'v0.6.0-alpha.1\n' ;;
"release download")
	while [ $# -gt 0 ]; do [ "$1" = --dir ] && d=$2; shift; done
	cp "$GH_REL/$GH_NAME.tar.gz" "$GH_REL/sha256sums" "$d/"
	;;
esac
exit 0
STUB
chmod +x "$GH3/gh"
env PATH=$GH3:$PATH GH_REL=$REL2 GH_NAME=$NAME2 sh -c 'FLOCK_SOURCE_ONLY=1; export FLOCK_SOURCE_ONLY; f=$1; set --; . "$f"; DRY=0; fetch_release && "$BIN" version' _ "$SETUP" >"$OUT" 2>"$ERR"
check "release: a release that is only a pre-release is named as one" contains "$OUT" "is a pre-release"
check "release: and 0.1.1 is downloaded and checked instead" contains "$OUT" "downloaded and checked"
check "release: the binary in that tarball reports 0.1.1" contains "$OUT" "pelican 0.1.1"

# ---- 18. Ctrl-C and Ctrl-Z leave the menu standing -------------------------
# The menu has to run as a foreground child here: a non-interactive shell gives
# background jobs SIGINT set to "ignored", and an ignored signal cannot be
# trapped, so a backgrounded menu could not be tested for Ctrl-C at all.
sig_fifo=$WORK/sig.fifo
sig_out=$WORK/sig.out
sig_pid=$WORK/sig.pid
sig_status=$WORK/sig.status
: >"$sig_status"
rm -f "$sig_fifo" "$sig_out" "$sig_pid"
mkfifo "$sig_fifo"
exec 5<>"$sig_fifo"
(
	sleep 0.7
	p=$(cat "$sig_pid" 2>/dev/null)
	kill -INT "$p" 2>/dev/null
	sleep 0.4
	if [ -d "/proc/$p" ]; then printf 'int-alive\n' >>"$sig_status"; else printf 'int-dead\n' >>"$sig_status"; fi
	kill -TSTP "$p" 2>/dev/null
	sleep 0.4
	if [ -d "/proc/$p" ]; then printf 'tstp-alive\n' >>"$sig_status"; else printf 'tstp-dead\n' >>"$sig_status"; fi
	printf '9\n' >&5
) &
sig_job=$!
if command -v timeout >/dev/null 2>&1; then
	timeout 15 sh -c 'echo $$ >"$1"; exec sh "$2"' _ "$sig_pid" "$MENU" <"$sig_fifo" >"$sig_out" 2>&1
	sig_rc=$?
else
	sh -c 'echo $$ >"$1"; exec sh "$2"' _ "$sig_pid" "$MENU" <"$sig_fifo" >"$sig_out" 2>&1
	sig_rc=$?
fi
wait "$sig_job" 2>/dev/null
exec 5>&-
check "ctrl-c: the menu is still standing" contains "$sig_status" "int-alive"
check "ctrl-z: the menu is still standing" contains "$sig_status" "tstp-alive"
check "ctrl-c: it says what it did" contains "$sig_out" "Ctrl-C"
check "ctrl-z: it says what it did" contains "$sig_out" "Ctrl-Z"
check "ctrl-c/ctrl-z: leave still works afterwards" [ "$sig_rc" = 0 ]

# ---- 18. review fixes: literal names, agent choice, screen helper, vnc ------
list_with helper-1
run_menu '2\n\n9\n' "$BIN/desktop"
check "screen: the helper is made with an agent so option 3 can ask it" contains "$LOG" "spawn helper-2 --agent claude --image desktop --network desktop --profile desktop"

# a hibernated helper-1 listed before an active helper.1 must not hide helper.1's state
printf '{"instances":[{"name":"helper-1","state":"hibernated"},{"name":"helper.1","state":"active"}]}' >"$LIST"
run_menu '4\n\n9\n'
check "state: helper.1 is not mistaken for helper-1" sh -c "grep 'helper.1' '$OUT' | grep -q ready"
run_menu '6\n2\n\n9\n'
check "state: resting helper.1 hibernates it (it was not already resting)" contains "$LOG" "hibernate helper.1"

# the agent a helper runs follows what setup wrote
list_with helper-1
printf 'codex\n' >"$WORK/agent"
: >"$LOG"
printf '1\n\n9\n' | PELICAN=$BIN/pelican STUB_LOG=$LOG STUB_LIST=$LIST FLOCK_AGENT_FILE=$WORK/agent \
	FLOCK_DESKTOP=$WORK/nonexistent sh "$MENU" >"$OUT" 2>"$ERR"
check "agent: a codex host starts helpers with codex" contains "$LOG" "spawn helper-2 --agent codex"
printf 'evil; rm -rf /\n' >"$WORK/agent"
: >"$LOG"
printf '1\n\n9\n' | PELICAN=$BIN/pelican STUB_LOG=$LOG STUB_LIST=$LIST FLOCK_AGENT_FILE=$WORK/agent \
	FLOCK_DESKTOP=$WORK/nonexistent sh "$MENU" >"$OUT" 2>"$ERR"
check "agent: anything unexpected in the file means claude" contains "$LOG" "spawn helper-2 --agent claude"
rm -f "$WORK/agent"
ln -s /etc/hostname "$WORK/agent" 2>/dev/null
: >"$LOG"
printf '1\n\n9\n' | PELICAN=$BIN/pelican STUB_LOG=$LOG STUB_LIST=$LIST FLOCK_AGENT_FILE=$WORK/agent \
	FLOCK_DESKTOP=$WORK/nonexistent sh "$MENU" >"$OUT" 2>"$ERR"
check "agent: a symlink in its place is ignored" contains "$LOG" "spawn helper-2 --agent claude"

# a live view that is a unix socket (flock-desktop's current output)
cat >"$BIN/desktop-unix" <<'STUB'
#!/bin/sh
printf 'desktop %s\n' "$*" >>"$STUB_LOG"
case $1 in
watch) printf 'VNC: unix socket /tmp/xdg/helper-1.vnc.sock (owner only); from a laptop: ssh -L 5900:/tmp/xdg/helper-1.vnc.sock USER@HOST, then a VNC client on localhost:5900\n' ;;
bridge) printf 'bridged %s\n' "$2" ;;
esac
exit 0
STUB
chmod +x "$BIN/desktop-unix"
list_with helper-1
run_menu '5\n2\n\n9\n' "$BIN/desktop-unix"
check "live view (unix socket): the address is understood" missing "$OUT" "could not read its address"
check "live view (unix socket): shows the ssh vnc line" contains "$OUT" "vnc helper-1"
check "live view (unix socket): no port forwarding advice" missing "$OUT" "ssh -L"

# SSH_ORIGINAL_COMMAND: vnc NAME goes to the bridge, nothing else does
vnc_run() { # vnc_run <SSH_ORIGINAL_COMMAND>
	: >"$LOG"
	printf '9\n' | env PELICAN="$BIN/pelican" STUB_LOG="$LOG" STUB_LIST="$LIST" FLOCK_DESKTOP="$BIN/desktop-unix" \
		SSH_ORIGINAL_COMMAND="$1" sh "$MENU" >"$OUT" 2>"$ERR"
}
vnc_run 'vnc helper-1'
check "ssh vnc: dispatches to the bridge" contains "$OUT" "bridged helper-1"
check "ssh vnc: no menu" missing "$OUT" "Your helpers"
for bad in 'vnc ../x' 'vnc -x' 'vnc a;id' 'vnc a b' 'vnc $(id)' 'vnc .hidden' 'vnc'; do
	vnc_run "$bad"
	check "ssh vnc: '$bad' never reaches the bridge" missing "$OUT" "bridged"
	check "ssh vnc: '$bad' never runs the bridge program" missing "$LOG" "desktop bridge"
done
vnc_run 'ls -la'
check "ssh other command: still just the menu" contains "$OUT" "Your helpers"

# flock-screen-build: the lock is required, and a state that cannot be written is a failure
cat >"$BIN/pelican-never" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_LOG"
exit 0
STUB
chmod +x "$BIN/pelican-never"
NOFLOCK=$WORK/noflock-bin
mkdir -p "$NOFLOCK"
for t in sh cat rm mv mkdir dirname mktemp tail tr chmod printf; do
	p=$(command -v "$t") && [ -x "$p" ] && ln -sf "$p" "$NOFLOCK/$t"
done
rm -f "$DESK_FILE" "$STATE" "$REQ"
: >"$LOG"
: >"$REQ"
env PATH="$NOFLOCK" PELICAN="$BIN/pelican-never" STUB_LOG="$LOG" FLOCK_SCREEN_STATE="$STATE" FLOCK_SCREEN_REQUEST="$REQ" \
	"$NOFLOCK/sh" "$ROOT/flock-screen-build" >/dev/null 2>&1
check "screen build: no flock(1) means no build" [ "$?" != 0 ]
check "screen build: ... and the request is left alone" [ -f "$REQ" ]
check "screen build: ... and pelican is never called" [ ! -s "$LOG" ]
check "screen build: ... and the state says why" contains "$STATE" "failed: flock"

if command -v flock >/dev/null 2>&1; then
	rm -f "$STATE" "$STATE.lock"
	: >"$REQ"
	: >"$LOG"
	mkdir "$STATE.lock" # opening a directory for writing fails: the lock cannot be taken
	env PELICAN="$BIN/pelican-never" STUB_LOG="$LOG" FLOCK_SCREEN_STATE="$STATE" FLOCK_SCREEN_REQUEST="$REQ" \
		sh "$ROOT/flock-screen-build" >/dev/null 2>&1
	check "screen build: a lock that cannot be opened stops the build" [ "$?" != 0 ]
	check "screen build: ... without consuming the request" [ -f "$REQ" ]
	check "screen build: ... without calling pelican" [ ! -s "$LOG" ]
	rmdir "$STATE.lock"
fi

# the state file cannot be written: nonzero, never a quiet success
rm -rf "$STATE" "$STATE.tmp" "$STATE.lock"
mkdir "$STATE.tmp" # printf > a directory fails
: >"$REQ"
: >"$LOG"
env PELICAN="$BIN/pelican-never" STUB_LOG="$LOG" FLOCK_SCREEN_STATE="$STATE" FLOCK_SCREEN_REQUEST="$REQ" \
	sh "$ROOT/flock-screen-build" >/dev/null 2>&1
check "screen build: an unwritable state file is a failure" [ "$?" != 0 ]
rmdir "$STATE.tmp"

# ---- report ----------------------------------------------------------------
printf '\n%s passed, %s failed\n' "$PASSES" "$FAILS"
[ "$FAILS" = 0 ] || exit 1
exit 0
