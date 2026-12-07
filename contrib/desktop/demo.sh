#!/bin/sh
# demo.sh: record the demo in demo.gif, driving a sandboxed desktop from here.
#
#   contrib/desktop/demo.sh [NAME]        NAME defaults to desk1
#
# Runs on the HOST next to a running pelican daemon and touches the desktop
# only through flock-desktop. Every beat in demo.gif is one of the commands
# this script echoes as it goes, so the gif is a transcript: nothing in it is
# drawn, cropped or annotated afterwards.
#
# Frames land in contrib/desktop/frames/ and demo.gif and demo.png are rebuilt
# from them when ffmpeg or ImageMagick is on PATH. The frames are then deleted
# unless FLOCK_DEMO_KEEP=1: ten 1280x800 PNGs are not worth 300 KB in a repo.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
FLOCK="$HERE/flock-desktop"
NAME=${1:-${PELICAN_DESKTOP_NAME:-desk1}}
FRAMES="$HERE/frames"
PAUSE=${FLOCK_DEMO_PAUSE:-0.8}
step=0
best=

say() { printf '%s\n' "$*"; }

# fl CMD...: one flock-desktop command. It is echoed, with its arguments
# quoted, so the transcript above each frame names the command that made it.
fl() {
	printf '$ flock-desktop'
	for arg in "$@"; do
		case $arg in
		*' '* | *"'"*) printf " '%s'" "$arg" ;;
		*) printf ' %s' "$arg" ;;
		esac
	done
	printf '\n'
	"$FLOCK" "$@" >/dev/null
}

# shot LABEL: the next frame, numbered so the gif plays in this order.
shot() {
	step=$((step + 1))
	file=$(printf '%s/%02d-%s.png' "$FRAMES" "$step" "$1")
	"$FLOCK" shot "$NAME" "$file" >/dev/null
	best=$file
	say "  -> $file"
}

rm -rf "$FRAMES"
mkdir -p "$FRAMES"

say "== a fresh desktop, bar up"
# reset, not up: windows left over from an earlier run would be tiled into the
# first frame and the story would start in the middle of itself.
fl reset "$NAME"
shot bar

say "== open a terminal and type an agent's command into it"
fl run "$NAME" foot -T 'agent shell'
sleep "$PAUSE"
shot shell
fl type "$NAME" 'echo "hello from a sandboxed agent"'
sleep "$PAUSE"
shot typed
fl key "$NAME" Return
sleep "$PAUSE"
shot output

say "== open a second terminal, then click between the two"
fl run "$NAME" foot -T 'agent shell 2'
sleep "$PAUSE"
shot second
# The click is only worth filming if it does something: type into whichever
# window it focused, so the frame shows the keys landing there.
fl click "$NAME" 300 400
sleep "$PAUSE"
shot click-left
fl type "$NAME" 'echo "keys follow the click"'
fl key "$NAME" Return
sleep "$PAUSE"
shot left-echo
fl click "$NAME" 950 400
sleep "$PAUSE"
shot click-right
fl type "$NAME" 'uname -a'
fl key "$NAME" Return
sleep "$PAUSE"
shot uname

say "== what the sandbox holds"
fl type "$NAME" 'ls -a /workspace'
fl key "$NAME" Return
sleep "$PAUSE"
shot workspace

# The last frame has both shells, their output, the bar and the focus cue.
cp "$best" "$HERE/demo.png"
say "wrote $HERE/demo.png"

encode() {
	if command -v ffmpeg >/dev/null 2>&1; then
		# 1 fps, 960px wide, and one palette for the whole sequence so the
		# colours do not shift from frame to frame.
		ffmpeg -y -loglevel error -framerate 1 -pattern_type glob \
			-i "$FRAMES/*.png" \
			-vf "scale=960:-1:flags=lanczos,split[a][b];[a]palettegen=stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=3:diff_mode=rectangle" \
			-loop 0 "$HERE/demo.gif" ||
			{ say "ffmpeg failed: demo.gif not rebuilt"; return 1; }
	elif command -v magick >/dev/null 2>&1; then
		magick -delay 100 -loop 0 "$FRAMES/*.png" -resize 960x -layers Optimize "$HERE/demo.gif" ||
			{ say "magick failed: demo.gif not rebuilt"; return 1; }
	elif command -v convert >/dev/null 2>&1; then
		convert -delay 100 -loop 0 "$FRAMES/*.png" -resize 960x -layers Optimize "$HERE/demo.gif" ||
			{ say "convert failed: demo.gif not rebuilt"; return 1; }
	else
		say "no ffmpeg or ImageMagick: demo.gif not rebuilt, frames kept in $FRAMES"
		return 1
	fi
	say "wrote $HERE/demo.gif"
}

encode || {
	say "frames kept in $FRAMES"
	exit 0
}

if [ "${FLOCK_DEMO_KEEP:-0}" = 1 ]; then
	say "kept $FRAMES (FLOCK_DEMO_KEEP=1)"
else
	rm -rf "$FRAMES"
fi
