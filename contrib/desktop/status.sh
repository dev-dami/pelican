#!/bin/sh
# The swaybar status line for a Pelican demo desktop.
#
# `flock-desktop up` fills in @NAME@ and writes this into the instance as
# /workspace/.flock-status, and sway.conf's bar runs it as
# `status_command /workspace/.flock-status`.
#
# It is a script and not a one-line `status_command` because sway's config
# parser splits the line into words, strips the quotes and joins the words back
# with spaces: `printf 'pelican sandbox · %s\n' ...` reaches the shell as
# `printf pelican sandbox · %s\n ...`, and the bar shows the first word only.
# It also has to keep running: swaybar prints "[error reading from status
# command]" the moment its status command exits.

while :; do
	printf 'pelican sandbox · @NAME@ · %s\n' "$(date '+%a %d %b  %H:%M')"
	sleep 5
done
