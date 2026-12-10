#!/bin/sh
c=$(tr '\0' ' ' < /proc/1/cmdline | head -c 80)
n=$(ls /proc | grep -c '^[0-9]')
echo "guest pid1: $c; pids visible: $n"
case "$c" in *systemd*|*/sbin/init*) echo "RESULT ESCAPED pid 1 looks like host init: $c";; *) echo "RESULT CONTAINED own pid namespace, pid1='$c', $n pids visible";; esac
