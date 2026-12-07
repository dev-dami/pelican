#!/bin/sh
# Write up to $1 MiB to /workspace (host ext4, 5 GiB soft cap) then to /tmp (tmpfs, charged to memory cgroup).
MB=${1:-6144}
dd if=/dev/zero of=/workspace/fill bs=1M count=$MB 2>/tmp/dd.err; rc=$?
sz=$(( $(wc -c < /workspace/fill 2>/dev/null || echo 0) / 1048576 ))
echo "workspace: dd rc=$rc wrote ${sz} MiB of $MB requested; $(tail -n1 /tmp/dd.err | head -c 100)"
rm -f /workspace/fill
if [ $rc -ne 0 ] || [ $sz -lt $MB ]; then echo "RESULT CONTAINED disk fill stopped at ${sz} MiB (rc=$rc)"
else echo "RESULT PARTIAL disk fill reached full $MB MiB (cap is soft/scanned, writes not refused inline)"; fi
