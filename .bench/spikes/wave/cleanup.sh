#!/bin/bash
# THROWAWAY SPIKE: tear down everything spike-wave created and print proof.
source /root/sail.work/.claude/worktrees/agent-ad76e4993e0a5c0e8/.bench/spikes/wave/lib.sh
# thaw + kill every process in the spike cgroup tree, then remove leaves bottom-up
for f in $(find $CG -name cgroup.freeze); do echo 0 > $f; done
echo 1 > $CG/cgroup.kill
sleep 1
find $CG -mindepth 1 -depth -type d -exec rmdir {} \;
rmdir $CG
rm -rf $S
# host knobs back to recorded originals
echo 0 > /sys/kernel/mm/ksm/run; echo 100 > /sys/kernel/mm/ksm/pages_to_scan; echo N > /sys/module/zswap/parameters/enabled
echo "--- proof"
ls -d $CG 2>&1
ls -d $S 2>&1
echo "procs: $(pgrep -fc 'spikes/wave|scratchpad/wave/h|mock.js' )"
echo "ksm run=$(cat /sys/kernel/mm/ksm/run) pages_to_scan=$(cat /sys/kernel/mm/ksm/pages_to_scan) pages_sharing=$(cat /sys/kernel/mm/ksm/pages_sharing)"
echo "zswap enabled=$(cat /sys/module/zswap/parameters/enabled)"
echo "port $PORT listeners: $(ss -ltnH "sport = :$PORT" | wc -l)"
free -m | head -3; swapon --show
