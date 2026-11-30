#!/bin/bash
# THROWAWAY SPIKE: start mock LLM inside spike-wave/mock cgroup. usage: start_mock.sh [stream_secs]
source /root/sail.work/.claude/worktrees/agent-ad76e4993e0a5c0e8/.bench/spikes/wave/lib.sh
mkdir -p $S/logs
echo $$ > $CG/mock/cgroup.procs
STREAM_SECS=${1:-8} setsid node $W/mock.js >>$S/logs/mock.log 2>&1 < /dev/null &
sleep 0.5; curl -s 127.0.0.1:$PORT/__stats; echo
