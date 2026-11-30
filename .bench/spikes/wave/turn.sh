#!/bin/bash
# THROWAWAY SPIKE: run one headless agent turn inside the spike cgroup.
# usage: turn.sh <claude|codex> <agent-id> <resume 0|1> [cgroup-subdir, default agents]
source /root/sail.work/.claude/worktrees/agent-ad76e4993e0a5c0e8/.bench/spikes/wave/lib.sh
k=$1; id=$2; r=$3; sub=${4:-agents}
echo $$ > $CG/$sub/cgroup.procs || exit 99
h=$(agent_home $id)
out=$h/last.out
c="$(turn_cmd $k $h $r)"
[ "$KSM_WRAP" = 1 ] && c="${c/env -i/python3 $W/ksm_exec.py env -i}"
eval "$c" >$out 2>$h/last.err
rc=$?
# children CPU (user sys) of this turn, for CPU-per-turn accounting
times > $h/times; [ -n "$TURNLOG" ] && echo "$k $id $r $rc $(tail -1 $h/times)" >> $TURNLOG
if [ $k = claude ] && [ ! -s $h/sid ]; then jq -r .session_id $out 2>/dev/null > $h/sid; fi
exit $rc
