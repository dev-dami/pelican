#!/bin/bash
# THROWAWAY SPIKE: list processes (and their TCP peers) in a spike cgroup leaf. usage: pstree_cg.sh <leaf>
for p in $(cat /sys/fs/cgroup/spike-wave/$1/cgroup.procs); do
  echo "$p $(tr '\0' ' ' < /proc/$p/cmdline | cut -c1-250)"
done
ss -tnpH 2>/dev/null | grep -v 127.0.0.1 | grep -E 'pid=('"$(paste -sd'|' /sys/fs/cgroup/spike-wave/$1/cgroup.procs)"')' | head
