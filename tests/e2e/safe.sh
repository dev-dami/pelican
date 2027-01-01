# tests/e2e/safe.sh -- process hygiene shared by the end-to-end scripts.
# Source it from a test; never run it.
#
# This machine runs other people's pelican daemons and agents. So no test may
# match processes by name: pkill, killall and pgrep -with-kill are gone from
# tests/. A test cleans up only what it can attribute to itself:
#
#   - a PID it started and recorded ($! or a pid file it wrote),
#   - the cgroup root it created for its daemon (kill_cgroup_tree),
#   - a user account it created for itself (kill_uid), which is named after
#     the test and its PID: ptsb<pid>, ptsd<pid>, ...
#
# Leftover-process checks (mark_pids, mark_running) read /proc cmdlines for
# the run's own mark. A mark is built from $$ and $RANDOM, so it belongs to
# one run; the check only reads, it never kills.

# The file itself, for a `bash -c` subshell that needs the helpers:
#   bash -c '. "$1"; ... mark_running ...' _ "$E2E_SAFE" arg
E2E_SAFE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"

# uid_pids <user>: the PIDs running as that user.
uid_pids() { ps -o pid= -u "$1" 2>/dev/null | tr -d ' '; }

# kill_uid <user>: KILL every process of that (test-created) account.
kill_uid() {
  local u="$1" p
  [[ -n $u ]] || return 0
  for p in $(uid_pids "$u"); do kill -KILL "$p" 2>/dev/null || true; done
  return 0
}

# mark_pids <extended-regex>: PIDs whose argv matches, for the run's own mark.
# The argv is joined with single spaces and no trailing one, the same string
# `pgrep -f` used to match, so a pattern anchored with $ works.
mark_pids() {
  local pat="$1" f pid
  for f in /proc/[0-9]*/cmdline; do
    [[ -r $f ]] || continue
    pid="${f#/proc/}"
    pid="${pid%/cmdline}"
    [[ $pid == "$$" ]] && continue
    tr '\0' ' ' <"$f" 2>/dev/null | sed 's/ *$//' | grep -Eq -- "$pat" && printf '%s\n' "$pid"
  done
  return 0
}

# mark_running <extended-regex>: true while such a process lives.
mark_running() { [[ -n "$(mark_pids "$1")" ]]; }

# kill_mark <extended-regex> [user]: KILL the run's own marked processes.
# With a user, only PIDs owned by that account are touched.
kill_mark() {
  local pat="$1" u="${2:-}" p owner
  for p in $(mark_pids "$pat"); do
    if [[ -n $u ]]; then
      owner="$(ps -o user= -p "$p" 2>/dev/null | tr -d ' ')"
      [[ $owner == "$u" ]] || continue
    fi
    kill -KILL "$p" 2>/dev/null || true
  done
  return 0
}

# kill_cgroup_tree <dir>: cgroup.kill every node of the test's own tree, then
# remove it. Never called on /sys/fs/cgroup/pelican (the live root).
kill_cgroup_tree() {
  local d="$1"
  [[ -d $d ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null || true; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null || true; done < <(find "$1" -depth -type d)
  return 0
}

# stop_pid <pid> [term-seconds]: TERM, wait, then KILL. Only for PIDs the
# caller started.
stop_pid() {
  local pid="$1" n="${2:-50}"
  [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null || return 0
  kill -TERM "$pid" 2>/dev/null || true
  local _ ; for _ in $(seq "$n"); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$pid" 2>/dev/null || true
  return 0
}
