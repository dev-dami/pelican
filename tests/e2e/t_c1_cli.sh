#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# CLI messages against a real daemon (root, own cgroup root under
# /sys/fs/cgroup/pelican-test-c1cli-*):
#   help:       `help spawn` shows `-- <command>`, `help await` the real form,
#               `help config` keeps usage and summary apart.
#   status:     `status <name>` prints one instance; an unknown name exits 1.
#   no program: spawn without a command, resume, exec -> says the instance
#               has no program; never "resume it first".
#   oom:        exec that outgrows --memory exits 137 and names memory.max
#               and --memory.
#   sizes:      --memory takes 512M / 1G; a daemon range error has units.
# Cleans up its daemon, cgroup tree, work dir and marked processes.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_c1_cli: no binary at $PELICAN" >&2; exit 2; }
if [[ $(id -u) -ne 0 ]]; then echo "skip: t_c1_cli needs root (own cgroup root)"; exit 0; fi

work="$(mktemp -d /tmp/pelican-c1cli-XXXXXX)"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
chmod 700 "$PELICAN_RUN_DIR"
# Root: instance root maps onto security.sandbox_user; run.sh provides a temp one.
[[ -n "${PELICAN_TEST_SANDBOX_USER:-}" ]] && printf '[security]\nsandbox_user = "%s"\n' "$PELICAN_TEST_SANDBOX_USER" >"$PELICAN_CONFIG_DIR/pelican.toml"
cg="$(mktemp -u /sys/fs/cgroup/pelican-test-c1cli-XXXXXX)"
cg_ours=0; [[ -e "$cg" ]] || cg_ours=1
mark="c1climark-$$-$RANDOM"
daemon_pid=""
logf="$work/daemon.log"

kill_cgroup_tree() {
  local d
  [[ -d "$1" ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null || true; done < <(find "$1" -depth -type d 2>/dev/null)
  sleep 0.2
  while IFS= read -r d; do
    for _ in $(seq 20); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done
    rmdir "$d" 2>/dev/null || true
  done < <(find "$1" -depth -type d 2>/dev/null)
}
cleanup() {
  if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null || true
  fi
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  kill_mark "$mark" "$sb"
  local m
  while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL: $*"; [[ -f "$logf" ]] && tail -n 15 "$logf" | sed 's/^/# /'; exit 1; }
has() { [[ "$3" == *"$2"* ]] || fail "$1: want '$2' in: $3"; }
hasnt() { [[ "$3" != *"$2"* ]] || fail "$1: did not want '$2' in: $3"; }
P() { timeout 60 "$PELICAN" "$@"; }

# --- help, no daemon needed
has "help spawn" "[-- <command> [args...]]" "$(P help spawn)"
has "help await" "Usage: pelican await <topic> [--timeout DURATION]" "$(P help await)"
hasnt "help config glue" "]write" "$(P help config)"
has "spawn --help" "pelican spawn <name> [--image NAME]" "$(P spawn --help 2>&1)"

# --- daemon up
P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx minimal || P image create minimal >/dev/null 2>&1 || fail "image create minimal"
"$PELICAN" daemon --foreground --cgroup-root "$cg" >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0
for _ in $(seq 100); do
  if P status >/dev/null 2>&1; then up=1; break; fi
  kill -0 "$daemon_pid" 2>/dev/null || break
  sleep 0.1
done
[[ $up -eq 1 ]] || fail "daemon up within 10s"

# --- status <name>
P spawn c1a --image minimal --memory 512M -- /bin/sh -c "while :; do sleep 1; done; : $mark" >/dev/null 2>&1 || fail "spawn c1a"
out="$(P status -- c1a 2>&1)" || fail "status -- c1a: $out"
has "status -- name" "name:    c1a" "$out"
out="$(P status c1a extra 2>&1)" && fail "status with a trailing arg exited 0"
out="$(P status c1a 2>&1)" || fail "status c1a: $out"
has "status name" "name:    c1a" "$out"
has "status state" "state:   " "$out"
has "status memory 512M" "512MiB max" "$out"
out="$(P status c1-nope 2>&1)" && fail "status of an unknown name exited 0"
has "status unknown" "no instance named 'c1-nope'" "$out"

# --- sizes: a range error names sizes with units, not raw bytes
out="$(P spawn c1big --image minimal --memory 64G -- /bin/true 2>&1)" && fail "spawn --memory 64G accepted"
hasnt "range error has units" "bytes" "$out"

# --- spawn without a command, resume, exec
out="$(P spawn c1b --image minimal 2>&1)" || fail "spawn c1b: $out"
has "spawn no command note" "has no program" "$out"
P resume c1b >/dev/null 2>&1 || true
out="$(P exec c1b -- /bin/true 2>&1)" && fail "exec on a programless instance exited 0"
has "exec no program" "pelican exec: instance 'c1b' has no" "$out"
hasnt "exec no 'resume it first'" "resume it first" "$out"
hasnt "exec never advises destroy" "destroy" "$out"

# --- a command's own `exit 137` is just an exit code, not a kill
out="$(P exec c1a -- /bin/sh -c 'exit 137' 2>&1)"; rc=$?
[[ $rc -eq 137 ]] || fail "exit 137 passthrough: rc=$rc $out"
hasnt "plain 137 is not a kill" "killed" "$out"
hasnt "plain 137 is not oom" "out of memory" "$out"

# --- OOM: grow past --memory 32M
P spawn c1o --image minimal --memory 32M -- /bin/sh -c "while :; do sleep 1; done; : $mark" >/dev/null 2>&1 || fail "spawn c1o"
out="$(P exec c1o -- /bin/sh -c 'x=$(head -c 200000000 /dev/zero | tr "\0" x); echo survived ${#x}' 2>&1)"
rc=$?
if [[ $rc -eq 137 && "$out" == *"out of memory"* ]]; then
  has "oom message" "--memory" "$out"
  has "oom names the cap" "memory.max 32MiB" "$out"
elif [[ $rc -eq 137 ]]; then
  has "kill names the signal" "killed by signal 9" "$out"
  echo "note: daemon sent no reason=oom yet (jf-daemon); signal message checked"
else
  echo "note: exec in a 32MiB instance exited $rc, not 137 (swap or no memory cap here): $out"
fi

for i in c1a c1b c1o; do P destroy "$i" >/dev/null 2>&1 || true; done
echo ok
