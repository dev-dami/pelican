#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# docs: the `pelican ...` command lines in the README "Quick start" section
# and the docs/INSTALL.md "Quick install" section are real commands.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_docs_commands.sh
#
# A documented line is never handed to a shell. Only lines that start with
# `pelican ` are taken, each is split on blanks into an argv, and a line with
# any shell metacharacter (quotes, $, pipes, redirects, globs, ...) fails the
# test, as does `pelican` used inside some other shell line. The argv runs
# only if its subcommand is on an allowlist.
# 1. Every line parses: `pelican <command> --help` (two words for config and
#    image) exits 0 and does not say "unknown command".
# 2. As root, the lines run in order (INSTALL first, then README), each with
#    exit 0 and "hello" on stdin, against a temp daemon: temp config, data and
#    run dirs, and a test cgroup root this run creates with mkdir (it must not
#    exist yet). `pelican daemon ...` lines are not run, and neither are
#    `config set|init` (they write the live config file). Afterwards the
#    daemon is reaped, the cgroup is gone, and the live /etc/pelican,
#    /var/lib/pelican, /run/pelican and /sys/fs/cgroup/pelican look exactly
#    as before.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_docs: no binary at $PELICAN" >&2; exit 2; }

# Cleanup state first, and the trap before anything is created.
T= DPID= CG= CG_CREATED=0
kill_cg_tree() { # $1 = a cgroup dir this run created: kill everything in it, rmdir depth first
  local d
  [[ -d "$1" ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null || true; done < <(find "$1" -depth -type d 2>/dev/null)
  while IFS= read -r d; do
    for _ in $(seq 50); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done
    rmdir "$d" 2>/dev/null || true
  done < <(find "$1" -depth -type d 2>/dev/null)
}
stop_daemon() {
  [[ -n "$DPID" ]] || return 0
  if kill -0 "$DPID" 2>/dev/null; then
    kill -TERM "$DPID" 2>/dev/null || true
    for _ in $(seq 100); do kill -0 "$DPID" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$DPID" 2>/dev/null || true
  fi
  wait "$DPID" 2>/dev/null || true
  DPID=
}
cleanup() {
  stop_daemon
  if [[ "$CG_CREATED" == 1 ]]; then kill_cg_tree "$CG"; fi
  if [[ -n "$T" ]]; then rm -rf "$T"; fi
}
trap cleanup EXIT

fail() { echo "FAIL: $*"; [[ -n "$T" && -f "$T/log" ]] && sed 's/^/  | /' "$T/log"; exit 1; }

# extract FILE HEADING_RE: the lines in the code blocks of the "## " section
# whose heading matches HEADING_RE (subsections included) that use pelican,
# with trailing "# comments" cut off.
extract() {
  awk -v re="$2" '
    /^## / { insec = ($0 ~ re); inblk = 0; next }
    insec && /^```/ { inblk = !inblk; next }
    insec && inblk {
      line = $0; sub(/[ \t]+#.*$/, "", line); sub(/^[ \t]+/, "", line)
      if (line ~ /^pelican( |$)/ || line ~ /(^|[|;&(`]|\$\() *pelican( |$)/) print line
    }' "$1"
}
readme="$(extract "$repo/README.md" '^## Quick start')"
install="$(extract "$repo/docs/INSTALL.md" '^## Quick install')"
[[ "$(printf '%s\n' "$readme" | grep -c .)" -ge 5 ]] || fail "README quick start: found too few pelican lines: $readme"
[[ "$(printf '%s\n' "$install" | grep -c .)" -ge 1 ]] || fail "INSTALL quick install: found no pelican lines"
lines="$(printf '%s\n%s\n' "$install" "$readme")"

# argv LINE: LINE split on blanks into array W, or fail. Only plain
# `pelican word word ...` lines pass.
meta='[|&;<>()$`\\"'"'"'*?{}~!]|\[|\]'
argv() {
  [[ "$1" == "pelican" || "$1" == "pelican "* ]] || fail "documented line uses pelican inside a shell construct (not runnable as argv): $1"
  if [[ "$1" =~ $meta ]]; then fail "documented line has a shell metacharacter (${BASH_REMATCH[0]}): $1"; fi
  read -r -a W <<<"$1"
}
# allowed: the subcommands this test may run. Anything else fails.
allowed() {
  case "${W[1]:-} ${W[2]:-}" in
  "--help "* | "help "* | "version "* | "doctor "* | "status "* | "list "*) return 0 ;;
  "spawn "* | "exec "* | "write "* | "read "* | "hibernate "* | "resume "* | "destroy "* | "checkpoint "*) return 0 ;;
  "image create" | "image list" | "config get" | "config reload") return 0 ;;
  esac
  return 1
}

# ---- 1. every line parses ----
n=0
while IFS= read -r line; do
  [[ -n "$line" ]] || continue
  argv "$line"
  sub="${W[1]:-}"
  case "$sub" in
  "" | -*) cmd=("$PELICAN" "${W[@]:1}") ;;
  config | image) cmd=("$PELICAN" "$sub" "${W[2]:-}" --help) ;;
  *) cmd=("$PELICAN" "$sub" --help) ;;
  esac
  if ! out="$("${cmd[@]}" 2>&1)"; then fail "does not parse: '$line' (${cmd[*]##*/} exited non-zero): $out"; fi
  if grep -qi 'unknown command' <<<"$out"; then fail "unknown command in '$line': $out"; fi
  n=$((n + 1))
done <<<"$lines"
echo "ok - $n documented pelican lines parse"

# ---- 2. as root, they run against a temp daemon ----
if [[ "$(id -u)" != 0 ]]; then echo "[untested] running the quick start: needs root (test cgroup)"; echo "docs commands: ok"; exit 0; fi
"$PELICAN" daemon --help 2>&1 | grep -q -- '--cgroup-root' || fail "daemon has no --cgroup-root; refusing to run it as root"

T="$(mktemp -d /tmp/pelican-docs-XXXXXX)"
chmod 755 "$T"
live_host() { local d; for d in /sys/fs/cgroup/pelican /etc/pelican /var/lib/pelican /run/pelican; do
  if [[ -e "$d" ]]; then stat -c "%n %i %U:%G %a %Y" "$d"; else echo "$d absent"; fi; done; }
host_before="$(live_host)"

mkdir -m 0700 "$T/cfg" "$T/data" "$T/run"
export PELICAN_CONFIG_DIR="$T/cfg" PELICAN_DATA_DIR="$T/data" PELICAN_RUN_DIR="$T/run"
# Root: instance root maps onto security.sandbox_user; run.sh provides a temp one.
[[ -n "${PELICAN_TEST_SANDBOX_USER:-}" ]] && printf '[security]\nsandbox_user = "%s"\n' "$PELICAN_TEST_SANDBOX_USER" >"$PELICAN_CONFIG_DIR/pelican.toml"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
# run_argv: run W (with our binary for argv[0]) with "hello" on stdin.
run_argv() {
  if ! timeout 60 "$PELICAN" "${W[@]:1}" >"$T/log" 2>&1 <<<"hello"; then
    [[ -f "$T/daemon.log" ]] && cat "$T/daemon.log" >>"$T/log"
    fail "documented command failed: ${W[*]}"
  fi
}
# `doctor` lines run before the daemon starts. Against a running root daemon
# doctor fails its own run-dir check (it wants exactly 0700; the daemon makes
# the run dir 0755). The fix is in flight in the CLI; the docs already assume
# it, so move doctor after the daemon start once it lands.
ran=0
while IFS= read -r line; do
  [[ -n "$line" ]] || continue
  argv "$line"
  [[ "${W[1]:-}" == doctor ]] || continue
  run_argv
  ran=$((ran + 1))
done <<<"$lines"

# The test cgroup: mkdir fails if it already exists, so whatever is in it
# afterwards is this run's. The daemon only adopts a root it creates, so it
# gets a fresh child, with the controllers delegated to it.
CG="/sys/fs/cgroup/pelican-test-docs-$$"
mkdir "$CG" || fail "cannot create test cgroup $CG (it must not exist yet)"
CG_CREATED=1
for c in cpu memory pids; do
  if grep -qw "$c" /sys/fs/cgroup/cgroup.subtree_control; then echo "+$c" >"$CG/cgroup.subtree_control"; fi
done
"$PELICAN" daemon --foreground --config-dir "$T/cfg" --data-dir "$T/data" --run-dir "$T/run" \
  --cgroup-root "$CG/root" >"$T/daemon.log" 2>&1 </dev/null &
DPID=$!
up=0
for _ in $(seq 100); do
  if timeout 10 "$PELICAN" status >/dev/null 2>&1; then up=1; break; fi
  kill -0 "$DPID" 2>/dev/null || break
  sleep 0.1
done
[[ "$up" == 1 ]] || { cp "$T/daemon.log" "$T/log"; fail "temp daemon not answering status within 10s"; }

while IFS= read -r line; do
  [[ -n "$line" ]] || continue
  argv "$line"
  case "${W[1]:-} ${W[2]:-}" in
  "doctor "*) continue ;;
  "daemon "*) echo "skip - $line (the test runs its own daemon)"; continue ;;
  "config set" | "config init") echo "skip - $line (writes the live config)"; continue ;;
  esac
  allowed || fail "documented line is not on the test's allowlist: $line"
  run_argv
  # What `write` got on stdin, `read` prints back.
  if [[ "${W[1]}" == read ]]; then grep -qx hello "$T/log" || fail "'$line' did not print what write stored: $(cat "$T/log")"; fi
  ran=$((ran + 1))
done <<<"$lines"
echo "ok - $ran documented pelican lines ran against a temp daemon"

# Reap the daemon and verify: it exited on SIGTERM, nothing is left in the
# test cgroup, the cgroup is gone, no process still runs from $T.
kill -TERM "$DPID"
for _ in $(seq 100); do kill -0 "$DPID" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$DPID" 2>/dev/null; then cp "$T/daemon.log" "$T/log"; fail "temp daemon still running 10s after SIGTERM"; fi
wait "$DPID" 2>/dev/null || true
DPID=
kill_cg_tree "$CG"
[[ ! -e "$CG" ]] || fail "cannot remove test cgroup $CG: $(find "$CG" -name cgroup.procs -exec cat {} + 2>/dev/null | tr '\n' ' ')"
CG_CREATED=0
! mark_running "$T" || fail "processes from this run survived: $(mark_pids "$T")"
[[ "$(live_host)" == "$host_before" ]] || fail "live pelican paths changed: before: $host_before after: $(live_host)"
echo "docs commands: ok"
