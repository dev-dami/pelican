#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# dx-harness: generic [agents.<name>] adapters against a real daemon.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_harness.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_harness.sh --rootless  # root re-runs it as temp user ptdxh<pid>: light rung
#
# A custom pelican-jsonl agent (tests/e2e/dx_harness_agent.js, no LLM):
# spawn --agent dxh, two turns, the second resumes the first's session
# (resume_args + {session}); events, tool call side effect in the
# workspace, progress topic, no process between turns. The same agent with
# the prompt as a file and on stdin. A plain-text agent (protocol text,
# result exit-code), its failing exit. A non-LLM workload (/bin/sh). An
# unknown agent name is refused naming the configured ones; a bad table is
# refused when the config is loaded.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-dxh-<pid> (root),
# users ptdxhsb<pid> (sandbox) / ptdxh<pid> (--rootless); removes exactly
# those. No network, no real API.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_dx_harness: no binary at $PELICAN" >&2; exit 2; }
AGENT="${DXH_AGENT:-$repo/tests/e2e/dx_harness_agent.js}"
command -v node >/dev/null || { echo "SKIP: needs node"; exit 0; }

if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_dx_harness: --rootless is run as root" >&2; exit 2; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="ptdxh$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-dxh-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-dxh-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_dx_harness: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then kill_uid "$rl_user"; sleep 0.2; userdel "$rl_user" 2>/dev/null; fi
    rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  mkdir -p "$rl_work/bin" "$rl_work/home"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"; cp "$AGENT" "$rl_work/bin/dx_harness_agent.js"
  chmod 755 "$rl_work" "$rl_work/bin" "$rl_work/bin/dx_harness_agent.js"
  chown "$rl_user:" "$rl_work/home"
  mkdir "$rl_cg" && rl_cg_created=1 && echo 256M >"$rl_cg/memory.max"
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$rl_cg" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" DXH_WORK_PARENT="$rl_work/home" \
    DXH_AGENT="$rl_work/bin/dx_harness_agent.js" PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${DXH_WORK_PARENT:-/tmp}/pelican-dxh-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR" "$work/bin"; chmod 700 "$PELICAN_RUN_DIR"
cp "$AGENT" "$work/bin/dx_harness_agent.js"; chmod 755 "$work/bin" "$work/bin/dx_harness_agent.js"
AG="$work/bin/dx_harness_agent.js"
logf="$work/daemon-dxh.log"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-dxh-$$"; [[ -e $cg ]] || cg_ours=1
  sb="ptdxhsb$$"; sb="${sb:0:31}"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
  sb_created=1
fi
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
cleanup() {
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then kill_uid "$sb"; sleep 0.2; userdel "$sb" 2>/dev/null; fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 60 "$PELICAN" "$@"; }
echo "# t_dx_harness: uid=$(id -u) work=$work"

write_config() { # $1 = extra TOML appended
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "128MiB"
memory_max = "128MiB"
storage_max = "64MiB"

[security]
network = "deny"
$([[ $is_root -eq 1 ]] && echo "sandbox_user = \"$sb\"")

[agents]
turn_timeout = "60s"

[agents.dxh]
command = "$AG"
args = ["--prompt", "{prompt}"]
resume_args = ["--resume", "{session}", "--prompt", "{prompt}"]
protocol = "pelican-jsonl"

[agents.dxh-file]
command = "$AG"
args = ["--prompt-file", "{prompt_file}"]
resume_args = ["--resume", "{session}", "--prompt-file", "{prompt_file}"]
prompt = "file"

[agents.dxh-stdin]
command = "$AG"
args = ["--stdin"]
resume_args = ["--resume", "{session}", "--stdin"]
prompt = "stdin"

[agents.plain]
command = "$AG"
args = ["--mode", "text", "--prompt", "{prompt}"]
protocol = "text"
result = "exit-code"
session_id = "none"

[agents.selector]
command = "/bin/sh"
args = ["-c", "echo selected: \"\$1\"; echo workspace: \"\$2\"; ls \"\$2\"", "sh", "{prompt}", "{workspace}"]
protocol = "text"
result = "exit-code"
session_id = "none"
env = ["DXH_FLAVOUR=plain"]
$1
EOF
}
write_config ""

# A bad table is refused with its key named.
cp "$PELICAN_CONFIG_DIR/pelican.toml" "$work/good.toml"
write_config $'[agents.broken]\ncommand = "/bin/true"\nprotocol = "text"'
out="$(P config get agents.turn_timeout 2>&1)"
check "config load refuses protocol text without result = exit-code" grep -q 'agents.broken.*exit-code' <<<"$out" || diag "$out"
write_config $'[agents.claude]\ncommand = "/bin/true"\nargs = ["x"]'
out="$(P config get agents.turn_timeout 2>&1)"
check "config load: the built-in [agents.claude] takes only command" grep -q "takes only 'command'" <<<"$out" || diag "$out"
cp "$work/good.toml" "$PELICAN_CONFIG_DIR/pelican.toml"
out="$(P config get agents.turn_timeout 2>&1)"; check "config load accepts the adapters" test $? -eq 0 || diag "$out"

if [[ $is_root -eq 1 ]]; then
  out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
fi
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
(umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
diag "rung: $(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"

meta_session() { local f="$PELICAN_DATA_DIR/instances/$1/sessions/default.json"; if [[ -f $f ]]; then sed -n 's/.*"harness_session":"\([^"]*\)".*/\1/p' "$f"; else sed -n 's/.*"session":"\([^"]*\)".*/\1/p' "$PELICAN_DATA_DIR/instances/$1/agent.json" 2>/dev/null; fi; }
procs_of() {
  if [[ $is_root -eq 1 ]]; then find "$cg" -path "*$1*" -name cgroup.procs -exec cat {} + 2>/dev/null; else pgrep -f "$AG" 2>/dev/null; fi
}

out="$(P spawn x1 --agent nosuch 2>&1)"
check "spawn --agent nosuch is refused naming the configured adapters" grep -q "adapters configured are claude, codex, dxh" <<<"$out" || diag "$out"

leg() { # $1 = adapter  $2 = instance
  local ad=$1 i=$2 out rc s1 s2
  out="$(P spawn "$i" --agent "$ad" 2>&1)"; check "$ad: spawn $i --agent $ad" test $? -eq 0 || diag "$out"
  out="$(P turn "$i" "first-$ad-$$" --json 2>"$work/$i.t1.err")"; rc=$?
  check "$ad: turn 1 exits 0" test $rc -eq 0 || { diag "$out"; diag "$(cat "$work/$i.t1.err")"; diag "$(tail -15 "$logf")"; }
  s1="$(meta_session "$i")"
  check "$ad: turn 1 saved the harness session" test -n "$s1"
  check "$ad: events carry agent=$ad, text_delta, tool_use, progress" bash -c 'grep -q "\"topic\":\"'"$i"'.agent.text_delta\"" <<<"$1" && grep -q "\"topic\":\"'"$i"'.agent.tool_use\"" <<<"$1" && grep -q "\"topic\":\"'"$i"'.agent.progress\"" <<<"$1" && grep -q "\"agent\":\"'"$ad"'\"" <<<"$1"' _ "$out" || diag "$out"
  out="$(P read "$i" marker-dxh.txt 2>&1)"
  check "$ad: the harness ran in the workspace (side effect)" test "$out" = "turn 1" || diag "read: $out"
  sleep 0.3
  check "$ad: no process in the instance between turns" test -z "$(procs_of "$i")"
  out="$(P turn "$i" "second-$ad-$$" --json 2>&1)"; rc=$?
  check "$ad: turn 2 exits 0" test $rc -eq 0 || diag "$out"
  s2="$(meta_session "$i")"
  check "$ad: turn 2 keeps the session ($s1)" test -n "$s1" -a "$s1" = "$s2"
  check "$ad: turn 2 resumed: its result names turn 1's prompt" grep -q "turn 2 of session $s1; history: first-$ad-$$" <<<"$out" || diag "$out"
}
leg dxh h1
leg dxh-file h2
leg dxh-stdin h3

# A prompt past one argv element (uploaded: turn --prompt-file) to an adapter
# that takes it on argv is refused, naming the fix; prompt = "stdin" takes it.
head -c 130000 /dev/zero | tr '\0' a >"$work/big-prompt.txt"
refused_with() { [[ $1 -ne 0 ]] || return 1; local o=$2; shift 2; local p; for p in "$@"; do grep -qF -- "$p" <<<"$o" || return 1; done; }
out="$(P turn h1 --prompt-file "$work/big-prompt.txt" 2>&1)"; rc=$?
check "dxh (argv): an uploaded prompt over one argv element is refused clearly" refused_with "$rc" "$out" "takes its prompt on argv" "one command-line argument" 'prompt = "stdin"' || diag "rc=$rc ${out:0:400}"
out="$(P turn h3 --prompt-file "$work/big-prompt.txt" 2>&1)"; rc=$?
check "dxh-stdin: the same uploaded prompt runs" test $rc -eq 0 || diag "rc=$rc ${out:0:400}"

out="$(P spawn p1 --agent plain 2>&1)"; check "plain: spawn" test $? -eq 0 || diag "$out"
out="$(P turn p1 "hello-plain-$$" 2>&1)"; rc=$?
okhas() { [[ $1 -eq 0 ]] || return 1; local o=$2; shift 2; local p; for p in "$@"; do grep -qF -- "$p" <<<"$o" || return 1; done; }
check "plain: a text agent's turn exits 0 with its stdout as the message" okhas "$rc" "$out" "text-agent got: hello-plain-$$" "cwd=" "/workspace" || diag "$out"
check "plain: no session is stored" test -z "$(meta_session p1)"
out="$(P turn p1 "fail exit=3" 2>&1)"; rc=$?
check "plain: exit 3 is a failed turn" test $rc -ne 0 || diag "$out"

out="$(P spawn s1 --agent selector 2>&1)"; check "selector: spawn (non-LLM /bin/sh)" test $? -eq 0 || diag "$out"
P write s1 unit_a.py <<<"x" >/dev/null 2>&1
out="$(P turn s1 "unit_a.py" 2>&1)"; rc=$?
check "selector: the shell workload ran with the prompt as its argument" okhas "$rc" "$out" "selected: unit_a.py" "workspace: /" "unit_a.py" || diag "$out"

check "daemon log has no panic" bash -c '! grep -qi "panic" "$1"' _ "$logf" || diag "$(grep -i panic "$logf" | head -5)"
echo "1..$n"
[[ $failed -eq 0 ]]
