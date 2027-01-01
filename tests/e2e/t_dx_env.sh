#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# dx-env: an instance is an environment (ADR 0002 §1). Against a real daemon
# and the local mock LLM (tests/e2e/a2_agent_mock.js):
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_env.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_env.sh --rootless  # root re-runs it as temp user ptdxe<pid>: light rung
#   DXENV_NETWORK=deny PELICAN=... bash tests/e2e/t_dx_env.sh       # gateway in the instance netns, turns join the anchor's
#
# One claude agent instance: turn 1 with nothing else running, then 0
# processes in the instance between turns (no anchor); a dev server started
# with `proc start` (the namespace anchor starts on demand); exec on the
# agent instance sees the dev server (same pid namespace) and fetches from it
# (same loopback); a second agent session (`session open`), turns in both
# sessions while the dev server runs (each session keeps its own harness
# session; the turn's tool sees the dev server: it joined the namespaces);
# an input/attach round trip through a `cat` process; `proc kill`; then the
# anchor goes and the instance is back to 0 processes. The anchor's RSS is
# printed as a diag line.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-dxenv-<pid>
# (root), users ptdxs<pid> (sandbox) / ptdxe<pid> (--rootless); removes
# exactly those. No real API is called (fake keys, 127.0.0.1 only).
# SKIP (exit 0) when node or claude is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_dx_env: no binary at $PELICAN" >&2; exit 2; }
MOCK="${DXE_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"

find_bins() {
  command -v node >/dev/null || return 1
  CL="${DXE_CLAUDE:-}"
  if [[ -z $CL ]]; then command -v claude >/dev/null || return 1; CL="$(readlink -f "$(command -v claude)")"; fi
}

if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_dx_env: --rootless is run as root" >&2; exit 2; }
  find_bins || { echo "SKIP: needs node, claude"; exit 0; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="ptdxe$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-dxenv-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-dxenv-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_dx_env: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then kill_uid "$rl_user"; sleep 0.2; userdel "$rl_user" 2>/dev/null; fi
    rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  mkdir -p "$rl_work/bin" "$rl_work/home"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"; cp "$MOCK" "$rl_work/bin/mock.js"
  ln "$CL" "$rl_work/bin/claude" 2>/dev/null || cp "$CL" "$rl_work/bin/claude"
  chmod 755 "$rl_work" "$rl_work/bin"; chmod 644 "$rl_work/bin/mock.js"
  chown "$rl_user:" "$rl_work/home"
  mkdir "$rl_cg" && rl_cg_created=1 && echo 768M >"$rl_cg/memory.max"
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$rl_cg" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" DXE_WORK_PARENT="$rl_work/home" \
    DXE_CLAUDE="$rl_work/bin/claude" DXE_MOCK="$rl_work/bin/mock.js" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

find_bins || { echo "SKIP: needs node, claude"; exit 0; }
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${DXE_WORK_PARENT:-/tmp}/pelican-dxenv-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-dxenv-$$"; [[ -e $cg ]] || cg_ours=1
  sb="ptdxs$$"; sb="${sb:0:31}"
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
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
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
P()     { timeout 120 "$PELICAN" "$@"; }
echo "# t_dx_env: uid=$(id -u) work=$work claude=$CL"

PORT=$((21000 + $$ % 20000)); WEB=$((PORT + 1))
REQLOG="$reqlog" PORT=$PORT STREAM_SECS=0 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
mockset() { (exec 3<>/dev/tcp/127.0.0.1/$PORT; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null); }
urlenc() { node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$1"; }

key_cl="sk-ant-fake-$$-$RANDOM-claudekey"
printf '%s\n' "$key_cl" >"$work/etc/claude.key"; chmod 600 "$work/etc/claude.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "256MiB"
memory_max = "256MiB"
storage_max = "64MiB"

[security]
network = "${DXENV_NETWORK:-host}"   # DXENV_NETWORK=deny: the gateway listens inside the instance netns (turns join the anchor)
$([[ $is_root -eq 1 ]] && echo "sandbox_user = \"$sb\"")

[agents]
claude = "$CL"
claude_base_url = "http://127.0.0.1:$PORT"
turn_timeout = "120s"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"

[agents.gateway]
allow_http_loopback = true
EOF

if [[ $is_root -eq 1 ]]; then
  out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
fi
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
(umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
diag "rung: $(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"

# Every process of instance $1 (the only one): root, every instance cgroup; rootless (no
# delegation), the run's own CLI / anchor binaries and test markers.
inst_procs() {
  if [[ $is_root -eq 1 ]]; then
    find "$cg" -path "*/i-*" -name cgroup.procs -exec cat {} + 2>/dev/null
  else
    pgrep -f "^($CL|$PELICAN __anchor)( |$)" 2>/dev/null
    pgrep -f "http[.]server $WEB" 2>/dev/null
  fi
}
anchor_pid() { pgrep -f "^(/opt/pelican/init|$PELICAN) __anchor$" 2>/dev/null | head -1; }
sess_field() { sed -n "s/.*\"$3\":\"\\([^\"]*\\)\".*/\\1/p" "$PELICAN_DATA_DIR/instances/$1/sessions/$2.json" 2>/dev/null; }
# The dev server on 127.0.0.1:$WEB: host loopback with network = "host";
# otherwise inside the instance netns (the anchor's; root only).
webup() {
  if [[ ${DXENV_NETWORK:-host} == host ]]; then (exec 3<>/dev/tcp/127.0.0.1/$WEB) 2>/dev/null; return; fi
  local ap; ap="$(anchor_pid)"; [[ -n $ap ]] || return 1
  nsenter -t "$ap" -n bash -c '(exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null' _ "$WEB"
}
wait_empty() { for _ in $(seq 40); do [[ -z "$(inst_procs "$1")" ]] && return 0; sleep 0.1; done; return 1; }

i=e1
out="$(P spawn $i --agent claude 2>&1)"; check "spawn $i --agent claude" test $? -eq 0 || diag "$out"
mockset "/__set?always=1"
mockset "/__set?cmd=$(urlenc "echo t1 > t1.txt")"
out="$(P turn $i "first-$$" 2>"$work/t1.err")"; check "turn 1 (default session, nothing else running)" test $? -eq 0 || { diag "$out"; diag "$(cat "$work/t1.err")"; diag "$(tail -20 "$logf")"; }
s_def="$(sess_field $i default harness_session)"
check "turn 1 saved its harness session in sessions/default.json" test -n "$s_def"
check "the v0.2 agent.json was moved to sessions/default.json" test ! -e "$PELICAN_DATA_DIR/instances/$i/agent.json"
check "0 processes in the instance between turns (no anchor)" wait_empty $i || diag "$(inst_procs $i | xargs -r ps -o pid,user,args -p)"

# A dev server as a named process: the anchor starts on demand.
out="$(P proc start $i web -- python3 -m http.server $WEB --bind 127.0.0.1 2>&1)"; check "proc start web (dev server) on the agent instance" test $? -eq 0 || { diag "$out"; diag "$(tail -15 "$logf")"; }
up=0; for _ in $(seq 50); do webup && { up=1; break; }; sleep 0.1; done
check "the dev server listens" test $up -eq 1 || diag "$(P proc attach $i web 2>&1 | head -5)"
check "the process scan sees the dev server (so the 0-process checks mean something)" test -n "$(inst_procs $i)"
out="$(P proc ls $i 2>&1)"
check "proc ls shows the anchor and web running" grep -Eq '^web +service +running' <<<"$out" || diag "$out"
grep -Eq '^init +anchor +running' <<<"$out" && ok "proc ls shows the namespace anchor" || notok "proc ls shows the namespace anchor"
ap="$(anchor_pid)"
if [[ -n $ap ]]; then diag "anchor pid $ap: $(grep -E 'VmRSS|VmHWM' /proc/$ap/status | tr -s ' \t' ' ' | tr '\n' ' ')"; fi
if [[ $is_root -eq 1 ]]; then
  # (cgroupfs files report size 0: read them.)
  leafp() { cat "$(find "$cg" -path "*/i-*/$1" -print -quit)/cgroup.procs" 2>/dev/null; }
  check "the dev server lives in leaf p-web, the anchor in leaf init" test -n "$(leafp p-web)" -a -n "$(leafp init)" || diag "$(find "$cg" -type d)"
fi

# exec is allowed on the agent instance and joins the same namespaces.
out="$(P exec $i -- sh -c "pgrep -f 'http[.]server $WEB' >/dev/null && echo same-pidns; python3 -c 'import urllib.request;print(urllib.request.urlopen(\"http://127.0.0.1:$WEB/\").status)'" 2>&1)"
# light has no private /proc (no filesystem view), so pgrep cannot list the
# namespace's processes there: the pid-namespace checks are full-rung only.
rung="$(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"
if [[ $rung == full* ]]; then
  check "exec on the agent instance sees the dev server (same pid namespace)" grep -q same-pidns <<<"$out" || diag "$out"
fi
check "exec reaches the dev server over loopback" grep -qx 200 <<<"$(tail -1 <<<"$out")" || diag "$out"

# A second agent session.
out="$(P session open $i rev --agent claude 2>&1)"; check "session open $i rev" test $? -eq 0 || diag "$out"
out="$(P session ls $i 2>&1)"; check "session ls lists default and rev" bash -c 'grep -q "^default " <<<"$1" && grep -q "^rev " <<<"$1"' _ "$out" || diag "$out"
mockset "/__set?cmd=$(urlenc "pgrep -f 'http[.]server $WEB' > seen-rev.txt; echo rev")"
out="$(P turn $i "rev-first-$$" --session rev 2>"$work/t2.err")"; check "turn in session rev while the dev server runs" test $? -eq 0 || { diag "$out"; diag "$(cat "$work/t2.err")"; diag "$(tail -20 "$logf")"; }
s_rev="$(sess_field $i rev harness_session)"
check "session rev has its own harness session" test -n "$s_rev" -a "$s_rev" != "$s_def"
out="$(P read $i seen-rev.txt 2>&1)"
if [[ $rung == full* ]]; then
  check "the turn joined the instance's namespaces (its tool saw the dev server)" test -n "$out" || diag "read: $out"
fi
mockset "/__set?cmd=$(urlenc "echo t3 > t3.txt")"
out="$(P turn $i "second-default-$$" 2>"$work/t3.err")"; check "turn in session default while the dev server runs" test $? -eq 0 || { diag "$out"; diag "$(cat "$work/t3.err")"; }
check "session default kept its harness session" test "$(sess_field $i default harness_session)" = "$s_def"
check "the default turn resumed its own history" bash -c 'grep -F -- "second-default-$1" "$2" | tail -1 | grep -qF -- "first-$1"' _ "$$" "$reqlog"
check "the dev server survived both turns" webup
out="$(P list 2>&1; P status $i 2>&1)"
check "status counts the instance's processes and sessions" grep -Eq '^env: +1 process\(es\) \+ namespace anchor, 2 session' <<<"$out" || diag "$out"

# Checkpoint and fork carry every session (dx-env-r1). A checkpoint of a
# running instance freezes its cgroup (root here); rootless without one
# forks the live state only.
if [[ $is_root -eq 1 ]]; then
  out="$(P checkpoint $i ck1 2>&1)"; check "checkpoint with two sessions and a dev server" test $? -eq 0 || diag "$out"
  out="$(P fork $i e2 --from ck1 2>&1)"; check "fork e2 from the checkpoint" test $? -eq 0 || diag "$out"
else
  out="$(P fork $i e2 2>&1)"; check "fork e2 from the live state" test $? -eq 0 || diag "$out"
fi
check "the fork has both sessions, each resuming as a fork of its own harness session" bash -c '
  d="$1/instances/e2/sessions"; grep -q "\"harness_session\":\"$2\"" "$d/default.json" && grep -q "\"harness_session\":\"$3\"" "$d/rev.json" &&
  grep -q "\"fork_session\":true" "$d/default.json" && grep -q "\"fork_session\":true" "$d/rev.json"' _ "$PELICAN_DATA_DIR" "$s_def" "$s_rev" ||
  diag "$(ls "$PELICAN_DATA_DIR/instances/e2/sessions" 2>&1; cat "$PELICAN_DATA_DIR"/instances/e2/sessions/*.json 2>&1)"
out="$(P fork $i e3 2>&1)"; check "fork e3 from the live state carries both sessions" test $? -eq 0 -a -e "$PELICAN_DATA_DIR/instances/e3/sessions/rev.json" || diag "$out"
P destroy e2 >/dev/null 2>&1; P destroy e3 >/dev/null 2>&1

# A terminal (pty): the shell has a tty of the size asked; input/output round trip.
out="$(P proc start $i tt --tty --rows 33 --cols 101 -- sh 2>&1)"; check "proc start tt --tty" test $? -eq 0 || diag "$out"
P proc input $i tt $'[ -t 0 ] && echo isatty-yes; stty size; echo "ttyname=$(tty)"; echo pty-ok-$(('"$$"$'+1)); exit\n' >/dev/null 2>&1
out="$(timeout 20 "$PELICAN" proc attach $i tt 2>&1)"
check "the terminal process has a tty" grep -q '^isatty-yes' <<<"$out" || diag "$out"
check "its window size is the one asked" grep -q '33 101' <<<"$out" || diag "$out"
if [[ $is_root -eq 1 ]]; then
  check "tty names the pty (/dev/pts/N of the instance's own devpts)" grep -q '^ttyname=/dev/pts/[0-9]' <<<"$out" || diag "$out"
fi
check "pty input/output round trip" grep -q "pty-ok-$(($$ + 1))" <<<"$out" || diag "$out"
# pelican term from a real pty (python's pty module), its window size following.
out="$(TERM_ERR="$work/term.err" python3 - "$PELICAN" "$i" "$(($$ + 2))" <<'PY' 2>&1
import os, pty, sys, time, select, fcntl, termios, struct
pel, inst, tag = sys.argv[1:4]
pid, fd = pty.fork()
if pid == 0:
    if os.environ.get("TERM_ERR"):
        e = os.open(os.environ["TERM_ERR"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.dup2(e, 2)
    os.execv(pel, [pel, "term", inst, "--", "sh"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
buf = b""; sent = False; end = time.time() + 25
while time.time() < end:
    r, _, _ = select.select([fd], [], [], 0.2)
    if r:
        try:
            d = os.read(fd, 4096)
        except OSError:
            break
        if not d:
            break
        buf += d
    if not sent and time.time() > end - 22:
        time.sleep(1.0)
        os.write(fd, ("stty size; echo term-ok-$((%s-1)); exit\r" % tag).encode())
        sent = True
_, st = os.waitpid(pid, 0)
sys.stdout.write(buf.decode("utf-8", "replace"))
print("\nEXIT", os.waitstatus_to_exitcode(st))
PY
)"
check "pelican term: a shell in a pty, the window size follows the local one" grep -q "40 120" <<<"$out" || diag "$out; $(cat "$work/term.err" 2>/dev/null)"
check "pelican term: keys and output round trip; exits with the shell" bash -c 'grep -q "term-ok-$1" <<<"$2" && grep -q "EXIT 0" <<<"$2"' _ "$(($$ + 1))" "$out" || diag "$out"

# Input / attach round trip.
out="$(P proc start $i echo -- cat 2>&1)"; check "proc start echo (cat)" test $? -eq 0 || diag "$out"
out="$(P proc input $i echo "hello-rt-$$" --eof 2>&1)"; check "proc input" test $? -eq 0 || diag "$out"
out="$(P proc attach $i echo 2>&1)"; rc=$?
check "proc attach replays the round trip and ends with the exit code" test $rc -eq 0 -a "$out" = "hello-rt-$$" || diag "rc=$rc out=$out"

# Park with a dev server (needs a cgroup to freeze): the idle instance is
# frozen, and an exec wakes it and reaches the dev server.
if [[ $is_root -eq 1 ]]; then
  cp "$PELICAN_CONFIG_DIR/pelican.toml" "$work/pelican.toml.keep"
  printf '\n[governor]\npark_after = "2s"\n' >>"$PELICAN_CONFIG_DIR/pelican.toml"
  P config reload >/dev/null 2>&1
  parked=0; for _ in $(seq 80); do [[ "$(P status $i 2>/dev/null | awk '/^state:/ {print $2}')" == parked ]] && { parked=1; break; }; sleep 0.25; done
  check "idle with a dev server: parked (frozen)" test $parked -eq 1 || diag "$(P status $i 2>&1 | head -4); $(grep -i park "$logf" | tail -3)"
  out="$(P exec $i -- python3 -c "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:$WEB/').status)" 2>&1)"
  check "exec on the parked instance wakes it and reaches the dev server" grep -qx 200 <<<"$(tail -1 <<<"$out")" || diag "$out"
  cp "$work/pelican.toml.keep" "$PELICAN_CONFIG_DIR/pelican.toml"; P config reload >/dev/null 2>&1

  # Daemon restart with the dev server running: it survives, is re-adopted
  # and listed; a turn runs beside it.
  kill -KILL "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  check "daemon killed (crash or upgrade); the dev server runs on" webup
  (umask 022; exec "$PELICAN" "${dargs[@]}") >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
  check "daemon restarted" test $up -eq 1 || diag "$(tail -20 "$logf")"
  check "the dev server survived the daemon restart" webup || diag "$(tail -25 "$logf")"
  out="$(P proc ls $i 2>&1)"
  check "proc ls lists the re-adopted dev server" grep -Eq '^web +service +running' <<<"$out" || diag "$out; $(grep -iE 'restart|adopt' "$logf" | tail -6)"
  out="$(timeout 2 "$PELICAN" proc attach $i web --since 0 2>&1)"
  check "its output from before the restart is replayed" grep -q 'GET / ' <<<"$out" || diag "$out"
  mockset "/__set?cmd=$(urlenc "echo t5 > t5.txt")"
  out="$(P turn $i "after-restart-$$" 2>&1)"; check "a turn after the restart runs beside the re-adopted dev server" test $? -eq 0 || diag "$out; $(tail -10 "$logf")"
  check "the dev server still runs after that turn" webup
fi

# Stop the dev server: the anchor goes, the instance is back to 0 processes.
out="$(P proc kill $i web 2>&1)"; check "proc kill web" test $? -eq 0 || diag "$out"
check "after the last process the anchor exits: 0 processes" wait_empty $i || diag "$(P proc ls $i 2>&1); $(inst_procs $i | xargs -r ps -o pid,args -p)"
mockset "/__set?cmd=$(urlenc "echo t4 > t4.txt")"
out="$(P turn $i "after-$$" 2>&1)"; check "a turn after the environment emptied runs on its own" test $? -eq 0 || diag "$out"
check "0 processes between turns again" wait_empty $i

# dx-env-r2: an attach is bound to the process record and its instance.
# Destroying the instance ends it at once; a re-created instance of the same
# name (any owner) with a process of the same name never reaches it.
out="$(P spawn ra --agent claude 2>&1)"; check "spawn ra" test $? -eq 0 || diag "$out"
out="$(P proc start ra web -- sh -c "echo first-$$; exec sleep 300" 2>&1)"; check "proc start ra web" test $? -eq 0 || diag "$out"
( timeout 60 "$PELICAN" proc attach ra web >"$work/ra.att" 2>&1; echo "rc=$?" >>"$work/ra.att" ) &
apid=$!
for _ in $(seq 50); do grep -q "first-$$" "$work/ra.att" 2>/dev/null && break; sleep 0.1; done
check "the attach follows ra/web" grep -q "first-$$" "$work/ra.att" || diag "$(cat "$work/ra.att")"
ap="$(anchor_pid)"
[[ -n $ap ]] && diag "anchor $ap: uid $(awk '/^Uid:/{print $2}' /proc/$ap/status 2>/dev/null), environ owner $(stat -c %u /proc/$ap/environ 2>/dev/null), uid_map $(tr -s " " < /proc/$ap/uid_map 2>/dev/null | head -1)"
out="$(P destroy ra 2>&1)"; check "destroy ra (its process attached)" test $? -eq 0 || diag "$out"
for _ in $(seq 50); do kill -0 $apid 2>/dev/null || break; sleep 0.1; done
check "destroying the instance ended its attach" bash -c '! kill -0 $1 2>/dev/null && grep -q "^rc=" "$2"' _ $apid "$work/ra.att" || diag "$(cat "$work/ra.att")"
kill $apid 2>/dev/null; wait $apid 2>/dev/null
out="$(P spawn ra --agent claude 2>&1)"; check "spawn ra again (same name)" test $? -eq 0 || diag "$out"
out="$(P proc start ra web -- sh -c "echo second-$$; exec sleep 300" 2>&1)"; check "proc start ra web again (same name)" test $? -eq 0 || diag "$out"
sleep 1
check "the re-created instance's process never reached the old attach" bash -c '! grep -q "second-$2" "$1"' _ "$work/ra.att" $$ || diag "$(cat "$work/ra.att")"
out="$(P proc attach ra web --since 0 2>&1 & sleep 1; kill %1 2>/dev/null)"
check "a new attach sees only the new process" bash -c 'grep -q "second-$2" <<<"$1" && ! grep -q "first-$2" <<<"$1"' _ "$out" $$ || diag "$out"
P destroy ra >/dev/null 2>&1

echo "1..$n"
[[ $failed -eq 0 ]]
