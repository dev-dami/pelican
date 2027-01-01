#!/usr/bin/env bash
# pecks-live: the real interactive Claude screen inside a host-image peck,
# against a real daemon and the local mock LLM (tests/e2e/a2_agent_mock.js).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_live.sh
#   PECKS_LIVE_SELFTEST=1 PELICAN=... bash tests/e2e/t_pecks_live.sh
#
# The full run drives `pelican peck live live1` from a real pty (Python
# pty.fork, ioctl TIOCSWINSZ, select with monotonic deadlines): it waits for
# Claude's own input readiness without answering onboarding, key or trust
# dialogs, types a message, and requires both the mock's visible reply and a
# matching /v1/messages request carrying the marker and the exact fake key
# upstream. While live it inspects the peck's processes through its cgroup,
# checks the Claude PID has only a placeholder credential and the gateway URL,
# and scans every writable file of the peck (workspace, agent home,
# transcripts, temporary storage), the raw PTY bytes and the peck's own
# `env`/`cmdline` (through `pelican exec`, never passing the key in) for the
# fake key. Then: a second live client attaches to the same process and
# detaches with Ctrl-]; a concurrent `pelican turn` is refused as busy; the
# original client is killed and Claude survives; a reconnect with a different
# window size replays the screen and answers fresh input on the same PID;
# Ctrl-] detaches again; hibernate removes Claude and the cgroup processes and
# leaves nonzero saved usage; resume relaunches and reports transcript
# continuity. The late-file experiment starts from an empty workspace, writes
# a plain file and a CLAUDE.md after the first exchange, asks a neutral
# question containing neither marker and reports automatic CLAUDE.md loading
# and tool-visible files separately, compared against a fresh launch that has
# the files already there. Last, the daemon is stopped (TERM, then KILL) and
# started again under a live Claude: it must come back with --continue and no
# prompt, and one ended with `proc kill` must stay ended.
#
# PECKS_LIVE_SELFTEST=1 runs only the shared setup and teardown — mock, config,
# host image, daemon, spawn, exec/write, the leak scan (with a planted key)
# and cleanup — and asserts each of them. It needs no `pelican peck` verb, so
# it proves the framework on a tree that has no live screen yet.
#
# The daemon's instance name is peck-<id>; people and the script only see
# <id>. Ordinary commands here use the instance name `peck-live1`; only
# `pelican peck live live1` and `pelican peck allow live1` take the bare id.
#
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-peckslive-<pid>,
# the sandbox user pplsb<pid> and the pool uids of its uid_range; removes
# exactly those, kills only PIDs it recorded (plus its own cgroup tree). No
# real API is called (a fake key, 127.0.0.1 only); no real home, login or
# credential is read. SKIP (exit 0) when node, python3, jq, a usable claude
# binary or full-rung support is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
MOCK="${PECKS_LIVE_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"
SELFTEST="${PECKS_LIVE_SELFTEST:-0}"

skip() { echo "SKIP: pecks-live: $*"; exit 0; }
[[ -x "$PELICAN" ]] || { echo "t_pecks_live: no binary at $PELICAN" >&2; exit 2; }

# ---- prerequisites ---------------------------------------------------------
command -v node >/dev/null || skip "needs node"
command -v python3 >/dev/null || skip "needs python3"
command -v jq >/dev/null || skip "needs jq"
command -v timeout >/dev/null || skip "needs timeout(1)"
python3 -c 'import pty, select, fcntl, termios, struct' 2>/dev/null || skip "python3 has no pty/select/fcntl/termios"

# A usable native Claude binary, never one under a path this test must not
# touch (a real login, a system install, another agent's home).
unsafe_path() {
  case "$1" in
    /etc/pelican|/etc/pelican/*|/var/lib/pelican|/var/lib/pelican/*) return 0 ;;
    /usr/local/bin/pelican|/root/.claude|/root/.claude/*) return 0 ;;
    /root/.codex|/root/.codex/*) return 0 ;;
  esac
  return 1
}
CL="${PECKS_LIVE_CLAUDE:-}"
if [[ -z $CL ]]; then
  command -v claude >/dev/null || skip "needs a claude binary"
  CL="$(readlink -f "$(command -v claude)")"
fi
[[ -x $CL ]] || skip "claude is not executable: $CL"
unsafe_path "$CL" && { echo "t_pecks_live: refusing the claude binary at $CL (a real install or login)" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || skip "the full rung needs root (this test has no rootless rerun)"

# ---- private run directories, cleanup --------------------------------------
work="$(mktemp -d /tmp/pelican-peckslive-XXXXXX)"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL CLAUDE_CODE_OAUTH_TOKEN
unset CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CONFIG_DIR CLAUDE_CODE_ENTRYPOINT
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
logf="$work/daemon.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="/sys/fs/cgroup/pelican-test-peckslive-$$"; cg_ours=0
sb="pplsb$$"; sb="${sb:0:31}"; sb_created=0
daemon_pid="" mock_pid="" driver_pid="" cleaned=0
owned=()
own() { owned+=("$1"); }

kill_cgroup_tree() {
  local d
  [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  for _ in $(seq 50); do
    [[ -z "$(find "$1" -name cgroup.procs -exec cat {} + 2>/dev/null | tr -d '[:space:]')" ]] && break
    sleep 0.1
  done
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}

cleanup() {
  [[ $cleaned -eq 1 ]] && return 0
  cleaned=1
  local p m
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  fi
  for p in "${owned[@]}"; do kill -TERM "$p" 2>/dev/null; done
  for p in "${owned[@]}"; do
    for _ in $(seq 30); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$p" 2>/dev/null
    wait "$p" 2>/dev/null
  done
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done \
    < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  [[ $sb_created -eq 1 ]] && userdel "$sb" 2>/dev/null
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---- test plumbing ---------------------------------------------------------
n=0 failed=0
ok()      { n=$((n + 1)); echo "ok $n - $*"; }
notok()   { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check()   { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
checknot(){ local what="$1"; shift; if "$@"; then notok "$what"; else ok "$what"; fi; }
diag()    { sed 's/^/# /' <<<"$*"; }
P()       { timeout 180 "$PELICAN" "$@"; }
poll() { # secs, then a function or command that must succeed
  local secs="$1" i; shift
  for ((i = 0; i < secs * 10; i++)); do "$@" && return 0; sleep 0.1; done
  return 1
}

KEY="sk-ant-fake-$$-$RANDOM-peckslive"
GW_TOKEN_PREFIX="sk-pelican-gw-"
redact() { sed -e "s/$KEY/<key>/g" -e "s/${KEY:0:24}/<key>/g"; }

# ---- the mock LLM ----------------------------------------------------------
PORT=$((20000 + ($$ * 7919) % 20000))
REQLOG="$reqlog" URLLOG="$work/urls.log" PORT="$PORT" STREAM_SECS=1 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!; own "$mock_pid"
mockup() { (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null; }
poll 100 mockup || { echo "t_pecks_live: the mock did not listen on 127.0.0.1:$PORT" >&2; diag "$(cat "$work/mock.log" 2>/dev/null)"; exit 1; }
mockset() { (exec 3<>/dev/tcp/127.0.0.1/"$PORT"; printf 'GET %s HTTP/1.0\r\n\r\n' "$1" >&3; cat <&3 >/dev/null) 2>/dev/null; }
stats_line() { (exec 3<>/dev/tcp/127.0.0.1/"$PORT"; printf 'GET /__stats HTTP/1.0\r\n\r\n' >&3; cat <&3) 2>/dev/null | tr -d '\r' | tail -1; }
urlenc() { node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$1"; }
toolcmd() { mockset "/__set?cmd=$(urlenc "$1")"; }

# ---- fake credentials and config ------------------------------------------
printf '%s\n' "$KEY" >"$work/etc/claude.key"
chmod 600 "$work/etc/claude.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "64MiB"
memory_default = "1024MiB"
memory_max = "1024MiB"
storage_max = "512MiB"

[security]
network = "deny"
sandbox_user = "$sb"
uid_range = "$((2100000000 + ($$ % 100000) * 64)):64"

[agents]
claude = "$CL"
claude_base_url = "http://127.0.0.1:$PORT"
turn_timeout = "180s"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"

[agents.gateway]
allow_http_loopback = true
EOF

echo "# t_pecks_live: uid=$(id -u) work=$work claude=$CL selftest=$SELFTEST"

# ---- the run's own resources, then a full-rung preflight -------------------
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "t_pecks_live: cannot create the sandbox user $sb" >&2; exit 1; }
sb_created=1
# The daemon creates this cgroup and refuses one it did not make: only record
# that the tree will be this test's to remove.
[[ -e $cg ]] || cg_ours=1

out="$(P doctor --json --data-dir "$PELICAN_DATA_DIR" 2>&1)"
rung="$(jq -r '.rung // ""' <<<"$out" 2>/dev/null)"
usable="$(jq -r '.usable // false' <<<"$out" 2>/dev/null)"
[[ $usable == true && $rung == full* ]] || skip "this host is not full rung (rung='${rung:-?}', usable='${usable:-?}')"

# ---- host image, daemon, spawn --------------------------------------------
out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
(umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >"$logf" 2>&1 </dev/null &
daemon_pid=$!; own "$daemon_pid"
up=0; poll 40 P status >/dev/null 2>&1 && up=1
if [[ $up -eq 1 ]]; then ok "daemon up (pid $daemon_pid, cgroup $cg)"; else notok "daemon up"; diag "$(tail -25 "$logf")"; echo "1..$n"; exit 1; fi
drung="$(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"
diag "rung: $drung"
check "the daemon runs on the full rung" bash -c '[[ "$1" == full* ]]' _ "$drung"

inst=peck-live1 id=live1
out="$(P spawn "$inst" --image host --agent claude 2>&1)"; rc=$?
check "spawn $inst --image host --agent claude" test $rc -eq 0 || diag "$out"
# docs/PECKS.md: `list` is the list of pecks and people only see <id>; the
# daemon name shows in `list --json`.
check "list --json has the peck's instance under its daemon name ($inst)" \
  bash -c 'jq -e --arg i "$1" ".instances[] | select(.name==\$i)" >/dev/null <<<"$2"' _ "$inst" "$(P list --json 2>&1)" || diag "$(P list --json 2>&1 | head -c 600)"
check "list shows the peck by its bare id ($id), not the daemon name" \
  bash -c 'grep -qE "^$1[[:space:]]" <<<"$3" && ! grep -qF -- "$2" <<<"$3"' _ "$id" "$inst" "$(P list 2>&1)" || diag "$(P list 2>&1)"
check "the peck's workspace starts empty" bash -c '[[ -z "$1" ]]' _ "$(P exec "$inst" -- sh -c 'ls -A' 2>/dev/null)"

# ---- peck-side and process inspection helpers ------------------------------
all_cg_pids() { find "$cg" -path "*/i-*" -name cgroup.procs -exec cat {} + 2>/dev/null; }
proc_json() { P proc ls "$1" --json 2>/dev/null; }
proc_field() { proc_json "$1" | jq -r --arg n "$2" --arg f "$3" '.procs[] | select(.name==$n) | .[$f] // empty' 2>/dev/null | head -1; }
claude_pid() { proc_field "$1" claude pid; }
no_claude() { [[ -z "$(claude_pid "$inst")" ]]; }
no_cg_pids() { [[ -z "$(all_cg_pids)" ]]; }

# scan_files: 0 = no file holds the key, 1 = a leak (paths on stdout), 2 = the
# inspection itself failed. Symlinks are never followed and FIFOs, sockets and
# devices are skipped, so nothing in the peck is executed or blocked on.
scan_files() {
  local d hits rc
  for d in "$@"; do
    [[ -L $d ]] && { echo "refusing to scan the symlink $d" >&2; return 2; }
    [[ -d $d ]] || continue
    hits="$(timeout 180 grep -rlF -D skip --binary-files=text --exclude-dir=proc -- "$KEY" "$d" 2>"$work/scan-files.err")"
    rc=$?
    case $rc in
      0) printf '%s\n' "$hits"; return 1 ;;
      1) ;;
      *) echo "grep failed (rc=$rc): $(head -3 "$work/scan-files.err")" >&2; return 2 ;;
    esac
  done
  return 0
}
# scan_procs: the same for a pid's environment and command line.
scan_procs() {
  local p hits=0
  for p in "$@"; do
    [[ -d /proc/$p ]] || continue
    if grep -qF -- "$KEY" <<<"$(tr '\0' '\n' <"/proc/$p/environ" 2>/dev/null)"; then echo "proc $p environ"; hits=1; fi
    if grep -qF -- "$KEY" <<<"$(tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null)"; then echo "proc $p cmdline"; hits=1; fi
  done
  return $((hits == 0 ? 0 : 1))
}
# scan_peckside: the peck's own processes, seen from inside it through
# `pelican exec`; the output comes back and is searched on the host, so the
# key is never passed into the peck as a search argument.
scan_peckside() {
  local out rc
  out="$(timeout 120 "$PELICAN" exec "$1" -- sh -c \
    'for p in /proc/[0-9]*; do tr "\0" "\n" < "$p/environ" 2>/dev/null; done; for p in /proc/[0-9]*; do tr "\0" " " < "$p/cmdline" 2>/dev/null; echo; done' 2>"$work/scan-peckside.err")"
  rc=$?
  [[ $rc -eq 0 ]] || { echo "exec failed (rc=$rc): $(head -3 "$work/scan-peckside.err")" >&2; return 2; }
  grep -qF -- "$KEY" <<<"$out" && { echo "peck-side env/cmdline"; return 1; }
  return 0
}
# scan_pty: the raw bytes of a live session.
scan_pty() {
  [[ -f $1 ]] || { echo "no pty capture at $1" >&2; return 2; }
  if grep -qaF -- "$KEY" "$1"; then echo "$1"; return 1; fi
  return 0
}
# The Claude PID's environment: a placeholder credential, a loopback gateway
# URL, never the real key.
claude_env_ok() { # pid
  local e
  e="$(tr '\0' '\n' <"/proc/$1/environ" 2>/dev/null)"
  [[ -n $e ]] || return 1
  grep -qF "$KEY" <<<"$e" && return 1
  grep -q "^ANTHROPIC_AUTH_TOKEN=$GW_TOKEN_PREFIX[0-9a-f]\{64\}$" <<<"$e" || return 1
  grep -q '^ANTHROPIC_API_KEY=' <<<"$e" && return 1
  grep -q '^ANTHROPIC_BASE_URL=http://127\.0\.0\.1:[0-9]\+' <<<"$e" || return 1
}
# The writable parts of a peck, for the file scan.
peck_dirs() { # instance
  local d
  for d in workspace agent tmp upper sessions; do
    echo "$PELICAN_DATA_DIR/instances/$1/$d"
  done
}

# ---- the pty driver -------------------------------------------------------
cat >"$work/live_driver.py" <<'PY'
import fcntl, json, os, pty, re, select, struct, sys, termios, time

pel, peck_id, rows, cols, plan_path, prefix = sys.argv[1:7]
rows, cols = int(rows), int(cols)
with open(plan_path) as f:
    plan = json.load(f)
raw_path, screen_path, res_path = prefix + ".raw", prefix + ".screen", prefix + ".json"
err_path, pid_path = prefix + ".client-err", prefix + ".pid"
ANSI = re.compile(rb'\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|\r')
# The TUI places words with cursor moves, not spaces: a move reads as a space.
MOVE = re.compile(rb'\x1b\[[0-9;]*[CGHf]')
BLOCKERS = ["Do you trust the files", "Enter your API key", "Select login method",
            "Choose a theme", "Please log in", "Sign in to", "Log in to", "Press Enter to continue"]

pid, fd = pty.fork()
if pid == 0:
    e = os.open(err_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.dup2(e, 2)
    os.execv(pel, [pel, "peck", "live", peck_id] + list(plan.get("argv") or []))
with open(pid_path, "w") as f:
    f.write("%d\n" % pid)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

parts, rawh = [], open(raw_path, "wb")
state = {"blocked": "", "bytes": 0, "eof": False}

def text():
    return "".join(parts)

def view():
    t = text()
    return t if plan.get("raw") else re.sub(r"\s+", " ", t)

def pump(secs):
    end = time.monotonic() + secs
    while not state["eof"]:
        left = end - time.monotonic()
        if left <= 0:
            return
        r, _, _ = select.select([fd], [], [], min(left, 0.25))
        if not r:
            continue
        try:
            d = os.read(fd, 65536)
        except OSError:
            d = b""
        if not d:
            state["eof"] = True
            return
        state["bytes"] += len(d)
        rawh.write(d); rawh.flush()
        parts.append(ANSI.sub(b"", MOVE.sub(b" ", d)).decode("utf-8", "replace"))
        if sum(map(len, parts)) > 8 << 20:
            keep = "".join(parts)[-2 << 20:]
            del parts[:]
            parts.append(keep)

def wait_for(cond, secs):
    end = time.monotonic() + secs
    while True:
        if cond():
            return True
        if state["eof"]:
            pump(0.2)
            return cond()
        if time.monotonic() >= end:
            return cond()
        pump(min(0.25, max(0.0, end - time.monotonic())))

results, exit_code = [], None

# Diagnostics such as "Detached from Claude." go to the client's stderr.
def client_err():
    with open(err_path, errors="replace") as f:
        return f.read()

def publish(done):
    with open(screen_path, "w", errors="replace") as f:
        f.write(view()[-400000:])
    out = {"steps": results, "blocked": state["blocked"], "client_pid": pid,
           "bytes": state["bytes"], "eof": state["eof"], "exit_code": exit_code, "done": done}
    with open(res_path + ".tmp", "w") as f:
        json.dump(out, f)
    os.replace(res_path + ".tmp", res_path)

for step in plan["steps"]:
    op, started, ok = step["op"], time.monotonic(), True
    res = {"op": op, "ok": True, "secs": 0.0}
    if op == "ready":
        any_of = step.get("any") or []
        def ready():
            v = view()
            for b in BLOCKERS:
                if b in v and not state["blocked"]:
                    state["blocked"] = b
            return any(a in v for a in any_of) and not state["blocked"]
        ok = wait_for(ready, step.get("secs", 120))
    elif op == "expect":
        want, least = step["text"], step.get("min", 1)
        seen = lambda: view().count(want) + client_err().count(want)
        ok = wait_for(lambda: seen() >= least, step.get("secs", 180))
        res["count"] = seen()
    elif op == "send":
        os.write(fd, step["text"].encode() + b"\r")
        pump(step.get("settle", 1.0))
    elif op == "sendfile":
        # The host writes the file when its own step finished: this is how a
        # write lands between two exchanges of the same live session.
        path = step["path"]
        ok = wait_for(lambda: os.path.exists(path), step.get("secs", 180))
        if ok:
            with open(path) as f:
                os.write(fd, f.read().encode() + b"\r")
            pump(step.get("settle", 1.0))
    elif op == "key":
        os.write(fd, {"ctrl-]": b"\x1d", "ctrl-c": b"\x03"}[step["key"]])
        pump(step.get("settle", 2.0))
    elif op == "linger":
        pump(step.get("secs", 60))
    elif op == "exit":
        ok = wait_for(lambda: state["eof"], step.get("secs", 30))
        if state["eof"]:
            try:
                _, st = os.waitpid(pid, 0)
                exit_code = os.waitstatus_to_exitcode(st)
            except OSError:
                pass
    res["ok"] = ok
    res["secs"] = round(time.monotonic() - started, 2)
    results.append(res)
    publish(False)
    if not ok:
        break

publish(False)
rawh.close()
if exit_code is None and state["eof"]:
    try:
        _, st = os.waitpid(pid, 0)
        exit_code = os.waitstatus_to_exitcode(st)
    except OSError:
        pass
publish(True)
PY
python3 -m py_compile "$work/live_driver.py" 2>"$work/pycompile.err" \
  && ok "the pty driver compiles (python3 -m py_compile)" \
  || { notok "the pty driver compiles"; diag "$(cat "$work/pycompile.err")"; }

# driver_start <tag> <rows> <cols> <plan json>: sets driver_pid; the python
# process owns the client as its pty child and reports it in <tag>.pid.
driver_start() {
  local tag="$1" rows="$2" cols="$3" plan="$4"
  printf '%s\n' "$plan" >"$work/plan-$tag.json"
  rm -f "$work/$tag.json" "$work/$tag.pid"
  python3 "$work/live_driver.py" "$PELICAN" "$id" "$rows" "$cols" "$work/plan-$tag.json" "$work/$tag" \
    >"$work/$tag.out" 2>"$work/$tag.err" &
  driver_pid=$!
  own "$driver_pid"
}
# driver_step_ok <tag> <index> <secs>: that step finished and succeeded.
driver_step_ok() {
  local i; for ((i = 0; i < $3 * 10; i++)); do
    [[ -f $work/$1.json ]] && jq -e --argjson i "$2" '.steps[$i].ok == true' "$work/$1.json" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  return 1
}
# driver_done <tag> <secs>: the client exited and the driver wrote its result.
driver_done() {
  local i; for ((i = 0; i < $2 * 10; i++)); do
    [[ -f $work/$1.json ]] && jq -e '.done == true' "$work/$1.json" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  return 1
}
driver_step() { jq -r --argjson i "$2" '.steps[$i] | "op=\(.op) ok=\(.ok) secs=\(.secs)\(if .count then " count=\(.count)" else "" end)"' "$work/$1.json" 2>/dev/null; }
driver_diag() {
  diag "driver $1: $(jq -c '{blocked,client_pid,bytes,eof,exit_code,done,steps}' "$work/$1.json" 2>/dev/null)"
  diag "client stderr: $(head -c 600 "$work/$1.client-err" 2>/dev/null | redact)"
  diag "screen tail: $(tail -c 2000 "$work/$1.screen" 2>/dev/null | redact)"
}
client_pid_of() { cat "$work/$1.pid" 2>/dev/null; }
# kill_client <tag>: end one live client by its recorded PID (never a pattern).
kill_client() { local p; p="$(client_pid_of "$1")"; [[ -n $p ]] && kill -TERM "$p" 2>/dev/null; return 0; }

# ---- request log helpers ---------------------------------------------------
reqs_after() { # line offset: the /v1/messages request bodies after it
  tail -n "+$(( $1 + 1 ))" "$reqlog" 2>/dev/null \
    | jq -r 'select(.url | test("/v1/messages")) | (.body | fromjson | tostring)' 2>/dev/null
}
req_key_with() { # marker: the upstream key of the last request carrying it
  jq -r --arg m "$1" 'select(.url | test("/v1/messages")) | select((.body | fromjson | tostring) | contains($m)) | .key' "$reqlog" 2>/dev/null | tail -1
}
reqoff() { wc -l <"$reqlog" 2>/dev/null | tr -d ' '; }
reqs_have()  { grep -qF -- "$1" <<<"$(reqs_after "${2:-0}")"; }
reqs_since_have() { grep -qF -- "$2" <<<"$(reqs_after "$1")"; }
# The conversation's own requests: Claude's side requests (the title) offer
# no tools and never carry CLAUDE.md.
main_reqs_after() { # line offset
  tail -n "+$(( $1 + 1 ))" "$reqlog" 2>/dev/null \
    | jq -r 'select(.url | test("/v1/messages")) | (.body | fromjson) | select((.tools | length) > 0) | tostring' 2>/dev/null
}
main_req_has() { grep -qF -- "$2" <<<"$(main_reqs_after "$1")"; }
scan_quiet() { scan_files "$@" >/dev/null 2>&1; }

# ---- the shared framework, each part asserted -----------------------------
check "the mock is listening and its PID is alive" bash -c 'kill -0 "$1" && (exec 3<>/dev/tcp/127.0.0.1/"$2") 2>/dev/null' _ "$mock_pid" "$PORT"
check "the mock answers /__stats (a live mock, not a stale port)" bash -c 'jq -e ".req >= 1" <<<"$1" >/dev/null' _ "$(stats_line)"
check "config, data and run dirs are private to this run" \
  bash -c '[[ "$PELICAN_CONFIG_DIR" == "$1"/* && "$PELICAN_DATA_DIR" == "$1"/* && "$PELICAN_RUN_DIR" == "$1"/* ]]' _ "$work"
check "the fake key file is mode 0600" test "$(stat -c %a "$work/etc/claude.key")" = 600
check "no inherited API credential survived (the daemon can only use the fake key)" \
  bash -c '[[ -z "${ANTHROPIC_API_KEY:-}${ANTHROPIC_BASE_URL:-}${CLAUDE_CODE_OAUTH_TOKEN:-}" ]]'
tag="exec-$$-ok"
out="$(P exec "$inst" -- sh -c "echo $tag" 2>&1)"
check "exec runs a command in the peck and returns its output" grep -qx "$tag" <<<"$(tail -1 <<<"$out")" || diag "$out"
out="$(P write "$inst" probe.txt 2>&1 <<<"probe-$$")"; check "pelican write into the peck's workspace" test $? -eq 0 || diag "$out"
check "pelican read returns what was written" grep -qx "probe-$$" <<<"$(P read "$inst" probe.txt 2>&1)"

# The leak scan must find a planted key and pass a clean tree.
check "the leak scan passes a tree with no key in it" scan_files $(peck_dirs "$inst")
P write "$inst" planted.txt >/dev/null 2>&1 <<<"prefix $KEY suffix"
checknot "the leak scan flags a planted key in a peck file" scan_quiet $(peck_dirs "$inst")
check "the planted key was found in the peck's own workspace" bash -c 'grep -q "planted.txt" <<<"$1"' _ "$(scan_files $(peck_dirs "$inst") 2>/dev/null)"
P exec "$inst" -- rm -f planted.txt >/dev/null 2>&1
check "the leak scan is clean again once the planted file is gone" scan_files $(peck_dirs "$inst")
ln -s "$work/etc/claude.key" "$PELICAN_DATA_DIR/instances/$inst/workspace/outside.key"
check "the leak scan does not follow a symlink out of the tree" scan_quiet $(peck_dirs "$inst")
rm -f "$PELICAN_DATA_DIR/instances/$inst/workspace/outside.key"
P exec "$inst" -- rm -f probe.txt >/dev/null 2>&1

# scan_procs and claude_env_ok on processes this test starts itself.
KEY="$KEY" setsid sleep 60 >/dev/null 2>&1 &
leak_pid=$!; own "$leak_pid"
sleep 0.3
checknot "scan_procs flags a process whose environment holds the key" scan_procs "$leak_pid"
check "scan_procs passes this shell (its own environment has no key)" scan_procs $$
checknot "claude_env_ok rejects a process without a placeholder credential" claude_env_ok "$leak_pid"
check "scan_peckside inspects the peck's own processes and finds no key" scan_peckside "$inst" \
  || diag "$(cat "$work/scan-peckside.err" 2>/dev/null | head -5 | redact)"
# scan_pty on captures this test makes itself.
printf 'a plain session with no credential\n' >"$work/clean.pty"
printf 'the key is here: %s\n' "$KEY" >"$work/planted.pty"
check "scan_pty passes a capture without the key" scan_pty "$work/clean.pty"
checknot "scan_pty flags a capture that holds the key" scan_pty "$work/planted.pty"
kill -TERM "$leak_pid" 2>/dev/null

if [[ $SELFTEST -eq 1 ]]; then
  dpid="$daemon_pid" mpid="$mock_pid"
  cleanup
  check "cleanup: the daemon is gone" bash -c '! kill -0 "$1" 2>/dev/null' _ "$dpid"
  check "cleanup: the mock is gone" bash -c '! kill -0 "$1" 2>/dev/null' _ "$mpid"
  check "cleanup: the run's directory tree is removed" test ! -e "$work"
  check "cleanup: the test cgroup tree is removed" test ! -d "$cg"
  check "cleanup: the sandbox user is removed" bash -c '! id -u "$1" >/dev/null 2>&1' _ "$sb"
  echo "1..$n"
  [[ $failed -eq 0 ]]
  exit $?
fi

# ---- the CLI contract of the two new verbs --------------------------------
# A usage error exits 64 and names its own usage line (an unknown command also
# exits 64, so the line is what tells the two apart).
usage_err() { # verb..., expected usage substring
  local want="${!#}"; local -a argv=("${@:1:$#-1}"); local out rc
  out="$(P "${argv[@]}" 2>&1)"; rc=$?
  [[ $rc -eq 64 ]] && grep -qF -- "$want" <<<"$out"
}
check "peck live with no id is a usage error (exit 64, its own usage line)" usage_err peck live "peck live <id>"
check "peck live with an invalid id is a usage error (exit 64)" usage_err peck live 'Bad_Id!' "peck live <id>"
check "peck live with an id over 32 characters is a usage error (exit 64)" \
  usage_err peck live "${id}${id}${id}${id}${id}${id}${id}${id}${id}" "peck live <id>"
check "peck allow with no id is a usage error (exit 64)" usage_err peck allow "peck allow <id>"
out="$(P peck allow "$id" example.com 2>&1)"; rc=$?
check "peck allow <id> <domain> succeeds (exit 0)" test $rc -eq 0 || diag "$out"

# ---- the live screen ------------------------------------------------------
REPLY="Looking at the repository layout"
msg1="pecks-live-first-$$"
toolcmd "ls -la"
mockset "/__set?always=0"
plan1="$(jq -cn --arg m "$msg1" --arg r "$REPLY" '{
  argv: [], steps: [
    {op:"ready", any:["? for shortcuts","for shortcuts","esc to interrupt","/ for commands","auto-accept edits","bypass permissions on"], secs:120},
    {op:"send", text:$m},
    {op:"expect", text:$r, secs:180},
    {op:"linger", secs:300}]}')"
driver_start live1 24 80 "$plan1"
check "attach: pelican peck live live1 reaches Claude's input prompt in a real pty (24x80)" \
  driver_step_ok live1 0 150 || { diag "$(driver_step live1 0)"; driver_diag live1; }
check "attach: no onboarding, key or trust dialog was answered" bash -c '[[ -z "$(jq -r .blocked "$1")" ]]' _ "$work/live1.json" \
  || driver_diag live1
cp1="$(claude_pid "$inst")"
check "proc ls reports the live Claude: name claude, kind terminal, running, tty true, a positive pid and started_ms" bash -c \
  'jq -e --argjson p "$2" ".procs[] | select(.name==\"claude\") | select(.kind==\"terminal\" and .state==\"running\" and .tty==true and .pid==\$p and .started_ms > 0)" >/dev/null <<<"$1"' \
  _ "$(proc_json "$inst")" "${cp1:-0}" || diag "$(proc_json "$inst")"
check "the typed message got the mock's visible reply on the live screen" driver_step_ok live1 2 200 \
  || { diag "$(driver_step live1 2)"; driver_diag live1; }
check "a /v1/messages request carries the typed marker" reqs_have "$msg1" \
  || diag "$(reqs_after 0 | head -c 400 | redact)"
check "that request carried the exact fake key upstream (the gateway swapped it in)" test "$(req_key_with "$msg1")" = "$KEY" \
  || diag "key seen upstream: $(req_key_with "$msg1" | redact)"

# The Claude PID: a placeholder credential and the gateway URL, nothing real.
check "the Claude PID has a placeholder credential and a loopback gateway URL" claude_env_ok "${cp1:-0}" \
  || diag "$(tr '\0' '\n' <"/proc/${cp1:-0}/environ" 2>/dev/null | grep -E 'ANTHROPIC_' | redact)"

# ---- no leak of the real key ----------------------------------------------
check "no writable file of the peck holds the key (workspace, home, transcripts, temp)" scan_files $(peck_dirs "$inst") \
  || diag "$(scan_files $(peck_dirs "$inst") 2>&1 | head -20 | redact)"
check "no process of the peck has the key in its environment or command line" scan_procs $(all_cg_pids) \
  || diag "$(scan_procs $(all_cg_pids) 2>&1 | head -20 | redact)"
check "the peck's own view of its processes has no key (via pelican exec)" scan_peckside "$inst" \
  || diag "$(head -5 "$work/scan-peckside.err" 2>/dev/null | redact)"
check "the raw PTY output of the session holds no key" scan_pty "$work/live1.raw"

# ---- a second live client, the busy turn, and the detach -------------------
plan2="$(jq -cn --arg r "$REPLY" '{
  argv: [], steps: [
    {op:"ready", any:["? for shortcuts","for shortcuts","esc to interrupt","/ for commands","auto-accept edits","bypass permissions on"], secs:120},
    {op:"expect", text:$r, min:1, secs:60},
    {op:"key", key:"ctrl-]", settle:2.0},
    {op:"expect", text:"Detached from Claude.", secs:30},
    {op:"exit", secs:30}]}')"
driver_start live2 24 80 "$plan2"
check "a second live client attaches to the running screen and sees it (replay)" driver_step_ok live2 1 150 \
  || { diag "$(driver_step live2 1)"; driver_diag live2; }
driver_done live2 60
check "Ctrl-] prints 'Detached from Claude.' and the client exits 0" bash -c \
  '[[ "$(jq -r .exit_code "$1")" == 0 ]] && [[ "$(jq -r .steps[3].ok "$1")" == true ]]' _ "$work/live2.json" \
  || diag "$(jq -c '{exit_code,steps}' "$work/live2.json")"
check "both clients attached to the same single Claude process" test "$(claude_pid "$inst")" = "$cp1" \
  || diag "pid $(claude_pid "$inst") vs $cp1"
out="$(P turn "$inst" probe-$$ 2>&1)"; rc=$?
check "a concurrent headless turn is refused: exit 1 and 'another agent is running in this peck'" \
  bash -c '[[ "$1" == 1 ]] && grep -qF "another agent is running in this peck" <<<"$2"' _ "$rc" "$out" \
  || diag "rc=$rc ${out:0:300}"

# ---- kill the original client; Claude must survive ------------------------
kill_client live1
check "the first client was killed and reaped (its driver finished)" driver_done live1 120 \
  || diag "$(jq -c '{eof,done,client_pid}' "$work/live1.json" 2>/dev/null)"
check "Claude survived the client going away" bash -c '[[ -n "$1" ]] && kill -0 "$1" 2>/dev/null' _ "$(claude_pid "$inst")" \
  || diag "$(proc_json "$inst")"
check "it is still the same Claude process (pid $cp1)" test "$(claude_pid "$inst")" = "$cp1"

# ---- reconnect with a different window size -------------------------------
msg2="pecks-live-second-$$"
plan3="$(jq -cn --arg m "$msg2" --arg r "$REPLY" '{
  argv: [], steps: [
    {op:"ready", any:["? for shortcuts","for shortcuts","esc to interrupt","/ for commands","auto-accept edits","bypass permissions on"], secs:120},
    {op:"expect", text:$r, min:1, secs:60},
    {op:"send", text:$m},
    {op:"expect", text:$r, min:2, secs:180},
    {op:"key", key:"ctrl-]", settle:2.0},
    {op:"expect", text:"Detached from Claude.", secs:30},
    {op:"exit", secs:30}]}')"
driver_start live3 40 120 "$plan3"
check "a reconnect with a different window size (40x120) replays the screen" driver_step_ok live3 1 150 \
  || { diag "$(driver_step live3 1)"; driver_diag live3; }
check "the reconnected client answers fresh input with a new reply on the same PID" driver_step_ok live3 3 200 \
  || { diag "$(driver_step live3 3)"; driver_diag live3; }
check "the fresh message reached the model" reqs_have "$msg2" \
  || diag "$(reqs_after 0 | tail -c 400 | redact)"
check "Ctrl-] detached the reconnected client (exit 0)" bash -c '[[ "$(jq -r .exit_code "$1")" == 0 ]]' _ "$work/live3.json" \
  || diag "$(jq -c '{exit_code,steps}' "$work/live3.json" 2>/dev/null)"
check "the reconnected session kept the same Claude process (pid $cp1)" test "$(claude_pid "$inst")" = "$cp1"
check "the raw PTY output of the reconnected session holds no key" scan_pty "$work/live3.raw"

# ---- hibernate: Claude and the cgroup processes go; usage is saved ---------
out="$(P hibernate "$inst" 2>&1)"; rc=$?
check "hibernate $inst" test $rc -eq 0 || diag "$out"
check "Claude is gone after hibernate" poll 60 no_claude || diag "$(proc_json "$inst")"
check "the peck's cgroup processes are gone after hibernate" poll 60 no_cg_pids \
  || diag "$(all_cg_pids | xargs -r ps -o pid,args -p 2>/dev/null)"
out="$(P list --json 2>&1)"
day="$(jq -r --arg i "$inst" '[(.instances[] | select(.name==$i) | .agent_usage.day_tokens)] | add // 0' <<<"$out" 2>/dev/null)"
check "the session's usage was saved and is nonzero (day_tokens=${day:-0})" bash -c '[[ "${1:-0}" -gt 0 ]]' _ "${day:-0}" \
  || diag "$(jq -c --arg i "$inst" '.instances[] | select(.name==$i) | {state, agent_usage}' <<<"$out" 2>/dev/null | redact)"

# ---- resume and relaunch: is the transcript still there? ------------------
out="$(P resume "$inst" 2>&1)"; rc=$?
check "resume $inst" test $rc -eq 0 || diag "$out"
plan4="$(jq -cn --arg m "$msg1" '{
  argv: [], steps: [
    {op:"ready", any:["? for shortcuts","for shortcuts","esc to interrupt","/ for commands","auto-accept edits","bypass permissions on"], secs:120},
    {op:"expect", text:$m, min:1, secs:25},
    {op:"exit", secs:5}]}')"
driver_start live4 24 80 "$plan4"
kept=0; driver_step_ok live4 1 60 && kept=1
kill_client live4
# Continuity is an observation: the earlier exchange is either replayed or it
# is not. Both are recorded, neither is invented.
if [[ $kept -eq 1 ]]; then
  ok "resume: the relaunched screen shows the earlier exchange (transcript continuity kept)"
else
  ok "resume: the relaunched screen does not show the earlier exchange (transcript continuity not kept — finding)"
  diag "$(driver_step live4 1)"; diag "$(driver_diag live4 2>/dev/null | head -4)"
fi
driver_done live4 60

# ---- late files: CLAUDE.md and a plain file, added while Claude runs -------
# One long-lived session (step 3 completes before the host writes anything);
# the two questions arrive through files the driver waits for, so the writes
# land mid-session and the Claude PID never changes.
cmd_marker="PECKS-LIVE-CLAUDEMD-$$-marker"
plain_marker="PECKS-LIVE-PLAIN-$$-marker"
question="what should we do next here"
qfile="$work/late-q1.txt" qfile2="$work/late-q2.txt"
rm -f "$qfile" "$qfile2"
toolcmd "ls -la"
plan5="$(jq -cn --arg r "$REPLY" --arg q1 "$qfile" --arg q2 "$qfile2" '{
  argv: [], steps: [
    {op:"ready", any:["? for shortcuts","for shortcuts","esc to interrupt","/ for commands","auto-accept edits","bypass permissions on"], secs:120},
    {op:"send", text:"hello there"},
    {op:"expect", text:$r, min:1, secs:180},
    {op:"sendfile", path:$q1, secs:180},
    {op:"expect", text:$r, min:2, secs:180},
    {op:"sendfile", path:$q2, secs:180},
    {op:"expect", text:$r, min:3, secs:240},
    {op:"linger", secs:180}]}')"
cp2="$(claude_pid "$inst")"
driver_start live5 24 80 "$plan5"
check "the late-file session completes its first exchange while Claude is live" driver_step_ok live5 2 200 \
  || { diag "$(driver_step live5 0)"; diag "$(driver_step live5 2)"; driver_diag live5; }
P write "$inst" CLAUDE.md >/dev/null 2>&1 <<<"# notes: $cmd_marker"
P write "$inst" notes.txt >/dev/null 2>&1 <<<"$plain_marker"
check "the late files are in the workspace while Claude runs" bash -c '[[ -n "$1" ]]' _ \
  "$(P exec "$inst" -- sh -c 'ls CLAUDE.md notes.txt' 2>/dev/null)"
off="$(reqoff)"
printf '%s\n' "$question" >"$qfile"
check "the neutral question (neither marker in it) gets a reply in the same session" driver_step_ok live5 4 200 \
  || { diag "$(driver_step live5 3)"; diag "$(driver_step live5 4)"; driver_diag live5; }
check "no Claude PID change across the late-file experiment" test "$(claude_pid "$inst")" = "$cp2"
check "the neutral question is in a conversation request after the write" poll 60 main_req_has "$off" "$question"
first_after="$(head -1 <<<"$(main_reqs_after "$off")")"
if grep -qF -- "$cmd_marker" <<<"$first_after"; then
  ok "late files: the next request after writing CLAUDE.md includes it automatically"
else
  ok "late files: the next request after writing CLAUDE.md does not include it (finding: no mid-session CLAUDE.md reload)"
fi
diag "late files: first request after the write is $(wc -c <<<"$first_after") bytes; CLAUDE.md marker $(grep -qF -- "$cmd_marker" <<<"$first_after" && echo present || echo absent); plain marker $(grep -qF -- "$plain_marker" <<<"$first_after" && echo present || echo absent)"
# The tool can read the plain file: ask again with the mock always asking for it.
mockset "/__set?always=1"
toolcmd "cat notes.txt"
off2="$(reqoff)"
printf '%s\n' "show me the notes file" >"$qfile2"
check "the tool-asking exchange completes in the same session" driver_step_ok live5 6 240 \
  || { diag "$(driver_step live5 5)"; diag "$(driver_step live5 6)"; driver_diag live5; }
check "the plain file's marker reached the model in a later request (tool-visible files)" \
  poll 60 reqs_since_have "$off2" "$plain_marker" \
  || diag "later requests: $(reqs_after "$off2" | wc -l); $(reqs_after "$off2" | tail -c 600 | sed "s/$plain_marker/<plain>/g")"
check "the late files never changed the live Claude process" test "$(claude_pid "$inst")" = "$cp2"
kill_client live5; driver_done live5 60
mockset "/__set?always=0"

# A fresh peck that has the files before Claude starts, for comparison.
inst2=peck-late2
P spawn "$inst2" --image host --agent claude >/dev/null 2>&1
P write "$inst2" CLAUDE.md >/dev/null 2>&1 <<<"# notes: $cmd_marker"
P write "$inst2" notes.txt >/dev/null 2>&1 <<<"$plain_marker"
off3="$(reqoff)"
plan7="$(jq -cn --arg q "$question" --arg r "$REPLY" '{
  argv: [], steps: [
    {op:"ready", any:["? for shortcuts","for shortcuts","esc to interrupt","/ for commands","auto-accept edits","bypass permissions on"], secs:120},
    {op:"send", text:$q},
    {op:"expect", text:$r, min:1, secs:180},
    {op:"linger", secs:120}]}')"
snapshot_id="$id"; id=late2
driver_start live7 24 80 "$plan7"
id="$snapshot_id"
driver_step_ok live7 2 200 || { diag "$(driver_step live7 2)"; driver_diag live7; }
check "the fresh launch's question is in a conversation request" poll 60 main_req_has "$off3" "$question"
first_fresh="$(head -1 <<<"$(main_reqs_after "$off3")")"
if grep -qF -- "$cmd_marker" <<<"$first_fresh"; then
  ok "comparison: a fresh launch with CLAUDE.md present includes it in the first request"
else
  ok "comparison: a fresh launch with CLAUDE.md present does not include it in the first request (finding)"
fi
kill_client live7
driver_done live7 60
P hibernate "$inst2" >/dev/null 2>&1

# ---- daemon restart: a live Claude comes back, one ended on purpose does not -
start_daemon() {
  (umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!; own "$daemon_pid"
  poll 60 P status >/dev/null 2>&1
}
new_claude() { local p; p="$(claude_pid "$inst")"; [[ -n $p && $p != "$1" ]]; }
plan8="$(jq -cn '{argv: [], steps: [
    {op:"ready", any:["? for shortcuts","for shortcuts","esc to interrupt","/ for commands","auto-accept edits","bypass permissions on"], secs:120},
    {op:"linger", secs:120}]}')"
for how in TERM KILL; do
  old="$(claude_pid "$inst")"
  check "restart ($how): Claude is live before" test -n "$old"
  driver_start "rs$how" 24 80 "$plan8"
  check "restart ($how): a client is attached" driver_step_ok "rs$how" 0 150 || driver_diag "rs$how"
  kill "-$how" "$daemon_pid"; wait "$daemon_pid" 2>/dev/null
  check "restart ($how): the attached client ends" driver_done "rs$how" 60
  check "restart ($how): it says in one line what to type" \
    grep -q 'run `pelican run`' "$work/rs$how.client-err" || diag "$(head -c 400 "$work/rs$how.client-err")"
  check "restart ($how): the daemon is up again" start_daemon || diag "$(tail -20 "$logf" | redact)"
  check "restart ($how): Claude is back by itself" poll 60 new_claude "$old" || diag "$(grep -a 'peck live' "$logf" | tail -5 | redact)"
  cmdl="$(tr '\0' ' ' <"/proc/$(claude_pid "$inst")/cmdline" 2>/dev/null)"
  check "restart ($how): with --continue and no prompt" bash -c '[[ "$1" == *" --continue "* && "$1" != *" -- "* ]]' _ "$cmdl "
done
checknot "restart: no failed turn is recorded for the Claude that was cut off" grep -aq 'its interrupted turn is recorded as failed' "$logf"
P proc kill "$inst" claude >/dev/null 2>&1
check "ended on purpose: Claude is gone" poll 30 no_claude
kill -TERM "$daemon_pid"; wait "$daemon_pid" 2>/dev/null
check "ended on purpose: the daemon is up again" start_daemon
sleep 5
check "ended on purpose: Claude does not come back" no_claude

# ---- an idle detached Claude: frozen, woken, then let go -------------------
# A short expiry (Debug test hook, not a setting); everything else as shipped.
export PELICAN_TEST_CLAUDE_IDLE_MS=30000
kill -TERM "$daemon_pid"; wait "$daemon_pid" 2>/dev/null
check "idle: the daemon is up with a short idle expiry" start_daemon || diag "$(tail -20 "$logf" | redact)"
inst=peck-idle1; id=idle1
P spawn "$inst" --image host --agent claude >/dev/null 2>&1
mockset "/__set?always=1"; mockset "/__set?secs=1"; toolcmd "true"
leaf() { find "$cg" -type d -path "*i-$inst*/p-claude" 2>/dev/null | head -1; }
frozen() { grep -qx 'frozen 1' "$(leaf)/cgroup.events" 2>/dev/null; }
running() { grep -qx 'frozen 0' "$(leaf)/cgroup.events" 2>/dev/null; }
inst_pids() { find "$cg" -path "*i-$inst*" -name cgroup.procs -exec cat {} + 2>/dev/null; }
no_inst_pids() { [[ -z "$(inst_pids)" ]]; }
cmdline_of() { tr '\0' ' ' <"/proc/$1/cmdline" 2>/dev/null; }
now_ms() { date +%s%3N; }
# The daemon has recorded the freeze (its next tick after the kernel's).
recorded() { frozen && [[ -e "$PELICAN_DATA_DIR/instances/$inst/claude.idle" ]]; }
wake_peck() { P peck open "$id" >/dev/null 2>&1; }
figures() { # label
  local g; g="$(dirname "$(leaf)")"
  diag "idle figures ($1): instance anon=$(awk '$1=="anon"{print $2}' "$g/memory.stat" 2>/dev/null) bytes, pids=$(inst_pids | wc -l)"
}
ready_step='{op:"ready", any:["? for shortcuts","for shortcuts","esc to interrupt","/ for commands","auto-accept edits","bypass permissions on"], secs:120}'
msgA="pecks-idle-first-$$" msgB="pecks-idle-busy-$$" msgC="pecks-idle-woken-$$" msgD="pecks-idle-later-$$"
q="$work/idle-q"; rm -f "$q"
driver_start idleA 24 80 "$(jq -cn --arg m "$msgA" --arg r "$REPLY" --arg q "$q" '{argv:[], steps:['"$ready_step"',
    {op:"send", text:$m}, {op:"expect", text:$r, secs:180}, {op:"sendfile", path:$q, secs:180, settle:1.5},
    {op:"key", key:"ctrl-]", settle:1.0}, {op:"expect", text:"Detached from Claude.", secs:30}, {op:"exit", secs:30}]}')"
check "idle: a first Claude answers" driver_step_ok idleA 2 200 || driver_diag idleA
ip="$(claude_pid "$inst")"
check "idle: a blank home is not continued (no --continue)" bash -c '[[ -n "$1" && "$1" != *" --continue"* ]]' _ "$(cmdline_of "$ip")"
driver_start idleX 24 80 "$(jq -cn '{argv:[], steps:['"$ready_step"',
    {op:"key", key:"ctrl-]", settle:1.0}, {op:"expect", text:"Detached from Claude.", secs:30}, {op:"exit", secs:30}]}')"
check "idle: a second client attaches and detaches" driver_done idleX 90 || driver_diag idleX
sleep 6
check "idle: one of two clients detaching freezes nothing" running
mockset "/__set?secs=10"; toolcmd "sleep 10; echo done > idle-tool-done"
printf '%s\n' "$msgB" >"$q"
check "idle: the last client detaches while Claude works" driver_done idleA 60 || driver_diag idleA
sleep 4
check "idle: a streaming reply is not frozen" running
sleep 10
check "idle: a running shell child is not frozen" running
t0="$(now_ms)"
check "idle: after the work ends the detached Claude's leaf is frozen" poll 40 frozen \
  || diag "leaf=$(leaf) events=$(tr '\n' ' ' <"$(leaf)/cgroup.events" 2>/dev/null) procs=$(inst_pids | xargs -r ps -o pid=,args= -p | cut -c1-120 | redact)"
check "idle: the busy detach completed its work before the freeze" bash -c '[[ "$1" == done ]]' _ "$(P exec "$inst" -- cat idle-tool-done 2>/dev/null)"
check "idle: the freeze is of the same process" test "$(claude_pid "$inst")" = "$ip"
figures frozen
mockset "/__set?secs=1"; toolcmd "true"
t0="$(now_ms)"
rm -f "$q"
driver_start idleC 24 80 "$(jq -cn --arg q "$q" '{argv:[], steps:['"$ready_step"', {op:"sendfile", path:$q, secs:60, settle:6},
    {op:"key", key:"ctrl-]", settle:1.0}, {op:"expect", text:"Detached from Claude.", secs:30}, {op:"exit", secs:30}]}')"
check "idle: reconnecting thaws the leaf" poll 30 running
# The leaf reads as running a moment before the daemon takes the marker away.
check "idle: a woken Claude is no longer recorded as idle" poll 10 test ! -e "$PELICAN_DATA_DIR/instances/$inst/claude.idle"
diag "idle figures: client start to thawed leaf $(( $(now_ms) - t0 )) ms"
off="$(reqoff)"; t0="$(now_ms)"; printf '%s\n' "$msgC" >"$q"
check "idle: the woken Claude sends fresh input to the model" poll 60 reqs_since_have "$off" "$msgC" || driver_diag idleC
diag "idle figures: input to model request after wake $(( $(now_ms) - t0 )) ms"
check "idle: woken with the identical PID" test "$(claude_pid "$inst")" = "$ip"
check "idle: the woken client detaches" driver_done idleC 60 || driver_diag idleC
t0="$(now_ms)"
check "idle: final detach freezes the leaf promptly" poll 20 frozen
diag "idle figures: detach to frozen $(( $(now_ms) - t0 )) ms"
check "idle: expiry removes Claude" poll 60 no_claude || diag "$(proc_json "$inst")"
check "idle: and then every process of the peck" poll 30 no_inst_pids || diag "$(inst_pids | xargs -r ps -o pid=,args= -p | cut -c1-120)"
check "idle: nothing starts Claude again by itself" bash -c 'sleep 5; true' && check "idle: still no Claude" no_claude
off="$(reqoff)"
plan_next() { jq -cn --arg m "$1" '{argv:[], steps:['"$ready_step"', {op:"send", text:$m, settle:6},
    {op:"key", key:"ctrl-]", settle:1.0}, {op:"expect", text:"Detached from Claude.", secs:30}, {op:"exit", secs:30}]}'; }
driver_start idleD 24 80 "$(plan_next "$msgD")"
check "idle: the next live starts Claude again" driver_step_ok idleD 1 150 || driver_diag idleD
ip2="$(claude_pid "$inst")"
check "idle: it is a different process" bash -c '[[ -n "$1" && "$1" != "$2" ]]' _ "$ip2" "$ip"
check "idle: started with --continue" bash -c '[[ "$1 " == *" --continue "* ]]' _ "$(cmdline_of "$ip2")"
check "idle: the earlier exchange is in the conversation the model gets" \
  bash -c '[[ -n "$1" ]]' _ "$(poll 60 reqs_since_have "$off" "$msgD" >/dev/null && main_reqs_after "$off" | grep -F -- "$msgD" | grep -F -- "$msgA" | head -c 40)"
check "idle: that client detaches" driver_done idleD 60
# A daemon that stops, or dies, under a frozen Claude: it stays gone, and the
# next live neither hangs in a frozen leaf nor loses the conversation.
for how in TERM KILL; do
  check "idle ($how): frozen before the daemon goes" poll 20 recorded
  kill "-$how" "$daemon_pid"; wait "$daemon_pid" 2>/dev/null
  check "idle ($how): the daemon is up again" start_daemon || diag "$(tail -20 "$logf" | redact)"
  sleep 4
  check "idle ($how): an idle Claude does not come back by itself" no_claude || diag "$(grep -a 'peck live' "$logf" | tail -5 | redact)"
  # As `pelican run` does: a clean stop put the peck to sleep.
  check "idle ($how): peck open wakes the peck" wake_peck
  driver_start "idle$how" 24 80 "$(plan_next "pecks-idle-$how-$$")"
  check "idle ($how): the next live is ready and answers" driver_step_ok "idle$how" 1 150 || driver_diag "idle$how"
  check "idle ($how): with --continue" bash -c '[[ "$1 " == *" --continue "* ]]' _ "$(cmdline_of "$(claude_pid "$inst")")"
  check "idle ($how): that client detaches" driver_done "idle$how" 60
done
# While Claude is there to be scanned: the next part ends it.
kp="$(claude_pid "$inst")" scanned="$(inst_pids)"
check "idle: no process of the peck has the key" scan_procs $scanned
check "idle: Claude was one of the processes scanned, environment and command line" \
  bash -c '[[ -n "$1" ]] && grep -qx -- "$1" <<<"$2" && [[ -n "$(tr "\0" " " <"/proc/$1/environ")" && -n "$(tr "\0" " " <"/proc/$1/cmdline")" ]]' _ "$kp" "$scanned" \
  || diag "claude pid=$kp scanned=$(tr '\n' ' ' <<<"$scanned")"
# A daemon killed between asking for the freeze and seeing it take.
P proc kill "$inst" claude >/dev/null 2>&1
check "idle (mid-freeze): no Claude to start with" poll 30 no_claude
kill -TERM "$daemon_pid"; wait "$daemon_pid" 2>/dev/null
export PELICAN_TEST_CRASH_AT=claude-freeze
check "idle (mid-freeze): the daemon is up, set to die at the freeze" start_daemon || diag "$(tail -20 "$logf" | redact)"
unset PELICAN_TEST_CRASH_AT
check "idle (mid-freeze): peck open wakes the peck" wake_peck
driver_start idleE 24 80 "$(plan_next "pecks-idle-midfreeze-$$")"
daemon_dead() { [[ ! -e /proc/$daemon_pid ]] || grep -q '^State:.Z' "/proc/$daemon_pid/status" 2>/dev/null; }
died=yes
check "idle (mid-freeze): the daemon dies at the freeze" poll 90 daemon_dead || { driver_diag idleE; died=no; kill -KILL "$daemon_pid"; }
wait "$daemon_pid" 2>/dev/null; rc=$?
check "idle (mid-freeze): it was killed" test "$died $rc" = "yes 137"
check "idle (mid-freeze): the daemon is up again" start_daemon || diag "$(tail -20 "$logf" | redact)"
sleep 4
check "idle (mid-freeze): an idle Claude does not come back by itself" no_claude || diag "$(grep -a 'peck live' "$logf" | tail -5 | redact)"
for t in idleA idleC idleD idleKILL; do check "idle: the raw PTY output of $t holds no key" scan_pty "$work/$t.raw"; done
check "idle: no writable file of the peck holds the key" scan_files $(peck_dirs "$inst")
# ---- a key replaced while usage cannot be saved: nothing is lost -----------
idir="$PELICAN_DATA_DIR/instances/$inst"
# The day and its count, from one reading.
day_usage() { jq -r '"\(.day) \(.day_tokens)"' "$idir/usage.json"; }
sess_requests() { jq -r '.usage_requests' "$idir/sessions/default.json"; }
urloff() { wc -l <"$work/urls.log" | tr -d ' '; }
aborted() { jq -r '.aborted' <<<"$(stats_line)"; }
# The tokens and requests the mock's answers since the two offsets add up to:
# 150 for a streamed message, 11 for a whole one, 100 for a token count, and
# one request for every call.
mock_usage() { # urls.log offset, requests.jsonl offset
  local calls counts streamed whole
  calls="$(tail -n "+$(($1 + 1))" "$work/urls.log" | grep -vc ' /__')"
  counts="$(tail -n "+$(($1 + 1))" "$work/urls.log" | grep -c ' /v1/messages/count_tokens')"
  read -r streamed whole <<<"$(tail -n "+$(($2 + 1))" "$reqlog" | jq -rs \
    '[.[] | select(.url | test("/v1/messages")) | .body | fromjson] | "\(map(select(.stream == true)) | length) \(map(select(.stream != true)) | length)"')"
  echo "$((streamed * 150 + whole * 11 + counts * 100)) $calls"
}
# True once all the mock answered since a start is saved on top of what was saved
# then. Leaves both figures, and the log offsets they were read at.
caught_up() { # urls.log offset, requests.jsonl offset, tokens and requests saved then
  local tokens calls
  now_uoff="$(urloff)" now_moff="$(reqoff)"
  read -r tokens calls <<<"$(mock_usage "$1" "$2")"
  now_answered="$tokens $calls"
  read -r now_day now_tokens <<<"$(day_usage)"
  now_requests="$(sess_requests)"
  # Nothing new came in between, so offsets and figures belong together.
  [[ $(urloff) == "$now_uoff" && $(reqoff) == "$now_moff" ]] &&
    [[ $now_tokens -eq $(($3 + tokens)) && $now_requests -eq $(($4 + calls)) ]]
}
logged() { tail -n "+$((mark + 1))" "$logf" | grep -aq "$1"; }
# One pass. False when the UTC day changed before the last daily figure was
# read: the count starts over then, so nothing daily is judged.
rotate() { # pass number
  local q="$work/rot-q$1" t="rot$1" msg="pecks-rotate$1-$$"
  local off day before rbefore after_day after rafter later_day
  local uoff moff cut tokens calls caught
  rm -f "$q"
  # The peck sleeps: all it used is saved.
  uoff="$(urloff)" moff="$(reqoff)"
  read -r day before <<<"$(day_usage)"
  rbefore="$(sess_requests)"
  check "rotate: peck open wakes the peck" wake_peck
  driver_start "$t" 24 80 "$(jq -cn --arg q "$q" '{argv:[], steps:['"$ready_step"', {op:"sendfile", path:$q, secs:120, settle:1.0},
      {op:"linger", secs:180}]}')"
  check "rotate: Claude is live with a client" driver_step_ok "$t" 0 150 || driver_diag "$t"
  caught=yes
  poll 60 caught_up "$uoff" "$moff" "$before" "$rbefore" || caught=no
  if [[ $caught == no && $now_day != "$day" ]]; then
    kill_client "$t"
    driver_done "$t" 60
    return 1
  fi
  check "rotate: what the start used is saved" test "$caught" = yes
  day="$now_day" before="$now_tokens" rbefore="$now_requests" uoff="$now_uoff" moff="$now_moff"
  cut="$(aborted)" mark="$(wc -l <"$logf")"
  mkdir "$idir/usage.json.tmp" "$idir/sessions/default.json.tmp"
  off="$(reqoff)"; printf '%s\n' "$msg" >"$q"
  check "rotate: a request is made while usage cannot be saved" poll 60 reqs_since_have "$off" "$msg" || driver_diag "$t"
  check "rotate: the save fails" poll 30 logged "cannot save the instance's token count"
  sleep 3
  printf '%s-next\n' "$KEY" >"$work/etc/claude.key"
  check "rotate: the gateway is replaced for the new key" poll 30 logged 'the key or grants changed'
  rmdir "$idir/usage.json.tmp" "$idir/sessions/default.json.tmp"
  # If it never adds up, the checks below say so.
  poll 60 caught_up "$uoff" "$moff" "$before" "$rbefore"
  after_day="$now_day" after="$now_tokens" rafter="$now_requests"
  read -r tokens calls <<<"$now_answered"
  check "rotate: the mock completed every answer it began" test "$(aborted)" = "$cut"
  # Another save or more. Anything asked for since is in both figures.
  sleep 6
  caught=yes
  poll 60 caught_up "$uoff" "$moff" "$before" "$rbefore" || caught=no
  later_day="$now_day"
  printf '%s\n' "$KEY" >"$work/etc/claude.key"
  kill_client "$t"
  driver_done "$t" 60
  [[ $after_day == "$day" && $later_day == "$day" ]] || return 1
  check "rotate: the day's tokens are saved once each ($before + $tokens = $after)" test "$tokens" -ge 150 -a "$after" -eq "$((before + tokens))"
  check "rotate: and the session's requests ($rbefore + $calls = $rafter)" test "$rafter" -eq "$((rbefore + calls))"
  check "rotate: nothing is counted again later" test "$caught" = yes
}
if ! rotate 1; then
  diag "rotate: the UTC day changed; once more, from a new baseline"
  rotate 2 || check "rotate: the UTC day holds still for one pass" false
fi

mockset "/__set?always=0"
unset PELICAN_TEST_CLAUDE_IDLE_MS
P hibernate "$inst" >/dev/null 2>&1

if [[ $failed -gt 0 ]]; then
  diag "daemon log tail:"
  diag "$(grep -av '^ ' "$logf" | tail -40 | redact)"
fi
echo "1..$n"
[[ $failed -eq 0 ]]
