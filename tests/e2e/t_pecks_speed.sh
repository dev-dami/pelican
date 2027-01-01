#!/usr/bin/env bash
# pecks-speed: how long `pelican run` takes from a laptop's point of view.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_speed.sh            # timed samples
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_speed.sh --trace    # sync calls in one `peck open`
#
# A private full-rung daemon, the local mock model and the real Claude screen.
# The client is the script `pelican client` prints, driven on a real pty, with
# a transparent PELICAN_BIN shim that timestamps `peck open`, `peck put` and
# the entry to `peck live`. The fixture is a committed repo of 20,000 small
# files with a CLAUDE.md marker, one dirty, one untracked and one ignored file.
#
# One first upload, then ten fresh opens (the peck is removed between them,
# the laptop identity and the server stay), each followed by Ctrl-] and a
# reconnect. Every sample is a `sample {json}` line and the medians are one
# `result {json}` line, all in milliseconds (CLOCK_MONOTONIC). The shim is a
# Python process: its start-up cost is inside run_to_ready and is printed as
# shim_overhead_ms.
#
# PECKS_SPEED_ITER (default 10) and PECKS_SPEED_FILES (default 20000) exist
# for debugging the harness; the reported numbers use the defaults.
#
# Exit 0: complete. Exit 1: a failed, timed-out or incomplete run.
# Exit 77 with "SKIP:": a prerequisite is missing; nothing was measured.
# Creates only mktemp dirs, a test cgroup and the sandbox user ppspd<pid>,
# and kills only PIDs it recorded. Fake key, loopback only.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
MOCK="$repo/tests/e2e/a2_agent_mock.js"
mode=time
[[ ${1:-} == --trace ]] && mode=trace

skip() { echo "SKIP: pecks-speed: $*"; exit 77; }
[[ -x "$PELICAN" ]] || { echo "t_pecks_speed: no binary at $PELICAN" >&2; exit 1; }
for c in node python3 git timeout useradd; do command -v "$c" >/dev/null || skip "needs $c"; done
[[ $mode == trace ]] && { command -v strace >/dev/null || skip "--trace needs strace"; }
[[ $(id -u) -eq 0 ]] || skip "the full rung needs root"
CL="${PECKS_LIVE_CLAUDE:-}"
[[ -n $CL ]] || { command -v claude >/dev/null || skip "needs a claude binary"; CL="$(readlink -f "$(command -v claude)")"; }
case "$CL" in
  /etc/pelican/*|/var/lib/pelican/*|/usr/local/bin/pelican|/root/.claude/*|/root/.codex/*)
    echo "t_pecks_speed: refusing the claude binary at $CL" >&2; exit 1 ;;
esac
[[ -x $CL ]] || skip "claude is not executable: $CL"

work="$(mktemp -d /tmp/pelican-peckspeed-XXXXXX)"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
export HOME="$work/home" XDG_STATE_HOME="$work/home/state" XDG_CONFIG_HOME="$work/home/config"
export XDG_DATA_HOME="$work/home/data" XDG_CACHE_HOME="$work/home/cache"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE XDG_RUNTIME_DIR
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL CLAUDE_CODE_OAUTH_TOKEN
unset CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CONFIG_DIR CLAUDE_CODE_ENTRYPOINT
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR" "$HOME" "$work/tmp"; chmod 700 "$PELICAN_RUN_DIR"
cg="/sys/fs/cgroup/pelican-test-peckspeed-$$"; cg_ours=0
sb="ppspd$$"; sb="${sb:0:31}"; sb_created=0
daemon_pid="" mock_pid=""

cleanup() {
  local p d m
  for p in $daemon_pid $mock_pid; do
    kill -TERM "$p" 2>/dev/null
    for _ in $(seq 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$p" 2>/dev/null
    wait "$p" 2>/dev/null
  done
  if [[ $cg_ours -eq 1 && -d $cg ]]; then
    while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$cg" -depth -type d)
    for _ in $(seq 50); do
      [[ -z "$(find "$cg" -name cgroup.procs -exec cat {} + 2>/dev/null | tr -d '[:space:]')" ]] && break
      sleep 0.1
    done
    while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$cg" -depth -type d)
  fi
  while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done \
    < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  [[ $sb_created -eq 1 ]] && userdel "$sb" 2>/dev/null
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM

KEY="sk-ant-fake-$$-$RANDOM-peckspeed"
PORT=$((20000 + ($$ * 7919) % 20000))
REQLOG="$work/requests.jsonl"; : >"$REQLOG"
REQLOG="$REQLOG" PORT="$PORT" STREAM_SECS=1 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
up=0
for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/"$PORT") 2>/dev/null && { up=1; break; }; sleep 0.1; done
[[ $up -eq 1 ]] && kill -0 "$mock_pid" 2>/dev/null || { echo "t_pecks_speed: the mock did not start" >&2; exit 1; }

printf '%s\n' "$KEY" >"$work/etc/claude.key"; chmod 600 "$work/etc/claude.key"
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

useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "t_pecks_speed: cannot create $sb" >&2; exit 1; }
sb_created=1
[[ -e $cg ]] || cg_ours=1
doc="$(timeout 60 "$PELICAN" doctor --json --data-dir "$PELICAN_DATA_DIR" 2>&1)"
grep -q '"rung": *"full' <<<"$doc" || skip "this host is not full rung"
# The host image is prepared here, outside every timed section.
timeout 300 "$PELICAN" image create host >"$work/image.log" 2>&1 || { echo "t_pecks_speed: image create host failed" >&2; tail -5 "$work/image.log" >&2; exit 1; }
(umask 022; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >"$work/daemon.log" 2>&1 </dev/null &
daemon_pid=$!
up=0
for _ in $(seq 200); do timeout 10 "$PELICAN" status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
[[ $up -eq 1 ]] || { echo "t_pecks_speed: the daemon did not start" >&2; tail -20 "$work/daemon.log" >&2; exit 1; }

cat >"$work/drive.py" <<'PY'
import fcntl, json, os, pty, re, select, signal, statistics, struct, subprocess, sys, termios, time

mode, pel, work, daemon_pid, reqlog = sys.argv[1:6]
ITER = int(os.environ.get("PECKS_SPEED_ITER", "10"))
FILES = int(os.environ.get("PECKS_SPEED_FILES", "20000"))
MARKER = "PECKS-SPEED-CLAUDEMD-MARKER"
now = time.monotonic_ns
ANSI = re.compile(rb'\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|\r')
MOVE = re.compile(rb'\x1b\[[0-9;]*[CGHf]')
FOOTER = ["? for shortcuts", "for shortcuts", "/ for commands", "auto-accept edits", "bypass permissions on"]
BLOCKERS = ["Do you trust the files", "Enter your API key", "Select login method",
            "Choose a theme", "Please log in", "Sign in to", "Log in to", "Press Enter to continue"]

class Fail(Exception):
    pass

def run(argv, secs=180, **kw):
    r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=secs, **kw)
    if r.returncode != 0:
        raise Fail("%s: exit %d: %s" % (" ".join(argv[-4:]), r.returncode, r.stderr.decode(errors="replace")[-800:]))
    return r.stdout

# ---- the fixture -----------------------------------------------------------
fixture = work + "/tmp/fixture-repo"
def git(*a):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="speed", GIT_AUTHOR_EMAIL="speed@localhost",
               GIT_COMMITTER_NAME="speed", GIT_COMMITTER_EMAIL="speed@localhost",
               GIT_AUTHOR_DATE="2000-01-01T00:00:00Z", GIT_COMMITTER_DATE="2000-01-01T00:00:00Z")
    # No auto gc: it runs detached and would outlive the test.
    run(["git", "-C", fixture, "-c", "gc.auto=0", "-c", "maintenance.auto=false"] + list(a), env=env)

def put_file(p, data):
    with open(os.path.join(fixture, p), "w") as f:
        f.write(data)

def make_fixture():
    os.makedirs(fixture)
    size = 0
    for i in range(FILES):
        d = "src/d%03d" % (i % 200)
        if i < 200:
            os.makedirs(os.path.join(fixture, d), exist_ok=True)
        data = "file %d\n" % i + "x" * (i % 97) + "\n"
        put_file("%s/f%05d.txt" % (d, i), data)
        size += len(data)
    put_file("CLAUDE.md", "# fixture\n" + MARKER + "\n")
    put_file("dirty.txt", "clean\n")
    put_file(".gitignore", "ignored.sentinel\n")
    git("init", "-q", "-b", "main")
    git("add", "-A")
    git("commit", "-q", "-m", "fixture")
    # Packed, like a real clone; in the foreground, so nothing is left running.
    git("gc", "-q")
    put_file("dirty.txt", "dirty\n")
    put_file("untracked.txt", "untracked\n")
    put_file("ignored.sentinel", "never sent\n")
    return size

# ---- the shim --------------------------------------------------------------
shim, stamps = work + "/shim", work + "/stamps.jsonl"
with open(shim, "w") as f:
    f.write('''#!%s -IS
import os, sys, time
PEL, LOG = %r, %r
a = sys.argv[1:]
verb = a[1] if len(a) > 1 and a[0] == "peck" else ""
def log(rest):
    with open(LOG, "a") as f:
        f.write('{"verb": "%%s", %%s}\\n' %% (verb, rest))
if verb == "live":
    log('"start": %%d' %% time.monotonic_ns())
if verb not in ("open", "put"):
    os.execv(PEL, [PEL] + a)
n = os.fstat(0).st_size if verb == "put" else 0
t0 = time.monotonic_ns()
rc = os.spawnv(os.P_WAIT, PEL, [PEL] + a)
log('"start": %%d, "end": %%d, "rc": %%d, "bytes": %%d' %% (t0, time.monotonic_ns(), rc, n))
sys.exit(rc if rc >= 0 else 1)
''' % (sys.executable, pel, stamps))
os.chmod(shim, 0o755)

client = work + "/client.sh"
with open(client, "wb") as f:
    f.write(run([pel, "client"]))
cenv = dict(os.environ, PELICAN_BIN=shim, TERM="xterm-256color", TMPDIR=work + "/tmp")

def read_stamps():
    try:
        with open(stamps) as f:
            return [json.loads(x) for x in f]
    except FileNotFoundError:
        return []

def claude_pid(name):
    out = json.loads(run([pel, "proc", "ls", name, "--json"], 30))
    got = [p["pid"] for p in out["procs"] if p["name"] == "claude" and p["state"] == "running"]
    if len(got) != 1:
        raise Fail("expected one running claude, got %r" % got)
    return got[0]

# ---- one attached client ---------------------------------------------------
class Screen:
    def __init__(self):
        self.text, self.eof = "", False
        self.t0 = now()
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
                os.chdir(fixture)
                os.execve("/bin/sh", ["sh", client, "run"], cenv)
            finally:
                os._exit(127)

    def pump(self, secs):
        if self.eof:
            return
        if not select.select([self.fd], [], [], secs)[0]:
            return
        try:
            d = os.read(self.fd, 65536)
        except OSError:
            d = b""
        if not d:
            self.eof = True
            return
        self.text = (self.text + ANSI.sub(b"", MOVE.sub(b" ", d)).decode("utf-8", "replace"))[-200000:]

    def view(self):
        return re.sub(r"\s+", " ", self.text)

    def wait(self, cond, secs, what):
        end = time.monotonic() + secs
        while True:
            if cond():
                return now()
            if self.eof or time.monotonic() >= end:
                raise Fail("%s: %s; screen: %s" % (what, "client exited" if self.eof else "timeout", self.view()[-1500:]))
            self.pump(0.01)

    def ready(self, what):
        def f():
            v = self.view()
            for b in BLOCKERS:
                if b in v:
                    raise Fail("%s: dialog on screen: %s" % (what, b))
            return any(x in v for x in FOOTER)
        return self.wait(f, 180, what)

    def detach(self):
        os.write(self.fd, b"\x1d")
        self.wait(lambda: self.eof, 30, "detach")
        _, st = os.waitpid(self.pid, 0)
        self.pid = 0
        if os.waitstatus_to_exitcode(st) != 0:
            raise Fail("detach: client exit %d" % os.waitstatus_to_exitcode(st))

    def close(self):
        if self.pid:
            # Our own unreaped child: the pid cannot have been reused.
            os.kill(self.pid, signal.SIGKILL)
            os.waitpid(self.pid, 0)
            self.pid = 0
        os.close(self.fd)

def main_requests():
    with open(reqlog, errors="replace") as f:
        for line in f:
            try:
                r = json.loads(line)
                if "/v1/messages" not in r.get("url", ""):
                    continue
                b = json.loads(r["body"])
            except (ValueError, KeyError):
                continue
            if b.get("tools"):
                yield json.dumps(b)

ms = lambda a, b: round((b - a) / 1e6, 2)

def attach(what):
    seen = len(read_stamps())
    s = Screen()
    try:
        t = s.ready(what)
        got = read_stamps()[seen:]
    except BaseException:
        s.close()
        raise
    return s, t, got

def sample(i):
    s, t, got = attach("fresh %d" % i)
    try:
        st = {g["verb"]: g for g in got}
        if [g["verb"] for g in got] != ["open", "put", "live"] or st["open"]["rc"] or st["put"]["rc"]:
            raise Fail("fresh %d: stages %r" % (i, got))
        out = {"i": i, "kind": "first" if i == 0 else "fresh",
               "run_to_ready_ms": ms(s.t0, t),
               "open_ms": ms(st["open"]["start"], st["open"]["end"]),
               "snapshot_ms": ms(st["open"]["end"], st["put"]["start"]),
               "put_ms": ms(st["put"]["start"], st["put"]["end"]),
               "live_to_ready_ms": ms(st["live"]["start"], t),
               "uploaded_bytes": st["put"]["bytes"]}
        name = "peck-" + re.search(r"^local-(.*)\.base$", next(
            x for x in os.listdir(os.environ["XDG_STATE_HOME"] + "/pelican/pecks") if x.endswith(".base"))).group(1)
        pid = claude_pid(name)
        s.detach()
    finally:
        s.close()
    s, t, got = attach("reconnect %d" % i)
    try:
        if [g["verb"] for g in got] != ["open", "live"] or got[0]["rc"]:
            raise Fail("reconnect %d: stages %r" % (i, got))
        out["reconnect_ms"] = ms(s.t0, t)
        out["reconnect_live_to_ready_ms"] = ms(got[1]["start"], t)
        if claude_pid(name) != pid:
            raise Fail("reconnect %d: Claude's pid changed" % i)
        msg = "speed-fresh-input-%d" % i
        s.pump(0.5)
        os.write(s.fd, msg.encode() + b"\r")
        def arrived():
            return any(msg in r and MARKER in r for r in main_requests())
        s.wait(arrived, 90, "reconnect %d: fresh input with the CLAUDE.md marker at the mock" % i)
        if [g["verb"] for g in read_stamps()[-2:]] != ["open", "live"]:
            raise Fail("reconnect %d uploaded the repo again" % i)
        s.detach()
    finally:
        s.close()
    print("sample " + json.dumps(out), flush=True)
    return out

def remove():
    run(["/bin/sh", client, "rm"], 120, cwd=fixture, env=cenv)

def overhead():
    got = []
    for _ in range(5):
        t = now()
        run([sys.executable, "-IS", "-c", "import os, sys, time"], 30)
        got.append(ms(t, now()))
    return statistics.median(got)

def timed():
    size = make_fixture()
    samples = []
    for i in range(ITER + 1):
        samples.append(sample(i))
        remove()
    fresh = samples[1:]
    if len(fresh) != ITER:
        raise Fail("incomplete sample set")
    keys = [k for k in fresh[0] if k.endswith("_ms") or k == "uploaded_bytes"]
    print("result " + json.dumps({
        "fixture_files": FILES, "fixture_content_bytes": size, "samples": len(fresh),
        "shim_overhead_ms": overhead(), "first": samples[0],
        "median": {k: round(statistics.median(x[k] for x in fresh), 2) for k in keys}}))

def trace():
    make_fixture()
    prefix = work + "/strace"
    errp = work + "/strace.err"
    with open(errp, "w") as err:
        st = subprocess.Popen(["strace", "-ff", "-ttt", "-yy", "-e", "trace=fsync,fdatasync,syncfs",
                               "-o", prefix, "-p", daemon_pid], stderr=err)
    try:
        end = time.monotonic() + 20
        while "attached" not in open(errp).read():
            if st.poll() is not None or time.monotonic() > end:
                print("SKIP: pecks-speed: strace cannot attach: " + open(errp).read()[:300])
                sys.exit(77)
            time.sleep(0.05)
        time.sleep(0.5)
        t0 = time.time()
        out = run([pel, "peck", "open", "traced"], 120)
        t1 = time.time()
        time.sleep(0.5)
    finally:
        st.send_signal(signal.SIGINT)
        st.wait(timeout=30)
    if b'"new":true' not in out:
        raise Fail("the traced open did not create a peck: %r" % out)
    calls = {}
    for fn in os.listdir(work):
        if not fn.startswith("strace."):
            continue
        for line in open(work + "/" + fn, errors="replace"):
            m = re.match(r"([0-9.]+) (fsync|fdatasync|syncfs)\(\d+<(.*?)>(?:\)| <unfinished)", line)
            if not m or not t0 <= float(m.group(1)) <= t1:
                continue
            path = m.group(3).replace(work + "/data", "$DATA").replace(work, "$WORK")
            path = re.sub(r"session\.\d+|manifest\.\d+", lambda x: x.group(0).split(".")[0] + ".N", path)
            path = re.sub(r"\.tmp[-.][^/]*$|\.tmp$", ".tmp", path)
            k = m.group(2) + " " + path
            calls[k] = calls.get(k, 0) + 1
    for k in sorted(calls):
        print("sync %d %s" % (calls[k], k))
    if not calls:
        raise Fail("no sync call seen in the open window")
    print("result " + json.dumps({"open_window_ms": round((t1 - t0) * 1000, 2), "sync_calls": sum(calls.values())}))

try:
    trace() if mode == "trace" else timed()
except (Fail, subprocess.TimeoutExpired, OSError, KeyError, StopIteration) as e:
    print("FAIL: pecks-speed: %s: %s" % (type(e).__name__, e))
    sys.exit(1)
PY

echo "# t_pecks_speed: mode=$mode claude=$CL"
timeout "${PECKS_SPEED_TIMEOUT:-800}" python3 -I "$work/drive.py" "$mode" "$PELICAN" "$work" "$daemon_pid" "$REQLOG"
rc=$?
if [[ $rc -ne 0 && $rc -ne 77 ]]; then
  echo "t_pecks_speed: failed (rc=$rc); daemon log tail:" >&2
  tail -15 "$work/daemon.log" | sed -e "s/$KEY/<key>/g" -e 's/sk-pelican-gw-[0-9a-f]*/<gw>/g' >&2
  exit 1
fi
exit $rc
