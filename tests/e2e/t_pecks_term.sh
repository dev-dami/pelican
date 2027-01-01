#!/usr/bin/env bash
# pecks-term: `pelican peck live` on a real pty against a fake daemon (no root,
# no claude, no network). The terminal comes back as it was after signals, a
# closed ssh and a stuck output pipe; Ctrl-] detaches when typed, not when
# pasted; no typed or pasted byte is lost; every live request names its record.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_term.sh
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
command -v python3 >/dev/null || { echo "SKIP: pecks-term: needs python3"; exit 0; }
[[ -x "$PELICAN" ]] || { echo "t_pecks_term: no binary at $PELICAN" >&2; exit 2; }
exec python3 -I - "$PELICAN" <<'PY'
import base64, fcntl, json, os, pty, select, shutil, signal, socket, subprocess, sys, tempfile, termios, threading, time

BIN = sys.argv[1]
SERIAL = 7
passed = failed = 0

def check(name, ok, why=""):
    global passed, failed
    if ok:
        passed += 1
        print("ok   " + name)
    else:
        failed += 1
        print("FAIL " + name + (": " + str(why) if why else ""))

class Daemon:
    """The wire `peck live` speaks: hello, status, list, proc.start/attach/input/resize."""
    def __init__(self, path):
        self.got = bytearray()
        self.requests = []
        self.accept = lambda n: n      # how much of one proc.input is taken
        self.flood = 0                 # output bytes sent on attach
        self.running = False           # proc.start answers a reconnect
        self.attached = threading.Event()
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.bind(path)
        self.sock.listen(8)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.conn, args=(c,), daemon=True).start()

    def conn(self, c):
        f = c.makefile("rb")
        try:
            for line in f:
                m = json.loads(line)
                method, p, rid = m["method"], m.get("params") or {}, m["id"]
                def send(**kw):
                    c.sendall(json.dumps(dict(v=m["v"], id=rid, **kw)).encode() + b"\n")
                self.requests.append((method, p))
                if method == "status":
                    send(result={"rung": "full", "data_dir": "/nonexistent"})
                elif method == "list":
                    send(result={"instances": [{"name": "peck-x", "state": "active", "peck": True}]})
                elif method == "proc.start":
                    r = {"instance": p["instance"], "proc": "claude", "state": "running", "serial": SERIAL}
                    if self.running:
                        r["reconnected"] = True
                    send(result=r)
                elif method == "proc.input":
                    data = base64.b64decode(p.get("data", ""))
                    n = max(0, min(len(data), self.accept(len(data))))
                    self.got += data[:n]
                    send(result={"written": n})
                elif method == "proc.attach":
                    left = self.flood
                    self.attached.set()
                    while left > 0:
                        n = min(left, 16384)
                        send(chunk={"stream": "stdout", "data": base64.b64encode(b"x" * n).decode()})
                        left -= n
                else:
                    send(result={})
        except (OSError, ValueError):
            pass

class Client:
    def __init__(self, stdout_pipe=False, running=False, accept=None, flood=0):
        self.dir = tempfile.mkdtemp(prefix="pecks-term-")
        self.d = Daemon(self.dir + "/d.sock")
        self.d.running, self.d.flood = running, flood
        if accept:
            self.d.accept = accept
        self.m, self.s = pty.openpty()
        self.before = termios.tcgetattr(self.s)
        self.pipe = os.pipe() if stdout_pipe else None
        env = {"PATH": os.environ.get("PATH", ""), "PELICAN_SOCKET": self.dir + "/d.sock", "HOME": self.dir}
        def ctty():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        self.p = subprocess.Popen([BIN, "peck", "live", "x"], stdin=self.s,
                                  stdout=self.pipe[1] if self.pipe else self.s, stderr=self.s,
                                  env=env, preexec_fn=ctty)
        self.screen = bytearray()
        self.quit = False
        self.reader = threading.Thread(target=self.drain, daemon=True)
        self.reader.start()

    def drain(self):
        while not self.quit:
            try:
                if select.select([self.m], [], [], 0.05)[0]:
                    b = os.read(self.m, 65536)
                    self.screen += b
                    del self.screen[:-4096]
            except OSError:
                return

    def ready(self):
        end = time.monotonic() + 10
        while time.monotonic() < end:
            if not termios.tcgetattr(self.s)[3] & termios.ICANON and self.d.attached.is_set():
                return True
            time.sleep(0.01)
        return False

    def type(self, data, timeout=15):
        """Write to the terminal; False if the client stopped reading."""
        end = time.monotonic() + timeout
        off = 0
        os.set_blocking(self.m, False)
        while off < len(data) and time.monotonic() < end and self.p.poll() is None:
            if select.select([], [self.m], [], 0.05)[1]:
                try:
                    off += os.write(self.m, data[off:off + 4096])
                except BlockingIOError:
                    pass
        return off == len(data)

    def exited(self, timeout=8):
        try:
            self.p.wait(timeout)
            return True
        except subprocess.TimeoutExpired:
            return False

    def restored(self):
        return termios.tcgetattr(self.s) == self.before

    def wait_got(self, n, timeout=30):
        end = time.monotonic() + timeout
        while len(self.d.got) < n and time.monotonic() < end:
            time.sleep(0.02)

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()
        self.quit = True
        self.reader.join()
        for fd in [self.m, self.s] + list(self.pipe or ()):
            try:
                os.close(fd)
            except OSError:
                pass
        self.d.sock.close()
        shutil.rmtree(self.dir, ignore_errors=True)

def scenario(name, fn, **kw):
    c = Client(**kw)
    try:
        if not c.ready():
            check(name, False, "the client never attached: %r" % bytes(c.screen[-300:]))
            return
        fn(c, name)
    except Exception as e:
        check(name, False, repr(e))
    finally:
        c.close()

# ---- finding 8: the terminal comes back ------------------------------------
def by_signal(sig):
    def fn(c, name):
        c.p.send_signal(sig)
        check(name + ": the client ends", c.exited())
        check(name + ": termios as before", c.restored())
    return fn

for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT):
    scenario(signal.Signals(sig).name, by_signal(sig))

def closed_ssh(c, name):
    c.quit = True
    c.reader.join()
    os.close(c.m)
    check(name + ": the client ends", c.exited())
    check(name + ": no end of input or signal sent to Claude",
          not any(p.get("eof") or m == "proc.signal" for m, p in c.d.requests))
scenario("closed ssh", closed_ssh)

def stuck_key(c, name):
    time.sleep(1.0)
    c.type(b"\x1d")
    check(name + ": Ctrl-] ends the client", c.exited())
    check(name + ": termios as before", c.restored())
scenario("stuck output pipe", stuck_key, stdout_pipe=True, flood=4 << 20)

def stuck_term(c, name):
    time.sleep(1.0)
    c.p.send_signal(signal.SIGTERM)
    check(name + ": the client ends", c.exited())
    check(name + ": termios as before", c.restored())
scenario("stuck output pipe, SIGTERM", stuck_term, stdout_pipe=True, flood=4 << 20)

# ---- finding 9: Ctrl-] and the bytes -----------------------------------------
def not_reading(c, name):
    c.type(os.urandom(64 << 10).replace(b"\x1d", b".").replace(b"\x1b", b"."))
    time.sleep(0.3)
    c.type(b"\x1d")
    check(name + ": Ctrl-] still detaches", c.exited())
    check(name + ": termios as before", c.restored())
scenario("Claude not reading", not_reading, accept=lambda n: 0)

def pasted_key(c, name):
    parts = [b"a\x1b[20", b"0~one\x1dtwo\x1b[93;5uthree", b"\x1d\x1b[2", b"01~b"]
    for part in parts:
        c.type(part)
        time.sleep(0.15)
    whole = b"".join(parts)
    c.wait_got(len(whole), 5)
    check(name + ": a pasted Ctrl-] does not detach", c.p.poll() is None)
    check(name + ": the paste arrives unchanged", bytes(c.d.got) == whole, bytes(c.d.got))
    c.type(b"\x1d")
    check(name + ": a typed one after it does", c.exited())
scenario("bracketed paste", pasted_key)

def big_paste(c, name):
    body = base64.b64encode(os.urandom(768 << 10))[:1 << 20]
    paste = b"\x1b[200~" + body + b"\x1b[201~"
    start = time.monotonic()
    c.d.accept = lambda n: 0 if time.monotonic() - start < 2 else min(n, 3001)
    check(name + ": the client takes the whole paste", c.type(paste))
    c.wait_got(len(paste))
    check(name + ": every byte arrives, in order", bytes(c.d.got) == paste, "%d of %d" % (len(c.d.got), len(paste)))
    c.type(b"\x1d")
    check(name + ": Ctrl-] after it detaches", c.exited())
scenario("1 MB paste, Claude not reading", big_paste)

def typed_before(c, name):
    c.type(b"k" * 900 + b"\x1d")
    check(name + ": detaches", c.exited())
    check(name + ": all of it was sent first", bytes(c.d.got) == b"k" * 900, "%d of 900" % len(c.d.got))
scenario("typed then Ctrl-] with partial writes", typed_before, accept=lambda n: min(n, 100))

for label, seq in (("kitty keyboard", b"\x1b[93;5u"), ("kitty keyboard, num lock", b"\x1b[93;133u"), ("modifyOtherKeys", b"\x1b[27;5;93~")):
    def encoded(c, name, seq=seq):
        c.type(b"hi" + seq)
        check(name + ": Ctrl-] detaches", c.exited())
        check(name + ": only what came before it is sent", bytes(c.d.got) == b"hi", bytes(c.d.got))
    scenario(label, encoded)

# ---- finding 5: every live request names its record --------------------------
def serials(c, name):
    fcntl.ioctl(c.m, termios.TIOCSWINSZ, b"\x28\x00\x64\x00\x00\x00\x00\x00")
    time.sleep(0.6)
    c.type(b"x\x1d")
    c.exited()
    live = [(m, p) for m, p in c.d.requests if m in ("proc.attach", "proc.input", "proc.resize")]
    check(name + ": attach, input and resize were all used", {m for m, _ in live} == {"proc.attach", "proc.input", "proc.resize"}, live)
    check(name + ": each carries the record's serial", all(p.get("serial") == SERIAL for _, p in live), live)
scenario("serial on start", serials)
scenario("serial on reconnect", serials, running=True)

print("pecks-term: %d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
PY
