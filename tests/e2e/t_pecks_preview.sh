#!/usr/bin/env bash
# pecks-preview: `pelican preview` against a real daemon and two real pecks,
# each with no network and a tiny dev server on the same port.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_preview.sh      # as root
#
# With a preview domain: setup refuses a bad one and prints the web server
# blocks; the daemon makes its Unix socket at startup and another user cannot
# take its name; the links log a browser in (raw HTTP with an explicit Host, Origin and
# Fetch Metadata, standing in for the TLS edge); each peck serves its own page;
# the port is chosen or named; the dev server sees only localhost; replayed,
# sibling and signed-out requests are refused; one browser can use any number
# of links, and a spent one goes on if it is signed in; the dev server's own
# cookies and Authorization work and never touch the session's; a WebSocket
# echoes; a reply streams; signed-in requests are answered beside a flood;
# `rm` ends access. Without a domain: the localhost link works over
# loopback. The laptop side runs `pelican client` against a recording fake ssh.
#
# Login links and cookies stay in the Python client's memory: nothing here
# prints one. Fake keys only. Creates mktemp dirs, the cgroup
# /sys/fs/cgroup/pelican-test-preview-<pid> and removes exactly those, killing
# only PIDs it started. SKIP (exit 0) without root, python3, git or full rung.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x $PELICAN ]] || { echo "t_pecks_preview: no binary at $PELICAN" >&2; exit 2; }
PELICAN="$(readlink -f "$PELICAN")"
skip() { echo "SKIP: pecks-preview: $*"; exit 0; }
[[ $(id -u) -eq 0 ]] || skip "the full rung needs root"
command -v python3 >/dev/null || skip "needs python3"
command -v git >/dev/null || skip "needs git"

DOMAIN=preview-e2e.test
KEY="sk-ant-peckspreview-$$-$RANDOM-0000000000"
work="$(mktemp -d "/tmp/pelican-peckspreview-$$-XXXX")" || exit 2
chmod 755 "$work"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE PELICAN_PREVIEW_DOMAIN
unset SUDO_USER SUDO_UID DOAS_USER PKEXEC_UID XDG_CONFIG_HOME XDG_STATE_HOME
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE SSH_AUTH_SOCK
export GIT_CONFIG_NOSYSTEM=1
export HOME="$work/home" PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
export TMPDIR="$work/tmp"
mkdir -p "$HOME" "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR" "$TMPDIR"
chmod 700 "$HOME" "$PELICAN_RUN_DIR"
logf="$work/daemon.log"; : >"$logf"
# As root the run dir is open to other users, so the preview socket is in it.
sock="$PELICAN_RUN_DIR/preview.sock"
cg="/sys/fs/cgroup/pelican-test-preview-$$"; cg_ours=0
daemon_pid=""

n=0 failed=0
ok()     { n=$((n+1)); echo "ok $n - $*"; }
notok()  { n=$((n+1)); failed=$((failed+1)); echo "not ok $n - $*"; }
notrun() { n=$((n+1)); echo "ok $n - # NOT RUN $*"; }
# Whatever is shown on a failure has its login tokens cut out.
diag()   { sed -E 's/#[0-9a-f]{16,}/#<token>/g; s/[0-9a-f]{64}/<token>/g; s/^/# /' <<<"$*"; }
check()  { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }

kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.2
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
stop_daemon() {
  [[ -n $daemon_pid ]] || return 0
  kill -TERM "$daemon_pid" 2>/dev/null
  for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  local clean=0
  kill -0 "$daemon_pid" 2>/dev/null && { kill -KILL "$daemon_pid" 2>/dev/null; clean=1; }
  wait "$daemon_pid" 2>/dev/null
  daemon_pid=""
  return $clean
}
cleanup() {
  local m
  stop_daemon
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done \
    < <(grep -F " $work/" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "${work:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
[[ -e $cg ]] || cg_ours=1

# start_daemon [domain]
start_daemon() {
  ( umask 022; [[ -z ${1:-} ]] || export PELICAN_PREVIEW_DOMAIN="$1"
    exec "$PELICAN" daemon --foreground --cgroup-root "$cg" ) >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 150); do "$PELICAN" status >/dev/null 2>&1 && return 0; sleep 0.1; done
  return 1
}

# ---------------------------------------------------------------- setup
printf '%s\n' "$KEY" >"$work/key.in"; chmod 600 "$work/key.in"
"$PELICAN" config init >/dev/null 2>&1
"$PELICAN" config set security.uid_range "$((1900000000 + ($$ % 1000) * 65536)):65536" >/dev/null 2>&1

PELICAN_PREVIEW_DOMAIN="https://$DOMAIN" "$PELICAN" setup --key-file "$work/key.in" >"$work/setup.out" 2>"$work/setup.err"; rc=$?
if grep -q 'cannot run a peck' "$work/setup.err"; then skip "this host cannot run a peck"; fi
check "setup refuses a preview domain the daemon could not use" test "$rc" -eq 1 || diag "$(cat "$work/setup.err")"
check "and takes no key first" test ! -e "$PELICAN_CONFIG_DIR/claude.key"

PELICAN_PREVIEW_DOMAIN="$DOMAIN" "$PELICAN" setup --key-file "$work/key.in" >"$work/setup.out" 2>"$work/setup.err"; rc=$?
check "setup with a preview domain exits 0" test "$rc" -eq 0 || diag "$(cat "$work/setup.err")"
for want in "Environment=PELICAN_PREVIEW_DOMAIN=$DOMAIN" "*.preview.$DOMAIN {" \
  'tls /path/to/fullchain.pem /path/to/privkey.pem' "reverse_proxy unix/$sock {" 'flush_interval -1' \
  'map $http_upgrade $pelican_connection {' "server_name *.preview.$DOMAIN;" 'listen 443 ssl;' \
  "proxy_pass http://unix:$sock;" 'proxy_set_header Host $http_host;' 'proxy_buffering off;' 'access_log off;' \
  'Use a separate domain that hosts nothing else' 'not a subdomain of your site'; do
  check "setup prints: $want" grep -qF -- "$want" "$work/setup.err"
done
check "setup prints the blocks on stderr, not stdout" test ! -s "$work/setup.out"
check "setup prints no key" bash -c '! grep -qF -- "$1" "$2" "$3"' _ "$KEY" "$work/setup.out" "$work/setup.err"

# ---------------------------------------------------------------- the dev server
# Runs inside a peck: argv is a name, then the ports to listen on.
fixture='
import base64, hashlib, socketserver, sys, threading, time
name = sys.argv[1]
class H(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline().split()
        if len(line) < 2: return
        hs = {}
        while True:
            h = self.rfile.readline().decode().rstrip("\r\n")
            if not h: break
            k, _, v = h.partition(":")
            hs[k.lower()] = v.strip()
        path = line[1].decode()
        w = self.wfile
        if path == "/ws":
            key = hs["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
            acc = base64.b64encode(hashlib.sha1(key.encode()).digest())
            w.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + b"\r\n\r\n")
            while True:
                head = self.rfile.read(2)
                if len(head) < 2: return
                mask = self.rfile.read(4)
                data = self.rfile.read(head[1] & 127)
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                w.write(bytes([0x81, len(data)]) + data)
        if path == "/stream":
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nearly\n")
            w.flush(); time.sleep(5); w.write(b"late\n")
            return
        if path == "/applogin":
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n"
                    b"Set-Cookie: sid=app-session; Path=/; HttpOnly; Domain=localhost\r\n"
                    b"Set-Cookie: __Host-pelican=evil; Secure; Path=/\r\n"
                    b"Set-Cookie: pelican-local=evil\r\n"
                    b"Set-Cookie: who=Jos\xc3\xa9\r\n\r\n")
            return
        if path == "/auth":
            body = "".join("%s=%s\n" % (k, hs.get(k, "-")) for k in ("cookie", "authorization"))
        elif path == "/head":
            body = "".join("%s=%s\n" % (k, hs.get(k, "-")) for k in ("host", "origin", "cookie"))
        else:
            body = "peck %s port %d\n" % (name, self.server.server_address[1])
        body = body.encode()
        w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
for p in sys.argv[2:]:
    threading.Thread(target=S(("127.0.0.1", int(p)), H).serve_forever).start()
'

# ---------------------------------------------------------------- the browser
cat >"$work/browser.py" <<'PY'
import collections, os, re, socket, subprocess, sys, threading, time
mode, pelican, repo, ida, logf, work, domain, sock = sys.argv[1:9]
secrets, replies = [], []

def check(what, cond):
    print(("ok " if cond else "notok ") + what, flush=True)
    return cond

def run(*args):
    return subprocess.run([pelican, *args], cwd=repo, capture_output=True, text=True, timeout=120)

def link(*args):
    """One preview link: (scheme, host header, connect port, token)."""
    r = run(*args)
    m = re.fullmatch(r"(https?)://([a-z0-9.-]+)(?::(\d+))?/\.pelican/login#([0-9a-f]{64})\n", r.stdout)
    if r.returncode != 0 or not m:
        print("notok %s printed one link (exit %d: %s)" % (" ".join(args), r.returncode, r.stderr.strip()[:200]))
        sys.exit(0)
    scheme, host, port, token = m.groups()
    secrets.append(token)
    if scheme == "https":
        # No port: the edge speaks to the daemon's Unix socket.
        return scheme, host, None, token
    return scheme, host + ":" + port, int(port), token

class Site:
    def __init__(self, l):
        self.scheme, self.host, self.port, self.token = l
        self.origin = self.scheme + "://" + self.host
        self.cookie = ""

    def open(self, method, path, headers, body=b""):
        if self.port is None:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(20)
            s.connect(sock)
        else:
            s = socket.create_connection(("127.0.0.1", self.port), timeout=20)
        head = "%s %s HTTP/1.1\r\nHost: %s\r\n" % (method, path, self.host)
        head += "".join("%s: %s\r\n" % h for h in headers)
        s.sendall(head.encode() + b"\r\n" + body)
        return s

    def send(self, method, path, headers, body=b""):
        s = self.open(method, path, headers, body)
        data = b""
        try:
            while True:
                got = s.recv(65536)
                if not got: break
                data += got
        finally:
            s.close()
        head, _, rest = data.partition(b"\r\n\r\n")
        status = int(head.split()[1]) if head else 0
        replies.append((head, rest))
        return status, head.decode("latin-1"), rest.decode("latin-1")

    def typed(self, path, cookie=None):
        h = [("Sec-Fetch-Site", "none"), ("Sec-Fetch-Mode", "navigate"), ("Sec-Fetch-Dest", "document")]
        c = self.cookie if cookie is None else cookie
        if c: h.append(("Cookie", c))
        return self.send("GET", path, h)

    def same(self, origin=None, cookie=None):
        c = self.cookie if cookie is None else cookie
        return [("Origin", origin or self.origin), ("Sec-Fetch-Site", "same-origin")] + ([("Cookie", c)] if c else [])

    def post_token(self):
        return self.send("POST", "/.pelican/login", self.same(cookie="") + [("Content-Length", "64")], self.token.encode())

    def login(self, name):
        st, _, page = self.typed("/.pelican/login", cookie="")
        check(name + ": the link opens a login page that does not hold the token", st == 200 and self.token not in page)
        st, head, _ = self.post_token()
        m = re.search(r"(?im)^set-cookie: ([^=]+)=([0-9a-f]+);(.*)$", head)
        if not check(name + ": the token signs the browser in", st == 200 and m is not None):
            sys.exit(0)
        want = "__Host-pelican" if self.scheme == "https" else "pelican-local"
        secure = " Secure;" in m.group(3)
        check(name + ": the cookie is HttpOnly, SameSite=Strict and Secure only over https",
              m.group(1) == want and "HttpOnly" in head and "SameSite=Strict" in head and secure == (self.scheme == "https"))
        self.cookie = m.group(1) + "=" + m.group(2)
        secrets.append(m.group(2))

def sign(site, l, cookie=None):
    """POST link l's token from this browser, with the cookie it holds."""
    st, head, _ = site.send("POST", "/.pelican/login", site.same(cookie=cookie) + [("Content-Length", "64")], l[3].encode())
    m = re.search(r"(?im)^set-cookie: ([^=]+=([0-9a-f]+));", head)
    if m: secrets.append(m.group(2))
    return st, m.group(1) if m else None

def many_links(site, name, *args):
    good = True
    for _ in range(10):
        l, old = link(*args), site.cookie
        st, new = sign(site, l)
        if st != 200 or new is None:
            good = False
            break
        site.cookie = new
        good = good and site.typed("/")[0] == 200 and site.typed("/", cookie=old)[0] == 401
    check(name + ": ten more links from one browser all sign it in, each ending its last cookie", good)
    check(name + ": a used link in a signed-in browser goes on and grants nothing", sign(site, l) == (200, None))
    others = [sign(site, link(*args), cookie="") for _ in range(9)]
    check(name + ": nine other browsers still sign in", all(st == 200 and new for st, new in others))
    site.cookie = sign(site, link(*args), cookie="")[1] or ""

def app_login(site, name):
    st, head, _ = site.send("GET", "/applogin", site.same())
    # Replies are read as latin-1 and requests sent as UTF-8.
    got = re.findall(r"(?im)^set-cookie: ([^\r\n]*)", head.encode("latin-1").decode())
    prefix = "__Host-pk-" if site.scheme == "https" else "pk-"
    check(name + ": the app's cookies are set under the reserved prefix, without a Domain",
          st == 200 and len(got) == 4 and all(c.startswith(prefix) and "domain=" not in c.lower() for c in got))
    jar = "; ".join([site.cookie, "theme=dark"] + [c.split(";")[0] for c in got])
    st, _, seen = site.send("GET", "/auth", site.same(cookie=jar) + [("Authorization", "Bearer app-token")])
    check(name + ": the app gets its own cookies, UTF-8 too, and Authorization back, never the session's",
          st == 200 and seen.encode("latin-1").decode() ==
          "cookie=sid=app-session; __Host-pelican=evil; pelican-local=evil; who=Jos\u00e9\nauthorization=Bearer app-token\n")

def websocket(site):
    s = site.open("GET", "/ws", site.same() + [("Connection", "Upgrade"), ("Upgrade", "websocket"),
        ("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")])
    data = b""
    while b"\r\n\r\n" not in data:
        got = s.recv(4096)
        if not got: break
        data += got
    return s, data

def echo(s, text):
    mask = b"\x11\x22\x33\x44"
    s.sendall(bytes([0x81, 0x80 | len(text)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(text)))
    got = b""
    while len(got) < 2 + len(text):
        more = s.recv(4096)
        if not more: break
        got += more
    return got == bytes([0x81, len(text)]) + text

def flood(site):
    """Signed-in requests beside strangers who leave their answers unread and
    open: more at once than the daemon's table holds."""
    stop, sent = threading.Event(), [0]
    ask = ("GET / HTTP/1.1\r\nHost: nobody.preview.%s\r\n\r\n" % domain).encode()
    def strangers():
        held, start, tried = collections.deque(), time.monotonic(), 0
        while not stop.is_set():
            # 600 a second, in the bursts a busy machine makes of them.
            while tried < (time.monotonic() - start) * 600:
                tried += 1
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(1)
                try:
                    s.connect(sock)
                    s.sendall(ask)
                    sent[0] += 1
                except OSError:
                    pass
                held.append(s)
                if len(held) > 900: held.popleft().close()
            time.sleep(0.005)
        for s in held: s.close()
    t = threading.Thread(target=strangers)
    t.start()
    time.sleep(1.5)
    lost = 0
    for _ in range(80):
        try:
            lost += site.send("GET", "/head", site.same())[0] != 200
        except OSError:
            lost += 1
        time.sleep(0.025)
    stop.set()
    t.join()
    check("every signed-in request is answered under a flood of strangers (%d of 80 lost, %d strangers)" % (lost, sent[0]),
          lost == 0 and sent[0] > 600)

def public():
    a = Site(link("preview"))
    check("the link is https on the peck's own name under the domain",
          a.scheme == "https" and a.host == ida + ".preview." + domain)
    b = Site(link("peck", "preview", "sib"))
    a.login("peck A")
    b.login("peck B")
    st, _, body_a = a.typed("/")
    st_b, _, body_b = b.typed("/")
    check("with two ports listening, the usual dev port is chosen", st == 200 and body_a == "peck A port 5173\n")
    check("the sibling peck serves its own page on the same port", st_b == 200 and body_b == "peck B port 5173\n")
    st, _, seen = a.send("GET", "/head", a.same())
    check("the dev server sees localhost as Host and Origin, and no cookie",
          st == 200 and seen == "host=localhost:5173\norigin=http://localhost:5173\ncookie=-\n")

    check("a used link is refused", a.post_token()[0] == 401)
    check("a request with no cookie is refused", a.typed("/", cookie="")[0] == 401)
    check("a sibling's page is refused", a.send("GET", "/", a.same(origin=b.origin))[0] == 403)
    check("one peck's cookie does not open another", b.typed("/", cookie=a.cookie)[0] == 401)
    stray = Site(("https", "nobody.preview." + domain, None, ""))
    check("a name with no preview is refused", stray.typed("/", cookie=a.cookie)[0] == 404)

    app_login(a, "peck A")
    many_links(a, "peck A", "preview")
    for where, away in (("cross-site", "true"), ("none", "false")):
        st, _, page = a.send("GET", "/.pelican/login", [("Sec-Fetch-Site", where),
            ("Sec-Fetch-Mode", "navigate"), ("Sec-Fetch-Dest", "document")])
        check("a login page reached with Sec-Fetch-Site %s knows it" % where, st == 200 and "const away = %s;" % away in page)
    st, _, body = a.send("POST", "/.pelican/login", a.same() + [("Content-Length", "64")], a.token.encode())
    check("the page is told when a signed-in browser's link was already spent", (st, body) == (200, "spent"))
    flood(a)

    r = run("preview", "4444")
    check("a port nothing listens on fails plainly", r.returncode == 1 and not r.stdout and "4444" in r.stderr)
    old = a.cookie
    a = Site(link("preview", "9123"))
    check("naming another port ends the earlier sign-in", a.typed("/", cookie=old)[0] == 401)
    a.login("peck A, port 9123")
    st, _, body = a.typed("/")
    check("the named port is the one served", st == 200 and body == "peck A port 9123\n")

    t0 = time.monotonic()
    s = a.open("GET", "/stream", a.same())
    data = b""
    while b"early\n" not in data:
        got = s.recv(4096)
        if not got: break
        data += got
    first = time.monotonic() - t0
    check("the start of a reply arrives before the dev server finishes it (%.1fs)" % first,
          b"early\n" in data and b"late" not in data and first < 4)
    while True:
        got = s.recv(4096)
        if not got: break
        data += got
    s.close()
    # The gate sends a reply of unknown length on as chunks: the last is empty.
    check("and the rest follows", b"late\n" in data and data.endswith(b"\r\n0\r\n\r\n"))

    ws, head = websocket(a)
    check("a WebSocket upgrades", head.startswith(b"HTTP/1.1 101 "))
    check("and echoes", echo(ws, b"ping-from-the-browser"))

    r = run("rm")
    check("pelican rm removes the peck", r.returncode == 0)
    ws.settimeout(15)
    try:
        closed = ws.recv(4096) == b""
    except ConnectionError:
        closed = True
    except socket.timeout:
        closed = False
    ws.close()
    check("rm closes the open WebSocket", closed)
    check("rm ends the sign-in", a.typed("/")[0] in (401, 404))
    check("rm leaves the sibling's preview working", b.typed("/")[0] == 200)

def local():
    a = Site(link("preview", "5173"))
    name = a.host.rsplit(":", 1)[0]
    check("without a domain the link is a localhost one with a random name",
          a.scheme == "http" and re.fullmatch(re.escape(ida) + r"-[0-9a-f]{16}\.localhost", name) is not None)
    a.login("localhost")
    st, _, body = a.typed("/")
    check("the localhost link serves the peck's page", st == 200 and body == "peck A port 5173\n")
    st, _, seen = a.send("GET", "/head", a.same())
    check("the dev server sees localhost as Host and Origin there too",
          st == 200 and seen == "host=localhost:5173\norigin=http://localhost:5173\ncookie=-\n")
    check("a used localhost link is refused", a.post_token()[0] == 401)
    st = a.send("GET", "/", a.same(origin="http://evil.localhost"))[0]
    check("another page's request is refused", st == 403)
    app_login(a, "localhost")
    many_links(a, "localhost", "preview", "5173")

public() if mode == "public" else local()

held = [x.encode() for x in secrets]
# A reply may set the cookie; nothing else may carry a token or cookie back.
check("no reply echoes a link token or a cookie", not any(
    s in body or s in re.sub(rb"(?im)^set-cookie:.*$", b"", head) for head, body in replies for s in held))
leaks = []
for top, _, files in os.walk(work):
    for f in files:
        p = os.path.join(top, f)
        try:
            if not os.path.isfile(p) or os.path.islink(p) or os.path.getsize(p) > 8 << 20: continue
            with open(p, "rb") as fh: data = fh.read()
        except OSError: continue
        if any(s in data for s in held): leaks.append(p)
check("no link token or cookie is in the daemon log or any file %s" % leaks[:3], not leaks)
PY

browse() { # public|local
  local out line
  out="$(timeout 200 python3 "$work/browser.py" "$1" "$PELICAN" "$work/repo" "$id" "$logf" "$work" "$DOMAIN" "$sock" 2>&1)"; rc=$?
  while IFS= read -r line; do
    case $line in
      'ok '*) ok "${line#ok }" ;;
      'notok '*) notok "${line#notok }" ;;
      *) diag "$line" ;;
    esac
  done <<<"$out"
  check "the $1 browser run finished" test "$rc" -eq 0 || diag "$(tail -20 "$logf")"
}

open_peck() { # id name ports...
  local id="$1" name="$2" out; shift 2
  out="$("$PELICAN" peck open "$id" 2>&1)" || { notok "peck open $name"; diag "$out"; return 1; }
  out="$("$PELICAN" proc start "peck-$id" web -- python3 -c "$fixture" "$name" "$@" 2>&1)" ||
    { notok "dev server in peck $name"; diag "$out"; return 1; }
  local p
  for p in "$@"; do
    for _ in $(seq 50); do
      "$PELICAN" exec "peck-$id" -- python3 -c "import socket; socket.create_connection(('127.0.0.1',$p),1)" >/dev/null 2>&1 && break
      sleep 0.2
    done
  done
  ok "peck $name runs a dev server on $*"
}

# ---------------------------------------------------------------- with a domain
git init -q "$work/repo"
git -C "$work/repo" -c user.name=t -c user.email=t@t commit -q --allow-empty -m start

check "the daemon starts with a preview domain" start_daemon "$DOMAIN" || { diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; }

# The socket is there from the start, before any preview; no TCP port is.
check "the preview socket is made when the daemon starts" test -S "$sock"
check "anyone may connect to it, and only root may write its directory" \
  bash -c '[[ "$(stat -c "%a %u" "$1")" == "666 0" && "$(stat -c "%a %u" "$2")" == "755 0" ]]' _ "$sock" "$PELICAN_RUN_DIR" ||
  diag "$(stat -c '%a %u %n' "$sock" "$PELICAN_RUN_DIR" 2>&1)"
check "and the daemon listens on no TCP port" python3 - "$daemon_pid" <<'PY'
import os, sys
fds = "/proc/%s/fd" % sys.argv[1]
held = set()
for f in os.listdir(fds):
    try: t = os.readlink(os.path.join(fds, f))
    except OSError: continue
    if t.startswith("socket:["): held.add(t[8:-1])
listening = set()
for table in ("/proc/net/tcp", "/proc/net/tcp6"):
    try: rows = open(table).read().splitlines()[1:]
    except OSError: continue
    listening |= {r.split()[9] for r in rows if r.split()[3] == "0A"}
sys.exit(1 if held & listening else 0)
PY

# Another user can connect, but cannot take the name.
cat >"$work/other.py" <<'PY'
import os, socket, sys
path = sys.argv[1]
def say(what, cond): print(("ok " if cond else "notok ") + what)
def ask():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(20)
    s.connect(path)
    s.sendall(b"GET / HTTP/1.1\r\nHost: nobody.preview.%s\r\n\r\n" % sys.argv[2].encode())
    return s.recv(100)
def denied(f):
    try: f()
    except PermissionError: return True
    except OSError: return False
    return False
def bind():
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).bind(path)
def bind_beside():
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).bind(path + ".mine")
was = os.lstat(path).st_ino
say("another user reaches the socket over HTTP", os.getuid() != 0 and ask().startswith(b"HTTP/1.1 404 "))
say("another user cannot remove the socket", denied(lambda: os.unlink(path)))
say("another user cannot rename it away", denied(lambda: os.rename(path, path + ".old")))
say("another user cannot make a file or socket beside it", denied(bind_beside))
try:
    bind()
    say("another user cannot bind its name", False)
except OSError:
    say("another user cannot bind its name", True)
say("and the daemon's socket is still the one there", os.lstat(path).st_ino == was and ask().startswith(b"HTTP/1.1 404 "))
PY
if command -v setpriv >/dev/null; then
  out="$(cd / && timeout 60 setpriv --reuid=65534 --regid=65534 --clear-groups python3 -I "$work/other.py" "$sock" "$DOMAIN" 2>&1)"; rc=$?
  while IFS= read -r line; do
    case $line in
      'ok '*) ok "${line#ok }" ;;
      'notok '*) notok "${line#notok }" ;;
      *) diag "$line" ;;
    esac
  done <<<"$out"
  check "the other user's run finished" test "$rc" -eq 0 || diag "$out"
else
  notrun "another user against the socket: no setpriv"
fi
out="$(cd "$work/repo" && "$PELICAN" preview 2>&1)"; rc=$?
check "preview before there is a peck says to run \`pelican run\`" bash -c '[[ $1 -eq 1 && $2 == *"pelican run"* ]]' _ "$rc" "$out" || diag "$out"
root="$(cd "$work/repo" && pwd -P)"
id="repo-$(printf '%s\n%s\n' "$(cat "$HOME/.local/state/pelican/machine-id")" "$root" | git hash-object --stdin | cut -c1-10)"

out="$("$PELICAN" peck open "$id" 2>&1)" || diag "$out"
out="$(cd "$work/repo" && "$PELICAN" preview 2>&1)"; rc=$?
check "preview with no dev server fails plainly" bash -c '[[ $1 -eq 1 && ($2 == *"dev server"* || $2 == *"nothing is running"*) ]]' _ "$rc" "$out" || diag "$out"
for bad in 0 65536 +80 -1 80a ''; do
  "$PELICAN" peck preview "$id" "$bad" >"$work/bad.out" 2>/dev/null; rc=$?
  check "peck preview refuses port '$bad' with exit 64" bash -c '[[ $1 -eq 64 && ! -s $2 ]]' _ "$rc" "$work/bad.out"
done

open_peck "$id" A 5173 9123
open_peck sib B 5173
browse public

# A daemon killed outright leaves the socket's name behind, and peck sib
# running: nothing of it may still hold the socket, or the next one cannot.
kill -KILL "$daemon_pid"; wait "$daemon_pid" 2>/dev/null; daemon_pid=""
check "a killed daemon leaves the socket behind" test -S "$sock"
check "the daemon starts again over it" start_daemon "$DOMAIN" || diag "$(tail -20 "$logf")"
check "and listens there again" timeout 30 python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(20)
s.connect(sys.argv[1])
s.sendall(b"GET / HTTP/1.1\r\nHost: nobody.preview." + sys.argv[2].encode() + b"\r\n\r\n")
sys.exit(0 if s.recv(100).startswith(b"HTTP/1.1 404 ") else 1)
' "$sock" "$DOMAIN" || diag "$(grep 'preview:' "$logf" | tail -5)"
"$PELICAN" peck rm sib >/dev/null 2>&1
"$PELICAN" peck rm "$id" >/dev/null 2>&1

# ---------------------------------------------------------------- without one
check "the daemon stops cleanly" stop_daemon
check "and takes the preview socket with it" test ! -e "$sock"
check "the daemon starts without a preview domain" start_daemon || diag "$(tail -20 "$logf")"
check "without a domain there is no preview socket" test ! -e "$sock"

open_peck "$id" A 5173
browse local
"$PELICAN" peck rm "$id" >/dev/null 2>&1
check "the daemon stops cleanly again" stop_daemon
check "no pecks.* scratch directory is left with a link in it" bash -c '! compgen -G "$1/pecks.*" >/dev/null' _ "$TMPDIR"

# ---------------------------------------------------------------- the laptop
fake="$work/fake"; mkdir -p "$fake/bin" "$work/laptop/.config/pelican"
echo 'me@vps' >"$work/laptop/.config/pelican/host"
"$PELICAN" client >"$work/client.sh"
cat >"$fake/bin/ssh" <<EOF
#!/bin/sh
fake="$fake"
EOF
cat >>"$fake/bin/ssh" <<'EOF'
if [ "$1" = -NT ]; then
  printf '%s\n' "$@" >"$fake/tunnel"
  echo "$$" >"$fake/tunnel.pid"
  [ ! -e "$fake/hold" ] || exec sleep 30
  exit "$(cat "$fake/tunnel.status" 2>/dev/null || echo 0)"
fi
printf '%s\n' "$*" >>"$fake/calls"
cat "$fake/answer"
exit "$(cat "$fake/status" 2>/dev/null || echo 0)"
EOF
chmod 755 "$fake/bin/ssh"
# L [args]: the laptop's `pelican preview`. Sets rc; stdout and stderr in files.
L() {
  rm -f "$fake/calls" "$fake/tunnel"
  ( cd "$work/repo" && env -i HOME="$work/laptop" PATH="$fake/bin:/usr/bin:/bin" TMPDIR="$TMPDIR" GIT_CONFIG_NOSYSTEM=1 \
      timeout 60 sh "$work/client.sh" preview "$@" ) >"$fake/out" 2>"$fake/err" </dev/null
  rc=$?
}
: >"$fake/answer"; L
lid="$(sed -n "s/.*'preview' '\([a-z0-9-]*\)'.*/\1/p" "$fake/calls")"
check "laptop: the server is asked for this repo's peck" test -n "$lid"
check "laptop: an empty answer is refused" bash -c '[[ $1 -eq 1 && ! -s $2 ]]' _ "$rc" "$fake/out"

token=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
web="https://$lid.preview.$DOMAIN/.pelican/login#$token"
printf '%s\n' "$web" >"$fake/answer"; L
check "laptop: an https link is printed unchanged" bash -c '[[ $1 -eq 0 && "$(cat "$2")" == "$3" ]]' _ "$rc" "$fake/out" "$web"
check "laptop: and needs no tunnel" test ! -e "$fake/tunnel"

url="http://$lid-0123456789abcdef.localhost:43123/.pelican/login#$token"
printf '%s\n' "$url" >"$fake/answer"; L 5173
check "laptop: a localhost link is printed once" bash -c '[[ $1 -eq 0 && "$(cat "$2")" == "$3" ]]' _ "$rc" "$fake/out" "$url"
check "laptop: the named port is sent to the server" grep -qF "'preview' '$lid' '5173'" "$fake/calls"
want="$(printf '%s\n' -NT -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none -L 127.0.0.1:43123:127.0.0.1:43123 -- me@vps)"
check "laptop: the link's port is forwarded, loopback to loopback" bash -c '[[ "$(cat "$1")" == "$2" ]]' _ "$fake/tunnel" "$want" || diag "$(cat "$fake/tunnel" 2>/dev/null)"
check "laptop: no ssh argument holds the token" bash -c '! grep -qF -- "$1" "$2" "$3"' _ "$token" "$fake/calls" "$fake/tunnel"
check "laptop: it says to leave the command running" grep -q 'leave this running' "$fake/err"

echo 255 >"$fake/tunnel.status"; L
check "laptop: a forward that fails makes the command fail" test "$rc" -ne 0
rm -f "$fake/tunnel.status"

refused() { # what answer...
  local what="$1"; shift
  printf "$@" >"$fake/answer"; L
  check "laptop: refuses $what" bash -c '[[ $1 -eq 1 && ! -s $2 && ! -e $3 ]]' _ "$rc" "$fake/out" "$fake/tunnel" ||
    diag "rc=$rc $(cat "$fake/err")"
}
t="/.pelican/login#$token"
local_of="http://$lid-ab.localhost"
refused "two lines" '%s\n%s\n' "$url" "$url"
refused "a line with no end" '%s' "$url"
refused "another peck's https link" '%s\n' "https://other.preview.$DOMAIN$t"
refused "another peck's localhost link" '%s\n' "http://other-ab.localhost:43123$t"
refused "a port of 0" '%s\n' "$local_of:0$t"
refused "a port over 65535" '%s\n' "$local_of:65536$t"
refused "a port that is not a number" '%s\n' "$local_of:4x$t"
refused "a localhost link with no port" '%s\n' "$local_of$t"
refused "a host that is not localhost" '%s\n' "http://$lid-ab.localhost.evil.test:80$t"
refused "plain http on the domain" '%s\n' "http://$lid.preview.$DOMAIN$t"
refused "a user name before another host" '%s\n' "https://$lid.preview.a:443@evil.test$t"
refused "a path before the login path" '%s\n' "https://$lid.preview.evil.test/x$t"
refused "shell text after the token" '%s\n' "$url;id"
refused "a space" '%s\n' "$url x"
refused "a terminal escape" '%s\033[2J\n' "$url"
refused "no token" '%s\n' "$local_of:43123/.pelican/login#"

echo 1 >"$fake/status"; : >"$fake/answer"; L
check "laptop: a server refusal exits 1" test "$rc" -eq 1
echo 255 >"$fake/status"; L
check "laptop: an unreachable server is named" bash -c '[[ $1 -eq 1 ]] && grep -q "cannot reach me@vps" "$2"' _ "$rc" "$fake/err"
rm -f "$fake/status"
for bad in 0 65536 100000 +80 -1 80a 080 ''; do
  L "$bad"
  check "laptop: port '$bad' is a usage error before any ssh" bash -c '[[ $1 -eq 64 && ! -e $2 ]]' _ "$rc" "$fake/calls"
done
L 80 81
check "laptop: two ports are a usage error" test "$rc" -eq 64

printf '%s\n' "$url" >"$fake/answer"; : >"$fake/hold"; rm -f "$fake/tunnel.pid"
check "laptop: the tunnel is the command itself, and Ctrl-C closes it" timeout 60 python3 - "$work" "$fake" <<'PY'
import os, signal, subprocess, sys, time
work, fake = sys.argv[1:3]
env = {"HOME": work + "/laptop", "PATH": fake + "/bin:/usr/bin:/bin", "TMPDIR": work + "/tmp", "GIT_CONFIG_NOSYSTEM": "1"}
p = subprocess.Popen(["sh", work + "/client.sh", "preview"], cwd=work + "/repo", env=env, start_new_session=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
pid = 0
for _ in range(200):
    try:
        pid = int(open(fake + "/tunnel.pid").read())
        break
    except (OSError, ValueError):
        time.sleep(0.05)
held = pid == p.pid and p.poll() is None
time.sleep(0.2)
os.killpg(p.pid, signal.SIGINT)
try:
    p.wait(10)
except subprocess.TimeoutExpired:
    os.killpg(p.pid, signal.SIGKILL)
    sys.exit(1)
sys.exit(0 if held and p.returncode == -signal.SIGINT else 1)
PY

echo "1..$n"
echo "# pecks-preview: $((n - failed)) passed, $failed failed"
[[ $failed -eq 0 ]]
