#!/usr/bin/env python3
"""Host-side credential gateway for the sandboxed Claude Code TUI.

  gateway.py SOCKET_PATH PLACEHOLDER_FILE

Listens on a unix socket (inside the stage workspace). Accepts only requests
whose bearer token equals the per-run placeholder (read once from
PLACEHOLDER_FILE, a host-only file). Swaps in the real OAuth token, read per
request from /root/.claude/.credentials.json, and forwards ONLY:
  POST /v1/messages, POST /v1/messages/count_tokens, GET /v1/models
to https://api.anthropic.com. Everything else gets 403. Logs method, path and
status only: never headers or bodies.
"""
import hmac, http.client, json, os, socketserver, sys, time
from http.server import BaseHTTPRequestHandler

CRED = "/root/.claude/.credentials.json"
UPSTREAM = "api.anthropic.com"
ALLOW = {("POST", "/v1/messages"), ("POST", "/v1/messages/count_tokens"), ("GET", "/v1/models")}
HOP = {"host", "authorization", "x-api-key", "connection", "keep-alive", "proxy-authorization",
       "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "content-length"}
SOCK, PH_FILE = sys.argv[1], sys.argv[2]
PLACEHOLDER = open(PH_FILE).read().strip()
assert PLACEHOLDER.startswith("sk-pelican-gw-") and len(PLACEHOLDER) > 30


def real_token():
    return json.load(open(CRED))["claudeAiOauth"]["accessToken"]


def body_len(headers):
    """Parse content-length strictly; None when absent-or-zero, ValueError when bad."""
    raw = (headers.get("content-length") or "0").strip()
    if not raw.isdigit():
        raise ValueError("bad content-length")
    return int(raw)


def log(msg):
    sys.stdout.write(time.strftime("%H:%M:%S ") + msg + "\n")
    sys.stdout.flush()


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):  # default logger prints the request line only; we use our own
        pass

    def deny(self, code, why):
        body = json.dumps({"type": "error", "error": {"type": "gateway", "message": why}}).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.send_header("connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True
        log(f"{self.command} {self.path.split('?')[0]} -> {code} ({why})")

    def handle_any(self):
        path = self.path.split("?")[0]
        try:
            n = body_len(self.headers)
        except ValueError:
            return self.deny(400, "bad content-length")
        if (self.command, path) not in ALLOW:
            if n:
                self.rfile.read(min(n, 10_000_000))
            return self.deny(403, "path not allowed")
        auth = self.headers.get("authorization", "")
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else self.headers.get("x-api-key", "")
        if not hmac.compare_digest(tok.encode(), PLACEHOLDER.encode()):
            return self.deny(401, "bad gateway token")
        body = self.rfile.read(n) if n else None
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        try:
            hdrs["authorization"] = "Bearer " + real_token()
        except (OSError, ValueError, KeyError, TypeError) as e:
            return self.deny(503, f"credentials unavailable ({type(e).__name__})")
        hdrs["host"] = UPSTREAM
        try:
            c = http.client.HTTPSConnection(UPSTREAM, timeout=600)
            c.request(self.command, self.path, body=body, headers=hdrs)
            r = c.getresponse()
        except Exception as e:  # noqa: BLE001
            return self.deny(502, f"upstream {type(e).__name__}")
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in HOP and k.lower() != "set-cookie":
                self.send_header(k, v)
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        while True:
            chunk = r.read1(65536)
            if not chunk:
                break
            self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
            self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")
        c.close()
        log(f"{self.command} {path} -> {r.status}")

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = handle_any


class S(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):
        req, _ = super().get_request()
        return req, ("unix", 0)


if __name__ == "__main__":
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    srv = S(SOCK, H)
    os.chmod(SOCK, 0o666)
    log(f"gateway listening ({len(ALLOW)} routes)")
    srv.serve_forever()
