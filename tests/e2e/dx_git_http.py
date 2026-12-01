#!/usr/bin/env python3
"""dx-secrets: a tiny git smart-HTTP server for t_dx_secrets.sh.

  dx_git_http.py <port> <project_root> <expected token> <log file>

Serves `git http-backend` (CGI) for repos under <project_root> on
127.0.0.1:<port>, and only to requests carrying
`Authorization: Basic base64("x-access-token:<token>")` (else 401), so a
clone that works proves the gateway injected the token. One line per
request (method, path, whether the auth matched) goes to <log file>.
"""
import base64
import http.server
import os
import subprocess
import sys

PORT, ROOT, TOKEN, LOG = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
WANT = "Basic " + base64.b64encode(("x-access-token:" + TOKEN).encode()).decode()
BACKEND = "/usr/lib/git-core/git-http-backend"


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def handle_one(self):
        ok = self.headers.get("Authorization", "") == WANT
        with open(LOG, "a") as f:
            f.write(f"{self.command} {self.path} auth={'ok' if ok else 'bad'}\n")
        if not ok:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="t"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        path, _, query = self.path.partition("?")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        env = {
            "GIT_PROJECT_ROOT": ROOT, "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": path,
            "QUERY_STRING": query, "REQUEST_METHOD": self.command,
            "CONTENT_TYPE": self.headers.get("Content-Type", ""), "CONTENT_LENGTH": str(len(body)),
            "HTTP_CONTENT_ENCODING": self.headers.get("Content-Encoding", ""),
            "HTTP_GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
            "REMOTE_USER": "x-access-token", "REMOTE_ADDR": "127.0.0.1", "PATH": "/usr/bin:/bin",
        }
        out = subprocess.run([BACKEND], input=body, env=env, capture_output=True).stdout
        head, _, rest = out.partition(b"\r\n\r\n")
        if not _:
            head, _, rest = out.partition(b"\n\n")
        status = 200
        hdrs = []
        for line in head.decode("latin-1").splitlines():
            k, _, v = line.partition(":")
            if k.lower() == "status":
                status = int(v.strip().split()[0])
            elif k:
                hdrs.append((k, v.strip()))
        self.send_response(status)
        for k, v in hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(rest)))
        self.end_headers()
        self.wfile.write(rest)

    do_GET = handle_one
    do_POST = handle_one


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
