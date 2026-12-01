#!/usr/bin/env python3
"""Protocol driver for t_dx_limits.sh (card dx-limits): speaks the daemon's
JSON-lines protocol directly for what the CLI does not do on purpose
(hello.limits asks, many execs on one connection, an upload cut off
mid-chunk). Everything else in the test goes through the pelican CLI.

usage: dx_limits_client.py SOCKET CMD ARGS...
  hello LIMITS_JSON                      print the hello result
  execs INST N LIMITS_JSON               start N `sleep 5` execs, print {"started":k,"refused":r,"msg":...}
  upload INST PATH FILE CHUNK [STOP]     stream FILE; with STOP, vanish after STOP chunks (prints the upload id)
"""
import json, socket, sys

class C:
    def __init__(self, path, limits=None):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.connect(path)
        self.buf = b""
        self.id = 0
        p = {"version": 1, "client": "t_dx_limits"}
        if limits is not None:
            p["features"] = ["uploads", "durable"]
            p["limits"] = limits
        self.hello = self.call("hello", p)

    def send(self, method, params, raw=None):
        self.id += 1
        line = json.dumps({"v": 1, "id": self.id, "method": method, "params": params}) + "\n"
        self.s.sendall(line.encode() + (raw or b""))
        return self.id

    def msg(self):
        while b"\n" not in self.buf:
            d = self.s.recv(1 << 20)
            if not d:
                raise EOFError("daemon closed the connection")
            self.buf += d
        line, self.buf = self.buf.split(b"\n", 1)
        return json.loads(line)

    def wait(self, mid, on=None):
        while True:
            m = self.msg()
            if m.get("id") not in (mid, 0):
                continue
            if "result" in m or "error" in m:
                return m
            if on:
                on(m)

    def call(self, method, params, raw=None, on=None):
        return self.wait(self.send(method, params, raw), on)

def main():
    sock, cmd, args = sys.argv[1], sys.argv[2], sys.argv[3:]
    if cmd == "hello":
        print(json.dumps(C(sock, json.loads(args[0])).hello))
    elif cmd == "execs":
        inst, n, lim = args[0], int(args[1]), json.loads(args[2])
        c = C(sock, lim)
        ids = [c.send("exec", {"name": inst, "argv": ["sleep", "5"]}) for _ in range(n)]
        refused, msg, started = 0, "", 0
        c.s.settimeout(3)
        pending = set(ids)
        try:
            while pending:
                m = c.msg()
                if m.get("id") in pending and "error" in m:
                    refused += 1
                    msg = m["error"]["message"]
                    pending.discard(m["id"])
        except (socket.timeout, TimeoutError):
            pass
        started = n - refused
        print(json.dumps({"started": started, "refused": refused, "msg": msg, "max_execs": c.hello["result"]["limits"]["max_execs"]}))
    elif cmd == "upload":
        inst, path, f, chunk = args[0], args[1], args[2], int(args[3])
        stop = int(args[4]) if len(args) > 4 else None
        data = open(f, "rb").read()
        c = C(sock, {})
        r = c.call("upload.begin", {"purpose": "file", "instance": inst, "path": path, "size": len(data)})
        if "error" in r:
            print(json.dumps(r)); return
        up = r["result"]["upload"]
        off, n = 0, 0
        while off < len(data):
            if stop is not None and n == stop:
                # Vanish mid-upload, with half a chunk on the wire.
                part = data[off:off + chunk]
                c.send("upload.raw", {"upload": up, "offset": off, "raw_len": len(part)}, raw=part[: len(part) // 2])
                print(json.dumps({"upload": up, "sent": off}))
                c.s.close()
                return
            part = data[off:off + chunk]
            r = c.call("upload.raw", {"upload": up, "offset": off, "raw_len": len(part)}, raw=part)
            if "error" in r:
                print(json.dumps(r)); return
            off += len(part); n += 1
        print(json.dumps(c.call("upload.commit", {"upload": up})))
    else:
        sys.exit("unknown command " + cmd)

if __name__ == "__main__":
    main()
