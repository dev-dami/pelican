#!/usr/bin/env python3
"""Protocol driver for t_dx_limits.sh (card dx-limits): speaks the daemon's
JSON-lines protocol directly for the v0.3 additions (hello.limits, upload.*,
exec detach, proc.attach) that the CLI does not drive yet.

usage: dx_limits_client.py SOCKET CMD ARGS...
  hello LIMITS_JSON                      print the hello result
  execs INST N LIMITS_JSON               start N `sleep 5` execs, print {"started":k,"refused":r,"msg":...}
  prompt INST FILE                       upload FILE as a prompt, run a turn on it, print the final reply
  upload INST PATH FILE CHUNK [STOP]     stream FILE; with STOP, vanish after STOP chunks (prints the upload id)
  resume UPLOAD INST PATH FILE CHUNK     resume UPLOAD at the daemon's offset, finish and commit it
  detach INST PROC CMD...                exec --detach as PROC, print the reply, then disconnect
  attach INST PROC SINCE                 re-attach, print {"out":..., "final":...}
  exec INST WAKE CMD...                  exec (wake true/false), print {"out":..., "final":...}
"""
import base64, json, socket, sys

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

def out_collector(store):
    def on(m):
        if "chunk" in m:
            store.append(base64.b64decode(m["chunk"]["data"]))
    return on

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
    elif cmd == "prompt":
        inst, data = args[0], open(args[1], "rb").read()
        c = C(sock, {})
        r = c.call("upload.begin", {"purpose": "prompt", "size": len(data)})
        if "error" in r:
            print(json.dumps(r)); return
        up = r["result"]["upload"]
        off = 0
        while off < len(data):
            part = data[off:off + 256 * 1024]
            r = c.call("upload.raw", {"upload": up, "offset": off, "raw_len": len(part)}, raw=part)
            if "error" in r:
                print(json.dumps(r)); return
            off += len(part)
        r = c.call("upload.commit", {"upload": up})
        if "error" in r:
            print(json.dumps(r)); return
        evs = []
        r = c.call("turn", {"instance": inst, "prompt_upload": up}, on=lambda m: evs.append(m))
        r["events"] = len(evs)
        print(json.dumps(r))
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
    elif cmd == "resume":
        up, inst, path, f, chunk = args[0], args[1], args[2], args[3], int(args[4])
        data = open(f, "rb").read()
        c = C(sock, {})
        r = c.call("upload.begin", {"resume": up})
        if "error" in r:
            print(json.dumps(r)); return
        off = r["result"]["offset"]
        resumed_at = off
        while off < len(data):
            part = data[off:off + chunk]
            r = c.call("upload.raw", {"upload": up, "offset": off, "raw_len": len(part)}, raw=part)
            if "error" in r:
                print(json.dumps(r)); return
            off += len(part)
        r = c.call("upload.commit", {"upload": up})
        r["resumed_at"] = resumed_at
        print(json.dumps(r))
    elif cmd == "detach":
        inst, proc, argv = args[0], args[1], args[2:]
        c = C(sock, {})
        print(json.dumps(c.call("exec", {"name": inst, "argv": argv, "detach": True, "proc": proc})))
        c.s.close()
    elif cmd == "attach":
        inst, proc, since = args[0], args[1], int(args[2])
        c = C(sock, {})
        out = []
        r = c.call("proc.attach", {"instance": inst, "proc": proc, "since": since}, on=out_collector(out))
        print(json.dumps({"out": b"".join(out).decode(errors="replace"), "final": r}))
    elif cmd == "exec":
        inst, wake, argv = args[0], args[1] == "true", args[2:]
        c = C(sock, {})
        out = []
        r = c.call("exec", {"name": inst, "argv": argv, "wake": wake}, on=out_collector(out))
        print(json.dumps({"out": b"".join(out).decode(errors="replace"), "final": r}))
    else:
        sys.exit("unknown command " + cmd)

if __name__ == "__main__":
    main()
