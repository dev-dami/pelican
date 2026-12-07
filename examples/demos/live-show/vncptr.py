#!/usr/bin/env python3
"""Minimal RFB pointer client: gives the headless sway seat a real (virtual)
pointer via wayvnc, so clicks reach Firefox (swaymsg cursor press alone does
not: the seat has no pointer capability without an input device).

  vncptr.py serve SOCKET|PORT  keep a VNC session open; read "x y mask" lines on a unix socket
  vncptr.py click X Y       send a click through the running server
  vncptr.py move X Y
"""
import os, socket, struct, sys, time

CTL = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".run", "vncptr.sock")


def recvn(s, n):
    """Read exactly n bytes or raise on EOF."""
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise SystemExit("RFB connection closed during handshake")
        buf += chunk
    return buf


def rfb_connect(endpoint):
    """endpoint: a unix socket path (str, as printed by `flock-desktop watch`) or a TCP port (int)."""
    if isinstance(endpoint, int):
        s = socket.create_connection(("127.0.0.1", endpoint))
    else:
        s = socket.socket(socket.AF_UNIX)
        s.connect(endpoint)
    ver = recvn(s, 12)
    if not ver.startswith(b"RFB"):
        raise SystemExit(f"not RFB: {ver!r}")
    s.sendall(b"RFB 003.008\n")
    n = recvn(s, 1)[0]
    types = recvn(s, n)
    if 1 not in types:
        raise SystemExit(f"no None auth: {list(types)}")
    s.sendall(b"\x01")
    res = struct.unpack(">I", recvn(s, 4))[0]
    if res:
        raise SystemExit("auth failed")
    s.sendall(b"\x01")  # shared
    hdr = recvn(s, 24)
    nl = struct.unpack(">I", hdr[20:24])[0]
    recvn(s, nl)
    return s


def serve(endpoint):
    s = rfb_connect(endpoint)
    if os.path.exists(CTL):
        os.unlink(CTL)
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(CTL)
    os.chmod(CTL, 0o600)
    srv.listen(4)
    s.setblocking(False)
    print("vncptr ready", flush=True)
    while True:
        c, _ = srv.accept()
        data = c.recv(256).decode().split()
        try:
            if s.recv(1 << 20) == b"":  # drain server messages; EOF = relay gone
                c.sendall(b"err\n")
                c.close()
                raise SystemExit("RFB connection closed")
        except BlockingIOError:
            pass
        x, y, mask = int(data[0]), int(data[1]), int(data[2])
        try:
            s.sendall(struct.pack(">BBHH", 5, mask, x, y))
        except OSError:
            c.sendall(b"err\n")
            c.close()
            raise SystemExit("RFB send failed")
        c.sendall(b"ok\n")
        c.close()


def send(x, y, mask):
    c = socket.socket(socket.AF_UNIX)
    c.connect(CTL)
    c.sendall(f"{x} {y} {mask}".encode())
    reply = c.recv(8)
    c.close()
    if not reply.startswith(b"ok"):
        raise SystemExit("pointer event not delivered")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "serve":
        ep = sys.argv[2]
        serve(int(ep) if ep.isdigit() else ep)
    else:
        x, y = int(sys.argv[2]), int(sys.argv[3])
        send(x, y, 0)
        if cmd == "click":
            time.sleep(0.08)
            send(x, y, 1)
            time.sleep(0.08)
            send(x, y, 0)
