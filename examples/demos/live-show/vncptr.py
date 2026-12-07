#!/usr/bin/env python3
"""Minimal RFB pointer client: gives the headless sway seat a real (virtual)
pointer via wayvnc, so clicks reach Firefox (swaymsg cursor press alone does
not: the seat has no pointer capability without an input device).

  vncptr.py serve PORT      keep a VNC session open; read "x y mask" lines on a unix socket
  vncptr.py click X Y       send a click through the running server
  vncptr.py move X Y
"""
import os, socket, struct, sys, time

CTL = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".run", "vncptr.sock")


def rfb_connect(port):
    s = socket.create_connection(("127.0.0.1", port))
    ver = s.recv(12)
    if not ver.startswith(b"RFB"):
        raise SystemExit(f"not RFB: {ver!r}")
    s.sendall(b"RFB 003.008\n")
    n = s.recv(1)[0]
    types = s.recv(n)
    if 1 not in types:
        raise SystemExit(f"no None auth: {list(types)}")
    s.sendall(b"\x01")
    res = struct.unpack(">I", s.recv(4))[0]
    if res:
        raise SystemExit("auth failed")
    s.sendall(b"\x01")  # shared
    hdr = s.recv(24)
    nl = struct.unpack(">I", hdr[20:24])[0]
    s.recv(nl)
    return s


def serve(port):
    s = rfb_connect(port)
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
            s.recv(1 << 20)  # drain server messages
        except BlockingIOError:
            pass
        x, y, mask = int(data[0]), int(data[1]), int(data[2])
        s.sendall(struct.pack(">BBHH", 5, mask, x, y))
        c.sendall(b"ok\n")
        c.close()


def send(x, y, mask):
    c = socket.socket(socket.AF_UNIX)
    c.connect(CTL)
    c.sendall(f"{x} {y} {mask}".encode())
    c.recv(8)
    c.close()


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "serve":
        serve(int(sys.argv[2]))
    else:
        x, y = int(sys.argv[2]), int(sys.argv[3])
        send(x, y, 0)
        if cmd == "click":
            time.sleep(0.08)
            send(x, y, 1)
            time.sleep(0.08)
            send(x, y, 0)
