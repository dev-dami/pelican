#!/usr/bin/env python3
"""A hostile checkpoint tar for t_p6_store.sh (review r205): a setuid (uid 4242)
file with a security.capability xattr, a manifest that claims
0 bytes, and optionally a device node (char 1:1, /dev/mem).

Usage: hostile_ckpt.py OUT.tar WITH_DEVICE(0|1)
"""
import io
import json
import sys
import tarfile

out, dev = sys.argv[1], sys.argv[2] == "1"
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
    def add(name, data=b"", **kw):
        ti = tarfile.TarInfo(name)
        ti.size = len(data)
        for k, v in kw.items():
            setattr(ti, k, v)
        t.addfile(ti, io.BytesIO(data))

    man = {"pelican_checkpoint": 1, "name": "h1", "instance": "w1", "created_ms": 1,
           "bytes": 0, "entries": 0, "parts": ["workspace"]}
    add("manifest.json", json.dumps(man).encode(), mode=0o600)
    d = tarfile.TarInfo("workspace")
    d.type = tarfile.DIRTYPE
    d.mode = 0o755
    t.addfile(d)
    add("workspace/suid", b"#!/bin/sh\nid\n" + b"x" * 200000, mode=0o4755, uid=4242, gid=4242,
        pax_headers={"SCHILY.xattr.security.capability": "c", "SCHILY.xattr.user.ok": "1"})
    if dev:
        n = tarfile.TarInfo("workspace/mem")
        n.type = tarfile.CHRTYPE
        n.devmajor, n.devminor, n.mode = 1, 1, 0o666
        t.addfile(n)
with open(out, "wb") as f:
    f.write(buf.getvalue())
