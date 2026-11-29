#!/usr/bin/env bash
# c7 images: create minimal + host, extend, list/inspect/rm.
# As root (with unshare + python3 on the host), also assemble rootfses the way
# isolation will (overlay of `lower` + read-only `binds`) in a private mount
# namespace and run commands inside them.
set -euo pipefail
D="$(mktemp -d /tmp/pelican-c7-e2e.XXXXXX)"
RL="" created_user=0
# Unique per run: parallel e2e runs must not share (or delete) a temp user.
TU="ptc7$$"; TU="${TU:0:31}"
cleanup() {
  rm -rf "$D"
  if [[ -n "$RL" ]]; then rm -rf "$RL"; fi
  # Remove the temp user only if this run created it (never a pre-existing one).
  if [[ $created_user == 1 ]]; then userdel "$TU" 2>/dev/null || true; fi
}
trap cleanup EXIT
img() { "$PELICAN" image "$@" --data-dir "$D/data"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

# --- minimal
if file_out="$(od -An -c -N4 /usr/bin/busybox 2>/dev/null)" && [[ "$file_out" == *E*L*F* ]]; then have_bb=1; else have_bb=0; fi
if [[ $have_bb == 1 ]]; then
  img create minimal | grep -q "created minimal" || fail "create minimal"
  L="$D/data/images/minimal/layer"
  size=$(du -s --block-size=1 "$L" | cut -f1)  # real disk use
  (( size < 5 * 1024 * 1024 )) || fail "minimal is $size bytes (want < 5 MiB)"
  [[ "$(readlink "$L/bin/sh")" == busybox ]] || fail "bin/sh not a busybox applet link"
  [[ -f "$D/data/images/minimal/manifest.json" ]] || fail "no manifest"
  [[ ! -w "$L/bin/busybox" || $(id -u) == 0 ]] || fail "busybox writable"
  [[ "$(stat -c %a "$L/bin/busybox")" == 555 ]] || fail "busybox mode not 555"
  if img create minimal 2>/dev/null; then fail "second create should refuse"; fi
  if [[ $(id -u) == 0 ]] && command -v chroot >/dev/null; then
    [[ "$(chroot "$L" /bin/sh -c 'echo ok')" == ok ]] || fail "chroot sh"
  fi
fi

# --- host (zero-copy)
img create host | grep -q "created host" || fail "create host"
img inspect host | grep -q '"kind": "host-bind"' || fail "host kind"
img inspect host | grep -q '"dst": "/usr"' || fail "host binds /usr"
img list | grep -q "^host .*(default)" || fail "host is the default"

# --- extend
mkdir -p "$D/tool/sub"; echo hi > "$D/tool/sub/x.txt"
img extend host --with "dir:$D/tool" --name host-tool | grep -q "created host-tool" || fail "extend dir"
[[ "$(cat "$D/data/images/host-tool/layer$D/tool/sub/x.txt")" == hi ]] || fail "dir copy"
# Symlinks are copied as links, never followed (absolute ones stay inert).
mkdir -p "$D/tool2"; ln -s /etc "$D/tool2/etc-link"
img extend host --with "dir:$D/tool2" --name host-tool2 >/dev/null || fail "extend dir with link"
[[ -L "$D/data/images/host-tool2/layer$D/tool2/etc-link" ]] || fail "link not kept as link"
[[ "$(readlink "$D/data/images/host-tool2/layer$D/tool2/etc-link")" == /etc ]] || fail "link target changed"
img rm host-tool2 >/dev/null || fail "rm host-tool2"
err="$(img extend host --with frobnicate 2>&1 || true)"
[[ "$err" == *"unknown --with"* ]] || fail "bad spec message: $err"
err="$(PATH=/nonexistent img extend host --with node 2>&1 || true)"
[[ "$err" == *"does not download"* ]] || fail "missing runtime message: $err"
err="$(img extend nosuch --with node 2>&1 || true)"
[[ "$err" == *"not found"* ]] || fail "missing base message: $err"

# --- rm guards
# An instance meta.json naming the image blocks rm, even with no daemon.
mkdir -p "$D/data/instances/i1"
echo '{"v":1,"id":"i1","image":"host-tool","state":"dormant"}' > "$D/data/instances/i1/meta.json"
err="$(img rm host-tool 2>&1 || true)"
[[ "$err" == *"in use by 1 instance(s): i1"* ]] || fail "rm should refuse an image in use: $err"
rm -rf "$D/data/instances"
# Stale staging dirs are cleaned when the store lock is taken.
mkdir -p "$D/data/images/.staging-ghost-1/layer"
err="$(img rm host 2>&1 || true)"
[[ "$err" == *"base of: host-tool"* ]] || fail "rm should refuse a base: $err"
img rm host-tool | grep -q "removed host-tool" || fail "rm host-tool"
[[ ! -e "$D/data/images/.staging-ghost-1" ]] || fail "stale staging dir left"
err="$(PELICAN_IMAGE_BUDGET_MB=0 img extend host --with "dir:$D/tool" --name host-b 2>&1)" || fail "budget build"
[[ "$err" == *"warning:"*"budget"* ]] || fail "budget warning: $err"
img rm host-b >/dev/null
err="$(img rm host-tool 2>&1 || true)"
[[ "$err" == *"no image"* ]] || fail "rm missing: $err"
# h2-c7: an image dir others could rewrite is refused; rm still removes it.
img extend host --with "dir:$D/tool" --name host-u >/dev/null || fail "extend host-u"
chmod 0777 "$D/data/images/host-u"
err="$(img inspect host-u 2>&1 || true)"
[[ "$err" == *"UntrustedImage"* ]] || fail "untrusted image not refused: $err"
img rm host-u | grep -q "removed host-u" || fail "rm untrusted image"
# h2-c7: nothing is created under a replaceable (0777, non-sticky) ancestor.
mkdir -p "$D/open"; chmod 0777 "$D/open"
if "$PELICAN" image create host --data-dir "$D/open/data" >/dev/null 2>&1; then fail "store under an untrusted ancestor accepted"; fi
[[ ! -e "$D/open/data" ]] || fail "store created under an untrusted ancestor"

# --- real rootfs assembly (root only)
# The interpreter the builder would bind: first python3, then python, in PATH
# (the same PATH `img` passes to the builder). Never a hardcoded path.
py="$(command -v python3 || command -v python || true)"
if [[ $(id -u) == 0 ]] && command -v unshare >/dev/null && [[ -n "$py" ]]; then
  # Assemble like isolation must (images.openLayers contract): bind sources
  # opened O_PATH with no symlink, destinations resolved under the merged
  # root with openat2 RESOLVE_IN_ROOT, and every mount done through the fds
  # (/proc/self/fd/N), never through a host path joined with the dst.
  cat > "$D/assemble.py" <<'PY'
import ctypes, json, os, stat, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 1, 2, 4, 32, 4096, 16384, 1 << 18
RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_IN_ROOT = 0x02, 0x04, 0x10
class How(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]
def die(msg):
    print("assemble: " + msg, file=sys.stderr); sys.exit(1)
def mount(src, dst, fstype, flags, data=None):
    enc = lambda s: s.encode() if s is not None else None
    if libc.mount(enc(src), enc(dst), enc(fstype), ctypes.c_ulong(flags), enc(data)) != 0:
        die(f"mount {src} -> {dst}: {os.strerror(ctypes.get_errno())}")
def openat2(dirfd, path, flags, resolve):
    how = How(flags | os.O_CLOEXEC, 0, resolve)
    fd = libc.syscall(437, ctypes.c_int(dirfd), path.encode(), ctypes.byref(how), ctypes.c_size_t(ctypes.sizeof(how)))
    if fd < 0:
        die(f"openat2 {path}: {os.strerror(ctypes.get_errno())}")
    return fd
v = json.load(open(sys.argv[1])); rt = sys.argv[2]; cmd = sys.argv[3:]
mount(None, "/", None, MS_REC | MS_PRIVATE)
for d in ("up", "work", "root"):
    os.makedirs(f"{rt}/{d}", exist_ok=True)
class MountAttr(ctypes.Structure):
    _fields_ = [("attr_set", ctypes.c_uint64), ("attr_clr", ctypes.c_uint64), ("propagation", ctypes.c_uint64), ("userns_fd", ctypes.c_uint64)]
OPEN_TREE_CLONE, AT_EMPTY_PATH = 1, 0x1000
MOVE_MOUNT_F_EMPTY_PATH, MOVE_MOUNT_T_EMPTY_PATH = 0x4, 0x40
MOUNT_ATTR_RDONLY, MOUNT_ATTR_NOSUID, MOUNT_ATTR_NODEV = 1, 2, 4
def bind_ro(src_fd, dst_fd, what):
    # images.openLayers contract: clone the source, set ro/nosuid/nodev on
    # the detached tree, move it onto the ONE dst fd. dst is never reopened.
    tree = libc.syscall(428, ctypes.c_int(src_fd), b"", ctypes.c_uint(OPEN_TREE_CLONE | os.O_CLOEXEC | AT_EMPTY_PATH))
    if tree < 0: die(f"open_tree {what}: {os.strerror(ctypes.get_errno())}")
    attr = MountAttr(MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV, 0, 0, 0)
    if libc.syscall(442, ctypes.c_int(tree), b"", ctypes.c_uint(AT_EMPTY_PATH), ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr))) != 0:
        die(f"mount_setattr {what}: {os.strerror(ctypes.get_errno())}")
    if libc.syscall(429, ctypes.c_int(tree), b"", ctypes.c_int(dst_fd), b"", ctypes.c_uint(MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH)) != 0:
        die(f"move_mount {what}: {os.strerror(ctypes.get_errno())}")
    os.close(tree)
# Lower layers as pinned no-symlink dir fds (openLayers hands isolation
# these fds); overlay and the single-layer bind use only /proc/self/fd/N.
lower = [openat2(-100, p, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS) for p in v["lower"]]
rootfd = os.open(f"{rt}/root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
if len(lower) == 1:
    bind_ro(lower[0], rootfd, "layer")
else:
    mount("overlay", f"{rt}/root", "overlay", 0, "lowerdir=" + ":".join(f"/proc/self/fd/{fd}" for fd in reversed(lower)) + f",upperdir={rt}/up,workdir={rt}/work")
os.close(rootfd)
for fd in lower: os.close(fd)
root = os.open(f"{rt}/root", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
for b in v["binds"]:
    src = openat2(-100, b["src"], os.O_PATH | os.O_NOFOLLOW, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)
    mode = os.fstat(src).st_mode
    if (stat.S_ISREG(mode) if b.get("file") else stat.S_ISDIR(mode)) is False:
        die(f"bind source {b['src']} has the wrong type")
    rel = b["dst"].lstrip("/")
    dst = openat2(root, rel, os.O_PATH, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)
    bind_ro(src, dst, b["src"])
    # The flags landed on the mount now at dst (checked via the new mount).
    chk = openat2(root, rel, os.O_PATH, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)
    if not os.statvfs(f"/proc/self/fd/{chk}").f_flag & os.ST_RDONLY: die(f"bind {b['dst']} is not read-only")
    os.close(chk); os.close(dst); os.close(src)
os.chroot(f"{rt}/root"); os.chdir("/")
os.execvp(cmd[0], cmd)
PY
  run_in() { # image, command...  (RT overrides the instance dir)
    local name="$1"; shift
    img inspect "$name" > "$D/$name.json"
    unshare --mount "$py" -I "$D/assemble.py" "$D/$name.json" "${RT:-$D/rt-$name}" "$@"
  }
  out="$(run_in host /bin/sh -c 'id -un; test -w /usr && echo rw || echo ro')"
  [[ "$out" == $'root\nro' ]] || fail "host rootfs: $out"
  # python is installed, so extend must work (a failure fails the test).
  img extend host --with python --name host-py >/dev/null || fail "extend host --with python"
  [[ "$(run_in host-py "$py" -c 'print(6*7)')" == 42 ]] || fail "python in host-py"
  if [[ $have_bb == 1 ]]; then
    img extend minimal --with python --name mini-py >/dev/null || fail "extend minimal --with python"
    [[ "$(run_in mini-py "$py" -c 'import json; print(json.dumps(1))')" == 1 ]] || fail "python in mini-py ($py)"
    [[ "$(run_in mini-py /bin/sh -c 'echo ok')" == ok ]] || fail "busybox in mini-py"
    # An instance-writable upper turns a bind destination into a symlink to
    # a host dir. The mount must land inside the rootfs, not on the host.
    img inspect mini-py > "$D/mini-py.json"
    dst="$("$py" -I -c 'import json,sys; print([b["dst"] for b in json.load(open(sys.argv[1]))["binds"] if not b.get("file")][0])' "$D/mini-py.json")"
    mkdir -p "$D/victim" "$D/rt-evil/up$(dirname "$dst")" "$D/rt-evil/up$D/victim"
    touch "$D/victim/marker"
    ln -s "$D/victim" "$D/rt-evil/up$dst"
    out="$(RT="$D/rt-evil" run_in mini-py /bin/sh -c "ls '$D/victim' | head -n 3 | wc -l; test -e '$D/victim/marker' && echo host-reached || echo in-root")" \
      || fail "assembly with a symlinked bind dst failed: $out"
    [[ "$out" == *in-root* && "$out" != *host-reached* ]] || fail "bind dst symlink reached the host: $out"
    [[ "$(ls "$D/victim")" == marker ]] || fail "host victim dir changed"
  fi
  if command -v node >/dev/null && [[ $have_bb == 1 ]]; then
    node_bin="$(command -v node)"
    img extend minimal --with node --name mini-node >/dev/null || fail "extend minimal --with node"
    [[ "$(run_in mini-node "$node_bin" -e 'console.log(1+1)')" == 2 ]] || fail "node in mini-node"
  fi
fi
# --- rootless: the same store operations as an unprivileged user
if [[ $(id -u) == 0 ]] && command -v useradd >/dev/null && command -v runuser >/dev/null; then
  if ! id "$TU" >/dev/null 2>&1; then
    useradd --no-create-home --shell /usr/sbin/nologin "$TU" && created_user=1
  fi
  if [[ $created_user == 1 ]]; then
    RL="$(mktemp -d /tmp/pelican-c7-rl.XXXXXX)"
    cp "$PELICAN" "$RL/pelican"; mkdir -p "$RL/tool"; echo hi > "$RL/tool/x"
    chmod 755 "$RL" "$RL/pelican"; chmod -R a+rX "$RL/tool"; mkdir "$RL/data"; chown "$TU" "$RL/data"
    # A read-only dir in the copy: rootless rm must still delete it.
    mkdir "$RL/tool/ro"; echo r > "$RL/tool/ro/f"; chmod 555 "$RL/tool/ro"
    rl() { runuser -u "$TU" -- env -i PATH=/usr/bin:/bin HOME="$RL/data" "$RL/pelican" image "$@" --data-dir "$RL/data"; }
    if [[ $have_bb == 1 ]]; then rl create minimal | grep -q "created minimal" || fail "rootless create minimal"; fi
    rl create host | grep -q "created host" || fail "rootless create host"
    rl extend host --with "dir:$RL/tool" --name host-tool | grep -q "created host-tool" || fail "rootless extend"
    # An owner-unreadable dir in the layer (mode 000, still the temp user's): rm must
    # restore owner perms through the pinned inode before listing it.
    chmod 000 "$RL/data/images/host-tool/layer$RL/tool/ro"
    # A world-writable ancestor of the store is refused (anyone could swap it).
    chmod 777 "$RL"
    err="$(rl list 2>&1 || true)"
    chmod 755 "$RL"
    [[ "$err" == *"UntrustedStore"* ]] || fail "writable store ancestor accepted: $err"
    rl extend host --with host:env --name host-env >/dev/null || fail "rootless host:env"
    rl list | grep -q "^host-tool " || fail "rootless list"
    rl rm host-tool | grep -q removed || fail "rootless rm"
    rl rm host-env | grep -q removed || fail "rootless rm env"
    left="$(ls -A "$RL/data/images" | grep -vxE "\.lock|host|minimal" || true)"
    [[ -z "$left" ]] || fail "rootless rm left: $left"
    # A stale staging dir the user cannot delete: reported, not swallowed.
    mkdir -p "$RL/data/images/.staging-stuck/d"; touch "$RL/data/images/.staging-stuck/d/f"
    err="$(rl rm host 2>&1 || true)"
    [[ "$err" == *"warning: cannot remove stale staging"*".staging-stuck"* ]] || fail "stale cleanup error not reported: $err"
    # A .lock that is not ours, 0600, single-linked is refused.
    chmod 644 "$RL/data/images/.lock"
    err="$(rl list 2>&1 && rl create host --name h2 2>&1 || true)"
    [[ "$err" == *"UntrustedLock"* ]] || fail "loose .lock accepted: $err"
  fi
fi
echo "c7 images ok"
