#!/usr/bin/env bash
# c7 images: create minimal + host, extend, list/inspect/rm.
# As root (with unshare + python3 on the host), also assemble rootfses the way
# isolation will (overlay of `lower` + read-only `binds`) in a private mount
# namespace and run commands inside them.
set -euo pipefail
D="$(mktemp -d /tmp/pelican-c7-e2e.XXXXXX)"
RL="" created_user=0
cleanup() {
  rm -rf "$D"
  if [[ -n "$RL" ]]; then rm -rf "$RL"; fi
  # Remove the temp user only if this run created it (never a pre-existing one).
  if [[ $created_user == 1 ]]; then userdel ptc7 2>/dev/null || true; fi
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

# --- real rootfs assembly (root only)
if [[ $(id -u) == 0 ]] && command -v unshare >/dev/null && command -v python3 >/dev/null; then
  run_in() { # image, command...
    local name="$1"; shift
    img inspect "$name" > "$D/$name.json"
    python3 -I - "$D/$name.json" "$D/rt-$name" "$@" > "$D/$name.sh" <<'PY'
import json, shlex, sys
v = json.load(open(sys.argv[1])); rt = sys.argv[2]; cmd = sys.argv[3:]
q = shlex.quote
print("set -e; mount --make-rprivate /")
print(f"mkdir -p {q(rt)}/up {q(rt)}/work {q(rt)}/root")
lower = ":".join(reversed(v["lower"]))  # overlay wants top first
if len(v["lower"]) == 1:
    print(f"mount --bind -o ro {q(v['lower'][0])} {q(rt)}/root")
else:
    print(f"mount -t overlay overlay -o lowerdir={q(lower)},upperdir={q(rt)}/up,workdir={q(rt)}/work {q(rt)}/root")
for b in v["binds"]:
    print(f"mount --bind {q(b['src'])} {q(rt)}/root{q(b['dst'])}")
    print(f"mount -o remount,bind,ro {q(rt)}/root{q(b['dst'])}")
print(f"exec chroot {q(rt)}/root " + " ".join(q(c) for c in cmd))
PY
    unshare --mount bash "$D/$name.sh"
  }
  out="$(run_in host /bin/sh -c 'id -un; test -w /usr && echo rw || echo ro')"
  [[ "$out" == $'root\nro' ]] || fail "host rootfs: $out"
  if img extend host --with python --name host-py >/dev/null 2>&1; then
    [[ "$(run_in host-py python3 -c 'print(6*7)')" == 42 ]] || fail "python in host-py"
  fi
  if [[ $have_bb == 1 ]] && img extend minimal --with python --name mini-py >/dev/null 2>&1; then
    [[ "$(run_in mini-py /usr/bin/python3 -c 'import json; print(json.dumps(1))')" == 1 ]] || fail "python in mini-py"
    [[ "$(run_in mini-py /bin/sh -c 'echo ok')" == ok ]] || fail "busybox in mini-py"
  fi
  if [[ $have_bb == 1 ]] && img extend minimal --with node --name mini-node >/dev/null 2>&1; then
    [[ "$(run_in mini-node /usr/bin/node -e 'console.log(1+1)')" == 2 ]] || fail "node in mini-node"
  fi
fi
# --- rootless: the same store operations as an unprivileged user
if [[ $(id -u) == 0 ]] && command -v useradd >/dev/null && command -v runuser >/dev/null; then
  if ! id ptc7 >/dev/null 2>&1; then
    useradd --no-create-home --shell /usr/sbin/nologin ptc7 && created_user=1
  fi
  if id ptc7 >/dev/null 2>&1; then
    RL="$(mktemp -d /tmp/pelican-c7-rl.XXXXXX)"
    cp "$PELICAN" "$RL/pelican"; mkdir -p "$RL/tool"; echo hi > "$RL/tool/x"
    chmod 755 "$RL" "$RL/pelican"; chmod -R a+rX "$RL/tool"; mkdir "$RL/data"; chown ptc7 "$RL/data"
    rl() { runuser -u ptc7 -- env -i PATH=/usr/bin:/bin HOME="$RL/data" "$RL/pelican" image "$@" --data-dir "$RL/data"; }
    if [[ $have_bb == 1 ]]; then rl create minimal | grep -q "created minimal" || fail "rootless create minimal"; fi
    rl create host | grep -q "created host" || fail "rootless create host"
    rl extend host --with "dir:$RL/tool" --name host-tool | grep -q "created host-tool" || fail "rootless extend"
    rl extend host --with host:env --name host-env >/dev/null || fail "rootless host:env"
    rl list | grep -q "^host-tool " || fail "rootless list"
    rl rm host-tool | grep -q removed || fail "rootless rm"
    rl rm host-env | grep -q removed || fail "rootless rm env"
  fi
fi
echo "c7 images ok"
