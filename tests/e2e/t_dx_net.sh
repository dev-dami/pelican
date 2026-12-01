#!/usr/bin/env bash
# dx-net (ADR 0002 §6): named networks, forward endpoints, project networks,
# authenticated port forwarding, isolated unix sockets, deny mode.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_net.sh   (root; full rung)
#
# Host helper (python3, test cgroup pelican-test-dx-net-h<pid>):
#   127.0.0.2:5432  "PGOK" banner (a stand-in database on host loopback)
# Instances (image host: python3 inside):
#   d1  network db      forward = ["127.0.0.2:5432"], outbound none
#   p1, p2 (root)       network proj, project = true, expose = [8000]
#   o1  (other owner)   network proj: must not reach p1/p2
#   u1  network unix    unix_sockets = true, image minimal (sealed; uprobe helper)
#   u2  network unix    image host: refused (binds live host dirs)
#   a1  network db      no program: a namespace anchor per exec (idles out)
#   c1  network closed  mode = "deny"
set -uo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_dx_net: no binary at $PELICAN" >&2; exit 2; }
if [[ $(id -u) -ne 0 ]]; then echo "1..0 # skip: needs root (full rung, a second owner)"; exit 0; fi
command -v python3 >/dev/null || { echo "1..0 # skip: no python3"; exit 0; }
command -v setpriv >/dev/null || { echo "1..0 # skip: no setpriv"; exit 0; }

work="$(mktemp -d /tmp/pelican-dxnet-XXXX)"
chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
chmod 755 "$PELICAN_RUN_DIR"
mark="dxnetmark-$$-$RANDOM"
cg="/sys/fs/cgroup/pelican-test-dx-net-$$" cg_ours=0
[[ -e "$cg" ]] || cg_ours=1
hcg="/sys/fs/cgroup/pelican-test-dx-net-h$$" hcg_ours=0
sb="ptdxnet$$"; sb="${sb:0:31}" sb_created=0
og="ptdxng$$" og_created=0
ou="ptdxno$$" ou_created=0
daemon_pid=""
logf="$work/daemon-dx-net.log"

kill_cgroup_tree() {
  local d
  [[ -d "$1" ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null || true; done < <(find "$1" -depth -type d 2>/dev/null)
  sleep 0.2
  while IFS= read -r d; do
    for _ in $(seq 20); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done
    rmdir "$d" 2>/dev/null || true
  done < <(find "$1" -depth -type d 2>/dev/null)
}
stop_daemon() {
  if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null
  fi
  daemon_pid=""
}
cleanup() {
  stop_daemon
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  [[ $hcg_ours -eq 1 ]] && kill_cgroup_tree "$hcg"
  pkill -KILL -f "$mark" 2>/dev/null || true
  local m
  while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  for u in "$sb:$sb_created" "$ou:$ou_created"; do
    if [[ ${u#*:} -eq 1 ]]; then pkill -KILL -u "${u%%:*}" 2>/dev/null || true; sleep 0.1; userdel "${u%%:*}" 2>/dev/null || echo "t_dx_net: could not delete user ${u%%:*}" >&2; fi
  done
  [[ $og_created -eq 1 ]] && { groupdel "$og" 2>/dev/null || echo "t_dx_net: could not delete group $og" >&2; }
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 60 "$PELICAN" "$@"; }

for u in "$sb" "$ou"; do if id -u "$u" >/dev/null 2>&1; then echo "Bail out! user $u exists"; exit 1; fi; done
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd"; exit 1; }
sb_created=1
groupadd --system "$og" && og_created=1 || { echo "Bail out! groupadd"; exit 1; }
useradd --system --no-create-home --shell /usr/sbin/nologin -g "$og" "$ou" && ou_created=1 || { echo "Bail out! useradd $ou"; exit 1; }
ohome="$(mktemp -d "$work/ohome-XXXX")"; chown "$ou:" "$ohome"
cp "$PELICAN" "$work/pelican-other"; chmod 755 "$work/pelican-other"
OP() { timeout 60 setpriv --reuid "$ou" --regid "$og" --clear-groups env -i PATH=/usr/bin:/bin HOME="$ohome" PELICAN_RUN_DIR="$PELICAN_RUN_DIR" "$work/pelican-other" "$@"; }

# --- host helper ---------------------------------------------------------------
mkdir "$hcg" && hcg_ours=1
cat >"$work/db.py" <<'EOF'
import socket, sys, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.2", 5432)); s.listen(16)
open(sys.argv[1], "w").write("up\n")
def serve():
    while True:
        c, _ = s.accept()
        try: c.sendall(b"PGOK\n")
        except OSError: pass
        c.close()
threading.Thread(target=serve, daemon=True).start()
time.sleep(900)
EOF
(echo "$BASHPID" >"$hcg/cgroup.procs"; exec python3 "$work/db.py" "$work/db.up" "$mark") >/dev/null 2>&1 &
disown
for _ in $(seq 50); do [[ -s "$work/db.up" ]] && break; sleep 0.1; done
[[ -s "$work/db.up" ]] || { echo "Bail out! db helper did not start (127.0.0.2:5432 busy?)"; exit 1; }

# --- daemon --------------------------------------------------------------------
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[security]
sandbox_user = "$sb"
socket_group = "$og"
network = "deny"

[networks.db]
outbound = "none"
forward = ["127.0.0.2:5432"]

[networks.proj]
outbound = "none"
project = true
expose = [8000]

[networks.unix]
outbound = "none"
unix_sockets = true

[networks.closed]
mode = "deny"

[networks.noports]
outbound = "public"
ports = []

[networks.mine]
outbound = "none"
owners = [0]

[profiles.minep]
network = "mine"

[network]
max_relay_handshakes = 8
EOF
(umask 0027; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >>"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0
for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
[[ $up -eq 1 ]] && ok "daemon up with [networks.*]" || { notok "daemon up"; diag "$(tail -n 20 "$logf")"; exit 1; }
if ! P status 2>&1 | grep -q 'full'; then echo "1..0 # skip: rung is not full here"; exit 0; fi
if ! P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx host; then
  P image create host >/dev/null 2>&1 || { notok "image create host"; exit 1; }
fi
P status --json 2>/dev/null | grep -q '"ports"' && ok "hello/status advertise feature ports" || notok "feature ports not advertised"

out="$(P spawn bad --image host --network nope -- sleep 1 2>&1)"
[[ $? -ne 0 && "$out" == *"unknown network 'nope'"* ]] && ok "spawn --network nope refused clearly" || notok "unknown network: $out"

out="$(OP spawn bad --image host --network mine -- sleep 1 2>&1)"
[[ $? -ne 0 && "$out" == *"owners"* ]] && ok "owners = [0]: another uid may not select network mine" || notok "owners: $out"

idle="while :; do sleep 1; done; : $mark"
srv="import socket,os
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('127.0.0.1',8000)); s.listen(8)
while True:
    c,_=s.accept(); c.sendall(b'FROM-'+os.environ.get('WHO','?').encode()+b'\n'); c.close()
# $mark"
P spawn d1 --image host --network db -- /bin/sh -c "$idle" >/dev/null 2>&1 && ok "spawn d1 (network db)" || { notok "spawn d1"; diag "$(tail -n 5 "$logf")"; }
P spawn p1 --image host --network proj -- /bin/sh -c "$idle" >/dev/null 2>&1 && ok "spawn p1 (network proj)" || notok "spawn p1"
P spawn p2 --image host --network proj -- /usr/bin/env WHO=p2 python3 -c "$srv" >/dev/null 2>&1 && ok "spawn p2 (network proj, serves :8000)" || notok "spawn p2"
# unix_sockets needs a sealed image: minimal (busybox) plus a static probe.
P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx minimal || P image create minimal >/dev/null 2>&1 || notok "image create minimal"
(cd "$work" && cp "$repo/tests/e2e/dx_net_uprobe.zig" uprobe.zig && zig build-exe -j1 -target x86_64-linux-musl -OReleaseSmall uprobe.zig >uprobe.log 2>&1) || { notok "uprobe helper build: $(tail -n 3 "$work/uprobe.log")"; }
out="$(P spawn u1 --image minimal --network unix -- /bin/sh -c "$idle" 2>&1)" && ok "spawn u1 (network unix, sealed image minimal)" || { notok "spawn u1: $out"; diag "$(tail -n 5 "$logf")"; }
out="$(P spawn u2 --image host --network unix -- /bin/sh -c "$idle" 2>&1)"
[[ $? -ne 0 && "$out" == *"sealed images"* && "$out" == *"bind source /"* ]] && ok "unix_sockets on the host image (live host binds) is refused, naming the path" || notok "u2 on host image: $out"
P spawn c1 --image host --network closed -- /bin/sh -c "$idle" >/dev/null 2>&1 && ok "spawn c1 (network closed = deny)" || notok "spawn c1"
P spawn n1 --image host --network noports -- /bin/sh -c "$idle" >/dev/null 2>&1 && ok "spawn n1 (network noports: ports = [])" || notok "spawn n1"
P spawn m1 --image host --network mine -- /bin/sh -c "$idle" >/dev/null 2>&1 && ok "spawn m1 (network mine, owner root on its owners list)" || notok "spawn m1"
P spawn z1 --image host --network default -- /bin/sh -c "$idle" >/dev/null 2>&1 && ok "spawn z1 --network default (no [networks.default] table needed)" || notok "spawn --network default"
P spawn a1 --image host --network db >/dev/null 2>&1 && ok "spawn a1 (network db, no program: anchor per exec)" || notok "spawn a1"
# The profile's network is owner-restricted: checked on the network resolved.
out="$(OP spawn q1 --image host --profile minep -- sleep 1 2>&1)"
[[ $? -ne 0 && "$out" == *"owners"* ]] && ok "profile network with owners: another uid is refused" || notok "profile network owners: $out"
out="$(OP spawn q2 --image host --profile minep --network default -- /bin/sh -c "$idle" 2>&1)" && ok "explicit --network default overrides the profile's network" || notok "q2: $out"
[[ "$(cat "$PELICAN_DATA_DIR/instances/q2/network" 2>/dev/null)" == default ]] && ok "explicit default is recorded as 'default' (never falls back to the profile's)" || notok "q2 record: $(cat "$PELICAN_DATA_DIR/instances/q2/network" 2>&1)"
out="$(OP spawn o1 --image host --network proj -- /usr/bin/env WHO=o1 python3 -c "$srv" 2>&1)" && ok "other owner spawns o1 on network proj" || { notok "spawn o1"; diag "$out"; }
sleep 1

pyc='import socket,sys
try:
    s=socket.create_connection((sys.argv[1],int(sys.argv[2])),3); print(s.recv(64).decode().strip() or "empty")
except Exception as e: print("fail:"+type(e).__name__)'

# 1. forward: 127.0.0.2:5432 relayed into d1 at 127.78.0.1:5432
r="$(P exec d1 -- python3 -c "$pyc" 127.78.0.1 5432 2>&1)"
[[ "$r" == PGOK ]] && ok "forward: d1 reaches the host database at 127.78.0.1:5432 (relayed)" || notok "forward: $r"
r="$(P exec d1 -- python3 -c "$pyc" 127.0.0.2 5432 2>&1)"
[[ "$r" == fail:* ]] && ok "forward: the host address itself is not routable from d1 ($r)" || notok "d1 reached host directly: $r"

# 2. project: p1 -> p2 by name
r="$(P exec p1 -- python3 -c "$pyc" p2 8000 2>&1)"
[[ "$r" == FROM-p2 ]] && ok "project: p1 reaches p2:8000 by name" || { notok "project by name: $r"; diag "$(P exec p1 -- cat /etc/hosts 2>&1)"; }
r="$(P exec p1 -- python3 -c "$pyc" p2.proj.pelican 8000 2>&1)"
[[ "$r" == FROM-p2 ]] && ok "project: p2.proj.pelican resolves too" || notok "fqdn: $r"
P exec p1 -- grep -q o1 /etc/hosts 2>/dev/null && notok "o1 (other owner) is in p1's hosts file" || ok "o1 (other owner) is not in p1's hosts file"

# 3. the other owner's o1 cannot reach p1/p2
r="$(OP exec o1 -- python3 -c "$pyc" p2 8000 2>&1)"
[[ "$r" == fail:* ]] && ok "isolation: o1 cannot resolve or reach p2 ($r)" || notok "o1 -> p2: $r"
ok_all=1
for ix in 1 2 3 4; do
  r="$(OP exec o1 -- python3 -c "$pyc" 127.77.0.$ix 8000 2>&1)"
  [[ "$r" == fail:* || "$r" == FROM-o1 ]] || { ok_all=0; diag "127.77.0.$ix: $r"; }
done
[[ $ok_all -eq 1 ]] && ok "isolation: no project address in o1 leads to p1/p2" || notok "o1 reached a root instance"

# 4. authenticated port forward (token)
pf="$(P port p2 8000 2>&1)"
addr="$(awk '/->/{print $3; exit}' <<<"$pf")" tok="$(awk '/^token:/{print $2}' <<<"$pf")"
[[ -n "$addr" && ${#tok} -eq 64 ]] && ok "port p2 8000: listener $addr with a 256-bit token" || { notok "port forward: $pf"; }
tcli='import socket,sys
h,p=sys.argv[1].rsplit(":",1); s=socket.create_connection((h,int(p)),3); s.sendall((sys.argv[2]+"\n").encode())
d=b""
while True:
    x=s.recv(64)
    if not x: break
    d+=x
print(d.decode().strip() or "empty")'
r="$(python3 -c "$tcli" "$addr" "$tok" 2>&1)"
[[ "$r" == FROM-p2 ]] && ok "token forward: right token relays to p2:8000" || notok "right token: $r"
r="$(python3 -c "$tcli" "$addr" "$(printf '0%.0s' $(seq 64))" 2>&1)"
[[ "$r" == *"wrong token"* ]] && ok "token forward: wrong token refused" || notok "wrong token: $r"

# 5. private port: refused for another owner (request and connection)
out="$(OP port p2 8000 --private 2>&1)"
[[ $? -ne 0 && "$out" == *"not yours"* ]] && ok "private: another owner may not open a forward to p2" || notok "other owner port: $out"
pp="$(P port p1 8000 --private 2>&1)"
paddr="$(awk '/->/{print $3; exit}' <<<"$pp")"
pcli='import socket,sys
h,p=sys.argv[1].rsplit(":",1); s=socket.create_connection((h,int(p)),3); s.sendall(b"x"); print(s.recv(128).decode().strip() or "empty")'
r="$(setpriv --reuid "$ou" --regid "$og" --clear-groups python3 -c "$pcli" "$paddr" 2>&1)"
[[ "$r" == *"private to its owner"* ]] && ok "private: a connection from another uid is refused" || notok "private other uid: $r"
P port close p2 8000 >/dev/null 2>&1
pp2="$(P port p2 8000 --private 2>&1)"
r="$(python3 -c "$pcli" "$(awk '/->/{print $3; exit}' <<<"$pp2")" 2>&1)"
[[ "$r" == FROM-p2 ]] && ok "private: the owner's own connection is relayed" || notok "private owner: $r ($pp2)"
P port list 2>&1 | grep -q 'p1:8000' && ok "port list shows the forwards" || notok "port list"
OP port list 2>&1 | grep -q 'p1:8000' && notok "other owner sees root's forwards" || ok "port list hides other owners' forwards"
P port close p2 8000 >/dev/null 2>&1 && ! P port list 2>&1 | grep -q 'p2:8000' && ok "port close removes it" || notok "port close"

# 6. unix sockets: allowed in u1 (full rung, sealed image), denied in d1
uws="$PELICAN_DATA_DIR/instances/u1/workspace"
cp "$work/uprobe" "$uws/uprobe.tmp" 2>/dev/null && chmod 755 "$uws/uprobe.tmp" && mv "$uws/uprobe.tmp" "$uws/uprobe"
r="$(P exec u1 -- /workspace/uprobe 2>&1)"
[[ "$r" == UNIXOK ]] && ok "unix_sockets: server and client inside u1 (full rung, sealed image)" || notok "unix in u1: $r"
# A socket planted in the image store after the build stays outside (the
# layer's tmp is under the launch's own tmpfs; other dirs are not writable).
late="$PELICAN_DATA_DIR/images/minimal/layer/tmp/late.sock"
if [[ -d "${late%/*}" ]]; then
  python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); time.sleep(5)' "$late" "$mark" 2>/dev/null &
  lpid=$!
  sleep 0.3
  r="$(P exec u1 -- /workspace/uprobe /tmp/late.sock 2>&1)"
  [[ "$r" == fail:* ]] && ok "a socket planted in the layer's tmp after the build is not reachable inside ($r)" || notok "late socket: $r"
  kill "$lpid" 2>/dev/null; wait "$lpid" 2>/dev/null; rm -f "$late"
fi
ucode='import socket,os,threading
p="/tmp/u.sock"
try: os.unlink(p)
except OSError: pass
s=socket.socket(socket.AF_UNIX); s.bind(p); s.listen(1)
def srv():
    c,_=s.accept(); c.sendall(b"UNIXOK"); c.close()
threading.Thread(target=srv).start()
c=socket.socket(socket.AF_UNIX); c.connect(p); print(c.recv(16).decode())'
r="$(P exec d1 -- python3 -c 'import socket
try: socket.socket(socket.AF_UNIX); print("allowed")
except OSError as e: print("denied")' 2>&1)"
[[ "$r" == denied ]] && ok "unix sockets stay denied where the network does not ask for them" || notok "unix in d1: $r"

# 6b. anchor: a1 has no program; a named process starts its namespace
# anchor (execs join it), which idles out once nothing runs. The forward
# must follow into the NEW anchor's netns.
out="$(P proc start a1 hold1 -- sleep 3 2>&1)" || { notok "proc start a1 hold1: $out"; diag "$(tail -n 5 "$logf")"; }
r="$(P exec a1 -- python3 -c "$pyc" 127.78.0.1 5432 2>&1)"
[[ "$r" == PGOK ]] && ok "anchor 1: a1 reaches the forward" || notok "anchor 1 forward: $r"
for _ in $(seq 80); do grep -q "instance a1: namespace anchor stopped" "$logf" && break; sleep 0.1; done
grep -q "instance a1: namespace anchor stopped" "$logf" && ok "a1's anchor idled out" || notok "a1 anchor did not stop"
out="$(P proc start a1 hold2 -- sleep 3 2>&1)" || { notok "proc start a1 hold2: $out"; diag "$(tail -n 5 "$logf")"; }
r="$(P exec a1 -- python3 -c "$pyc" 127.78.0.1 5432 2>&1)"
[[ "$r" == PGOK ]] && ok "anchor 2: the forward works in the new anchor's netns" || { notok "anchor 2 forward: $r"; diag "$(grep 'a1' "$logf" | tail -n 6)"; }
[[ "$(grep -c 'instance a1: namespace anchor started' "$logf")" -ge 2 ]] && ok "a second anchor was started" || notok "anchor count: $(grep -c 'instance a1: namespace anchor started' "$logf")"

# 6c. a sealed-image instance with unix_sockets = true starts a namespace
# anchor: the only host bind it adds is the daemon's own executable (one
# regular file), exempt from the bind-source refusal; the unix probe works.
out="$(P spawn s1 --image minimal --network unix 2>&1)" && ok "spawn s1 (no program; network unix, sealed image minimal)" || { notok "spawn s1: $out"; diag "$(tail -n 5 "$logf")"; }
sws="$PELICAN_DATA_DIR/instances/s1/workspace"
cp "$work/uprobe" "$sws/uprobe.tmp" 2>/dev/null && chmod 755 "$sws/uprobe.tmp" && mv "$sws/uprobe.tmp" "$sws/uprobe"
out="$(P proc start s1 sh1 -- /bin/sh -c 'sleep 8' 2>&1)" && ok "proc start on a sealed unix_sockets instance (anchor binds the daemon exe)" || { notok "proc start s1: $out"; diag "$(tail -n 8 "$logf")"; }
r="$(P exec s1 -- /workspace/uprobe 2>&1)"
[[ "$r" == UNIXOK ]] && ok "unix_sockets still works in the anchored instance s1" || notok "unix in s1: $r"

# 7. deny mode: no egress at all
r="$(P exec c1 -- python3 -c "$pyc" 127.0.0.2 5432 2>&1) $(P exec c1 -- python3 -c "$pyc" 127.0.0.1 3128 2>&1) $(P exec c1 -- /bin/sh -c 'echo ${HTTPS_PROXY:-none}' 2>&1)"
[[ "$r" =~ ^fail:[A-Za-z]+\ fail:[A-Za-z]+\ none$ ]] && ok "deny: no route, no proxy, no proxy env ($r)" || notok "deny mode: $r"

# 7b. ports = []: CONNECT to any port is refused (not "all ports")
ccode='import socket
s=socket.create_connection(("127.0.0.1",3128),3); s.sendall(b"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n"); print(s.recv(200).decode().split("\r\n")[0])'
r="$(P exec n1 -- python3 -c "$ccode" 2>&1)"
[[ "$r" == *403* ]] && ok "ports = []: CONNECT 1.1.1.1:443 refused ($r)" || notok "ports = []: $r"

# 7c. pre-auth pool: silent clients of a token forward never take the quota
P port close p1 8000 >/dev/null 2>&1   # the private forward from step 5
pf3="$(P port p1 8000 2>&1)"
addr3="$(awk '/->/{print $3; exit}' <<<"$pf3")"
hold='import socket,sys,time
h,p=sys.argv[1].rsplit(":",1); ss=[socket.create_connection((h,int(p)),3) for _ in range(2)]
time.sleep(0.5)
s=socket.create_connection((h,int(p)),3); s.settimeout(3)
print(s.recv(128).decode().strip() or "empty")
t=time.time(); ss[0].settimeout(6); d=ss[0].recv(128)
print("closed-after-%.0fs" % (time.time()-t+0.5))'
r="$(python3 -c "$hold" "$addr3" 2>&1 | tr '\n' ' ')"
[[ "$r" == *"too many unauthenticated"*"closed-after-"[1-4]s* ]] && ok "pre-auth pool: 3rd silent client refused, silent ones dropped after the handshake timeout ($r)" || notok "pre-auth: $r"
P port close p1 8000 >/dev/null 2>&1

# 8. relays stop with the instance; resume brings the project link back
P hibernate p2 >/dev/null 2>&1
r="$(P exec p1 -- python3 -c "$pyc" p2 8000 2>&1)"
[[ "$r" == fail:* ]] && ok "p2 hibernated: link gone ($r)" || notok "after hibernate: $r"
P resume p2 >/dev/null 2>&1; sleep 1
r="$(P exec p1 -- python3 -c "$pyc" p2 8000 2>&1)"
[[ "$r" == FROM-p2 ]] && ok "p2 resumed: p1 reaches it by name again" || notok "after resume: $r"

# 9. daemon restart (SIGKILL): re-adopted d1 gets its forward endpoint back
kill -KILL "$daemon_pid" 2>/dev/null; wait "$daemon_pid" 2>/dev/null
(umask 0027; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >>"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0
for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
[[ $up -eq 1 ]] && ok "daemon restarted" || { notok "daemon restart"; diag "$(tail -n 20 "$logf")"; }
sleep 1
# exec needs a fresh launch after re-adopt: probe from d1's net namespace.
d1pid="$(find "$cg/i-d1" -name cgroup.procs -exec cat {} + 2>/dev/null | head -n 1)"
r="$(nsenter -t "$d1pid" -n python3 -c "$pyc" 127.78.0.1 5432 2>&1)"
if grep -q "re-adopted running instance d1" "$logf"; then
  [[ "$r" == PGOK ]] && ok "re-adopted d1: forward relay restored after the restart" || { notok "forward after restart: $r"; diag "$(grep -E 'net:|restart:' "$logf" | tail -n 8)"; }
else
  r2="$(P status d1 2>&1 | head -n 3)"
  ok "# SKIP d1 not re-adopted on this host ($r2)"
fi

for i in d1 p1 p2 u1 c1 n1 m1 z1; do P destroy "$i" >/dev/null 2>&1; done
OP destroy o1 >/dev/null 2>&1
grep -q 'panic' "$logf" && notok "daemon log has a panic" || ok "no panic in the daemon log"
echo "1..$n"
[[ $failed -eq 0 ]]
