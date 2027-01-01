#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# f-net: full-rung network = "allow" is isolated: own net namespace, egress
# only through the daemon's proxy (127.0.0.1:3128 inside the instance).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_fnet_egress.sh   (root; full rung)
#
# Host helpers (python3, in test cgroup pelican-test-f-net-h<pid>):
#   127.0.0.1:P1   "HOSTLOOP" banner   (a service on host loopback)
#   HOSTIP:P2      "EXTOK" banner      (a non-loopback host address, allowed
#                                       by an exact egress_allow entry)
#   @pelican-fnet-<pid>                abstract unix socket on the host
# From inside instance n1 (network = "allow", egress_allow = [HOSTIP]):
#   a  direct connect to 127.0.0.1:P1 and HOSTIP:P2 fails (no route)
#   b  CONNECT 127.0.0.1:P1 via the proxy -> 403; metadata IP -> 403;
#      a host not in egress_allow -> 403
#   c  CONNECT HOSTIP:P2 via the proxy -> 200 and the EXTOK banner
#   d  the abstract unix socket is unreachable
#   e  proxy env (HTTPS_PROXY ...) is set; the daemon's fds and threads go
#      back to baseline after destroy (no leak)
# Then network = "host": spawn warns, status warns, 127.0.0.1:P1 reachable.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_fnet: no binary at $PELICAN" >&2; exit 2; }
if [[ $(id -u) -ne 0 ]]; then echo "1..0 # skip: needs root (full rung)"; exit 0; fi
command -v python3 >/dev/null || { echo "1..0 # skip: no python3"; exit 0; }

work="$(mktemp -d /tmp/pelican-fnet-XXXX)"
chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
chmod 700 "$PELICAN_RUN_DIR"
mark="fnetmark-$$-$RANDOM"
cg="/sys/fs/cgroup/pelican-test-f-net-$$" cg_ours=0
[[ -e "$cg" ]] || cg_ours=1
hcg="/sys/fs/cgroup/pelican-test-f-net-h$$" hcg_ours=0
sb="ptfnet$$"; sb="${sb:0:31}" sb_created=0
daemon_pid=""
logf="$work/daemon-f-net.log"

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
  kill_mark "$mark"
  local m
  while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then
    kill_uid "$sb"
    sleep 0.2
    userdel "$sb" 2>/dev/null || echo "t_fnet: could not delete user $sb" >&2
  fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 30 "$PELICAN" "$@"; }

if id -u "$sb" >/dev/null 2>&1; then echo "Bail out! user $sb exists"; exit 1; fi
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd"; exit 1; }
sb_created=1

# A non-loopback host address for the "external-looking" target.
hostip="$(ip -4 -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/,"",$4); print $4; exit}')"
[[ -n "$hostip" ]] || { echo "Bail out! no global IPv4 address on this host"; exit 1; }
abs="pelican-fnet-$$"

# --- host helpers, in their own test cgroup ----------------------------------
mkdir "$hcg" && hcg_ours=1
cat >"$work/helpers.py" <<'EOF'
import socket, sys, threading, time
hostip, absname, out, mark = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def serve(s, banner):
    while True:
        c, _ = s.accept()
        try: c.sendall(banner)
        except OSError: pass
        c.close()
socks = []
l1 = socket.socket(); l1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l1.bind(("127.0.0.1", 0)); l1.listen(16)
l2 = socket.socket(); l2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l2.bind((hostip, 0)); l2.listen(16)
l3 = socket.socket(socket.AF_UNIX); l3.bind("\0" + absname); l3.listen(16)
for s, b in ((l1, b"HOSTLOOP\n"), (l2, b"EXTOK\n"), (l3, b"ABSTRACT\n")):
    threading.Thread(target=serve, args=(s, b), daemon=True).start()
# HOLD: accepts and keeps every connection open (live tunnels at destroy).
l4 = socket.socket(); l4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l4.bind((hostip, 0)); l4.listen(16)
held = []
def hold():
    while True:
        c, _ = l4.accept(); held.append(c)
threading.Thread(target=hold, daemon=True).start()
open(out, "w").write("%d %d %d\n" % (l1.getsockname()[1], l2.getsockname()[1], l4.getsockname()[1]))
time.sleep(600)
EOF
(echo "$BASHPID" >"$hcg/cgroup.procs"; exec python3 "$work/helpers.py" "$hostip" "$abs" "$work/ports" "$mark") >/dev/null 2>&1 &
disown
for _ in $(seq 50); do [[ -s "$work/ports" ]] && break; sleep 0.1; done
read -r p1 p2 p3 <"$work/ports" || { echo "Bail out! helpers did not start"; exit 1; }
# Sanity from the host: both reachable here.
[[ "$(python3 -c "import socket;s=socket.create_connection(('127.0.0.1',$p1),2);print(s.recv(64).decode().strip())")" == HOSTLOOP ]] || { echo "Bail out! host loopback helper"; exit 1; }

# --- daemon ------------------------------------------------------------------
write_cfg() { # $1 = network
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[security]
sandbox_user = "$sb"
network = "$1"
egress_allow = ["$hostip"]
EOF
}
start_daemon() {
  (umask 0027; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 100); do
    P status >/dev/null 2>&1 && return 0
    kill -0 "$daemon_pid" 2>/dev/null || break
    sleep 0.1
  done
  return 1
}
nfds()  { ls "/proc/$daemon_pid/fd" 2>/dev/null | wc -l; }
nthr()  { ls "/proc/$daemon_pid/task" 2>/dev/null | wc -l; }

echo "# t_fnet: work=$work hostip=$hostip p1=$p1 p2=$p2"
write_cfg allow
if start_daemon; then ok "daemon up (network = allow)"; else notok "daemon up"; diag "$(tail -n 20 "$logf")"; exit 1; fi
if ! P status 2>&1 | grep -q 'rung.*full\|full'; then echo "1..0 # skip: rung is not full here"; exit 0; fi
if ! P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx minimal; then
  P image create minimal >/dev/null 2>&1 || { notok "image create minimal"; exit 1; }
fi
P status 2>&1 | grep -q 'network: allow via the egress proxy' && ok "status: network allow via the egress proxy" || { notok "status names the egress proxy"; diag "$(P status 2>&1)"; }

fd0="$(nfds)" th0="$(nthr)"
out="$(P spawn n1 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)" \
  && ok "spawn n1 (full, network = allow)" || { notok "spawn n1"; diag "$out"; diag "$(tail -n 20 "$logf")"; }

# Busybox only (the minimal image): nc for TCP, /proc/net/unix for the
# abstract socket namespace (per net namespace; AF_UNIX itself is seccomp-denied).
read -r -d '' probe <<'EOF'
host=$1 p1=$2 p2=$3 abs=$4
d() { o=$(nc -w 2 "$1" "$2" </dev/null 2>/dev/null); [ -n "$o" ] && echo "open:$o" || echo fail; }
v() { printf 'CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' "$1" "$1" | nc -w 8 127.0.0.1 3128 2>/dev/null | tr -d '\r' |
  awk 'NR==1{c=$2} NF==0&&!b{b=1;next} b&&NF&&c=="200"{print "200:"$0; f=1; exit} END{if(!f)print (c==""?"none":c)}'; }
echo "a_loop $(d 127.0.0.1 $p1)"
echo "a_host $(d $host $p2)"
echo "b_loop $(v 127.0.0.1:$p1)"
echo "b_meta $(v 169.254.169.254:80)"
echo "b_name $(v example.invalid:443)"
echo "c_ext $(v $host:$p2)"
echo "b_http $(printf 'GET http://%s:%s/ HTTP/1.1\r\nHost: x\r\n\r\n' $host $p2 | nc -w 5 127.0.0.1 3128 2>/dev/null | head -n 1 | awk '{print $2}')"
echo "d_abs $(grep -c "@$abs" /proc/net/unix)"
echo "d_ns $(readlink /proc/self/ns/net)"
echo "e_env $HTTPS_PROXY $NO_PROXY"
echo "e_main $(tr '\0' '\n' </proc/1/environ | grep -c '^HTTPS_PROXY=http://127.0.0.1:3128$')"
EOF
res="$(P exec n1 -- /bin/sh -c "$probe" sh "$hostip" "$p1" "$p2" "$abs" 2>&1)"
diag "$res"
get() { awk -v k="$1" '$1==k{$1=""; sub(/^ /,""); print}' <<<"$res"; }
[[ "$(get a_loop)" == fail ]] && ok "a: direct connect to host 127.0.0.1:$p1 fails" || notok "a: host loopback reachable directly: $(get a_loop)"
[[ "$(get a_host)" == fail ]] && ok "a: direct connect to $hostip:$p2 fails (no route out of the netns)" || notok "a: host address reachable directly: $(get a_host)"
[[ "$(get b_loop)" == 403 ]] && ok "b: proxy refuses host loopback (403)" || notok "b: proxy to host loopback: $(get b_loop)"
[[ "$(get b_meta)" == 403 ]] && ok "b: proxy refuses the metadata IP (403)" || notok "b: metadata IP: $(get b_meta)"
[[ "$(get b_name)" == 403 ]] && ok "b: proxy refuses a host not in egress_allow (403)" || notok "b: unlisted host: $(get b_name)"
[[ "$(get c_ext)" == "200:EXTOK" ]] && ok "c: proxy tunnels to the allowed $hostip:$p2 (200, banner)" || notok "c: allowed target: $(get c_ext)"
[[ "$(get b_http)" == 405 ]] && ok "b: plain absolute-URI http is refused (405, CONNECT only)" || notok "b: absolute-URI http: $(get b_http)"
host_ns="$(readlink /proc/$daemon_pid/ns/net)"
[[ "$(get d_abs)" == 0 && -n "$(get d_ns)" && "$(get d_ns)" != "$host_ns" ]] \
  && ok "d: own netns ($(get d_ns) != host $host_ns): host abstract socket @$abs not visible" || notok "d: abstract socket visible=$(get d_abs) ns=$(get d_ns) host=$host_ns"
[[ "$(get e_env)" == "http://127.0.0.1:3128 localhost,127.0.0.1,::1" ]] && ok "e: exec gets HTTPS_PROXY/NO_PROXY" || notok "e: proxy env: $(get e_env)"
[[ "$(get e_main)" == 1 ]] && ok "e: the instance's main program has HTTPS_PROXY" || notok "e: main program env lacks HTTPS_PROXY"

# Hibernate stops the proxy; resume starts a new one that works.
P hibernate n1 >/dev/null 2>&1 && P resume n1 >/dev/null 2>&1
r2="$(P exec n1 -- /bin/sh -c "$probe" sh "$hostip" "$p1" "$p2" "$abs" 2>&1 | awk '$1=="c_ext"{print $2}')"
[[ "$r2" == "200:EXTOK" ]] && ok "hibernate + resume: proxy back and working" || notok "after resume: $r2"

# Three live tunnels (to the HOLD listener) when the instance is destroyed:
# their threads must be woken, joined and their fds closed.
P exec n1 -- /bin/sh -c "for i in 1 2 3; do (printf 'CONNECT $hostip:$p3 HTTP/1.1\r\n\r\n'; sleep 120) | nc 127.0.0.1 3128 >/dev/null 2>&1 & done; sleep 1" >/dev/null 2>&1
th_live="$(nthr)" fd_live="$(nfds)"
[[ "$th_live" -ge $((th0 + 4)) ]] && ok "e: live tunnels: daemon runs acceptor + 3 relay threads ($th0 -> $th_live), fds $fd0 -> $fd_live" \
  || notok "e: live tunnels not seen: threads $th0 -> $th_live"
P destroy n1 >/dev/null 2>&1
sleep 0.3
fd1="$(nfds)" th1="$(nthr)"
[[ "$fd1" -eq "$fd0" && "$th1" -eq "$th0" ]] && ok "e: destroy: daemon fds ($fd0) and threads ($th0) back to baseline" \
  || { notok "e: leak after destroy: fds $fd0 -> $fd1, threads $th0 -> $th1"; diag "$(ls -l /proc/$daemon_pid/fd 2>&1 | tail -n 15)"; }

# --- network = "host": legacy, loud ------------------------------------------
stop_daemon
write_cfg host
if start_daemon; then ok "daemon up (network = host)"; else notok "daemon up (host)"; diag "$(tail -n 20 "$logf")"; fi
grep -q 'WARNING: security.network = "host"' "$logf" && ok "e: daemon log warns about network = host" || notok "e: no daemon warning"
P status 2>&1 | grep -q 'network: WARNING' && ok "e: status warns about network = host" || notok "e: status lacks the warning"
P doctor 2>&1 | grep -q "! network: security.network = \"host\"" && ok "e: doctor warns about network = host" || { notok "e: doctor lacks the warning"; diag "$(P doctor 2>&1 | tail -n 8)"; }
out="$(P spawn n2 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)"
grep -q 'shares the host network namespace' <<<"$out" && ok "e: spawn warns: shares the host network namespace" || { notok "e: spawn output lacks the warning"; diag "$out"; }
r3="$(P exec n2 -- /bin/sh -c "nc -w 2 127.0.0.1 $p1 </dev/null; echo abs=\$(grep -c '@$abs' /proc/net/unix)" 2>&1)"
[[ "$r3" == $'HOSTLOOP\nabs=1' ]] && ok "e: network = host still shares the host netns (loopback + abstract namespace, legacy)" || { notok "e: network = host"; diag "$r3"; }
# n5 (legacy launch in the host netns) keeps running across a daemon crash.
P spawn n5 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark-n5" >/dev/null 2>&1
P destroy n2 >/dev/null 2>&1

# --- crash + re-adopt: proxy restored, legacy host-netns instance refused -----
kill -KILL "$daemon_pid"; wait "$daemon_pid" 2>/dev/null; daemon_pid=""
write_cfg allow
start_daemon || { notok "daemon up (allow, for n4)"; diag "$(tail -n 20 "$logf")"; }
# n6: the program's FIRST action is a proxied CONNECT (listener bound before exec).
conn="printf 'CONNECT $hostip:$p2 HTTP/1.1\\r\\n\\r\\n' | nc -w 5 127.0.0.1 3128"
P spawn n6 --image minimal -- /bin/sh -c "$conn > /workspace/first 2>&1; while :; do $conn > /workspace/loop 2>&1; sleep 1; done; : $mark-n6" >/dev/null 2>&1 \
  || notok "spawn n6"
ws6="$PELICAN_DATA_DIR/instances/n6/workspace"
for _ in $(seq 50); do [[ -s "$ws6/first" ]] && break; sleep 0.1; done
grep -q EXTOK "$ws6/first" 2>/dev/null && ok "listener exists before the program runs: its first CONNECT works" \
  || { notok "first CONNECT at program start"; diag "$(cat "$ws6/first" 2>&1)"; }
kill -KILL "$daemon_pid"; wait "$daemon_pid" 2>/dev/null; daemon_pid=""
sleep 1.5
rm -f "$ws6/loop"
for _ in $(seq 30); do [[ -e "$ws6/loop" ]] && break; sleep 0.1; done
grep -q EXTOK "$ws6/loop" 2>/dev/null && notok "proxy still answers with the daemon dead?" || ok "daemon killed: the instance's proxy is gone with it"
start_daemon || { notok "daemon up after crash"; diag "$(tail -n 20 "$logf")"; }
grep -q 'restart: n6: egress proxy restored' "$logf" && ok "re-adopt: daemon log says the proxy for n6 is restored" || { notok "re-adopt: no restore message"; diag "$(grep -i 'n6\|restart' "$logf" | tail -n 8)"; }
got=0
for _ in $(seq 60); do rm -f "$ws6/loop.seen"; grep -q EXTOK "$ws6/loop" 2>/dev/null && { got=1; break; }; sleep 0.2; done
[[ $got -eq 1 ]] && ok "re-adopt: the running program reaches the allowed target through the restored proxy" || { notok "re-adopt: proxy not working"; diag "$(cat "$ws6/loop" 2>&1)"; }
grep -q 'restart: n5: pid [0-9]* runs in the host network namespace' "$logf" && ok "re-adopt: n5 (host netns) refused under network = allow" \
  || { notok "re-adopt: n5 not refused"; diag "$(grep -i 'n5' "$logf" | tail -n 5)"; }
for _ in $(seq 30); do mark_running "$mark-n5" || break; sleep 0.1; done
mark_running "$mark-n5" && notok "n5 still running in the host netns" || ok "n5 stopped (comes back isolated on resume)"
th_a="$(nthr)"
P destroy n6 >/dev/null 2>&1
P destroy n5 >/dev/null 2>&1
sleep 0.3
[[ "$(nthr)" -lt "$th_a" ]] && ok "destroy of a re-adopted instance stops its proxy threads ($th_a -> $(nthr))" || notok "re-adopted proxy threads: $th_a -> $(nthr)"
stop_daemon

echo "1..$n"
[[ $failed -eq 0 ]]
