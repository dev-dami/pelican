#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# a2-lightnet: light-rung (rootless daemon) network = "allow" is isolated
# like full: own net namespace (loopback up by the daemon's helper), egress
# only through the daemon's proxy on 127.0.0.1:3128 inside the instance.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_lightnet_egress.sh   (as root)
#
# Root (outer) starts host helpers in test cgroup pelican-test-a2-lightnet-h<pid>:
#   127.0.0.1:P1   "HOSTLOOP" banner   (a service on host loopback)
#   HOSTIP:P2      "EXTOK" banner      (non-loopback host address, allowed by
#                                       an exact egress_allow entry)
# then re-runs this script as temp user ptlightnet<pid> inside a cgroup
# delegated to it (pelican-test-a2-lightnet-rl-<pid>). Inner run (light):
#   a  direct connect to 127.0.0.1:P1 and HOSTIP:P2 fails (own netns)
#   b  CONNECT 127.0.0.1:P1 and 169.254.169.254:80 via the proxy -> 403
#   c  CONNECT HOSTIP:P2 via the proxy -> 200 + EXTOK; proxy env is set
#   d  kill -9 of the daemon, restart: re-adopt restores the proxy and the
#      running program keeps reaching the allowed target
#   e  network = "host": spawn warns, 127.0.0.1:P1 reachable (legacy)
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_lightnet: no binary at $PELICAN" >&2; exit 2; }

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }

# ---------------------------------------------------------------------------
# Inner run: the temp user, in its delegated cgroup.
# ---------------------------------------------------------------------------
if [[ "${LIGHTNET_INNER:-}" == 1 ]]; then
  hostip="$LN_HOSTIP" p1="$LN_P1" p2="$LN_P2" mark="$LN_MARK" work="$LN_WORK"
  export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
  unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
  mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
  chmod 700 "$PELICAN_RUN_DIR"
  logf="$work/daemon-a2-lightnet.log"
  daemon_pid=""
  P() { timeout 30 "$PELICAN" "$@"; }
  rel="$(sed -n 's/^0:://p' /proc/self/cgroup)"
  D="/sys/fs/cgroup$rel"
  # The daemon refuses clients inside its tree: the CLI sits in D/cli.
  mkdir "$D/cli" "$D/dmn" && echo $$ >"$D/cli/cgroup.procs" && echo "+cpu +memory +pids" >"$D/cgroup.subtree_control" \
    || { notok "set up cli/dmn under the delegated $D"; echo "1..$n"; exit 1; }
  stop_daemon() {
    if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
      kill -TERM "$daemon_pid" 2>/dev/null
      for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
      kill -KILL "$daemon_pid" 2>/dev/null || true
      wait "$daemon_pid" 2>/dev/null
    fi
    daemon_pid=""
  }
  trap stop_daemon EXIT
  write_cfg() { # $1 = network
    cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[security]
network = "$1"
egress_allow = ["$hostip"]
EOF
  }
  start_daemon() {
    # First start in D/dmn (the delegated cgroup). A restart cannot rejoin it
    # (controllers enabled + children: EBUSY), so it starts in the tree's
    # own leaf D/dmn/pelican/runtime, which names the same delegated cgroup.
    local at="$D/dmn"
    [[ -d "$D/dmn/pelican/runtime" ]] && at="$D/dmn/pelican/runtime"
    bash -c 'echo $$ >"$1/cgroup.procs" && exec "$2" daemon --foreground' _ "$at" "$PELICAN" >>"$logf" 2>&1 </dev/null &
    daemon_pid=$!
    for _ in $(seq 100); do
      P status >/dev/null 2>&1 && return 0
      kill -0 "$daemon_pid" 2>/dev/null || break
      sleep 0.1
    done
    return 1
  }
  # Python probe run inside the instance (host /usr is visible on light).
  read -r -d '' probe <<'EOF'
import os, socket, sys
host, p1, p2 = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def direct(h, p):
    try:
        s = socket.create_connection((h, p), 2); return "open:" + s.recv(64).decode().strip()
    except OSError as e:
        return "fail"
def via(t):
    try:
        s = socket.create_connection(("127.0.0.1", 3128), 5); s.settimeout(8)
        s.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n" % (t, t)).encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = s.recv(4096)
            if not d: break
            buf += d
        head, _, rest = buf.partition(b"\r\n\r\n")
        code = head.split()[1].decode() if head else "none"
        if code != "200": return code
        while b"\n" not in rest:
            d = s.recv(64)
            if not d: break
            rest += d
        return "200:" + rest.decode().strip()
    except OSError as e:
        return "err:%s" % e.errno
if len(sys.argv) > 4:  # loop mode: write the proxied result to ./loop
    while True:
        r = via("%s:%d" % (host, p2))
        open("loop.tmp", "w").write(r + "\n"); os.rename("loop.tmp", "loop")
        import time; time.sleep(0.3)
print("a_loop", direct("127.0.0.1", p1))
print("a_host", direct(host, p2))
print("b_loop", via("127.0.0.1:%d" % p1))
print("b_meta", via("169.254.169.254:80"))
print("c_ext", via("%s:%d" % (host, p2)))
print("e_env", os.environ.get("HTTPS_PROXY"), os.environ.get("NO_PROXY"))
print("d_ns", os.readlink("/proc/self/ns/net"))
EOF

  echo "# inner: uid=$(id -u) cgroup=$D hostip=$hostip p1=$p1 p2=$p2"
  write_cfg allow
  if start_daemon; then ok "rootless daemon up (network = allow)"; else notok "rootless daemon up"; diag "$(tail -n 20 "$logf")"; echo "1..$n"; exit 1; fi
  st="$(P status 2>&1)"
  if ! grep -q 'light' <<<"$st"; then diag "$st"; echo "1..0 # skip: rung is not light here"; exit 0; fi
  grep -q 'cgroup: .* (delegated)' <<<"$st" && ok "light rung with a delegated cgroup" || { notok "delegated cgroup"; diag "$st"; }
  grep -q 'network: allow via the egress proxy' <<<"$st" && ok "status: network allow via the egress proxy (light)" || { notok "status names the egress proxy"; diag "$st"; }
  if ! P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx minimal; then
    P image create minimal >/dev/null 2>&1 || { notok "image create minimal"; diag "$(tail -n 5 "$logf")"; }
  fi
  out="$(P spawn n1 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)" \
    && ok "spawn n1 (light, network = allow)" || { notok "spawn n1"; diag "$out"; diag "$(tail -n 20 "$logf")"; }
  res="$(P exec n1 -- /usr/bin/python3 -c "$probe" "$hostip" "$p1" "$p2" 2>&1)"
  diag "$res"
  get() { awk -v k="$1" '$1==k{$1=""; sub(/^ /,""); print}' <<<"$res"; }
  [[ "$(get a_loop)" == fail ]] && ok "a: direct connect to host 127.0.0.1:$p1 fails" || notok "a: host loopback reachable directly: $(get a_loop)"
  [[ "$(get a_host)" == fail ]] && ok "a: direct connect to $hostip:$p2 fails (no route out of the netns)" || notok "a: host address reachable directly: $(get a_host)"
  [[ "$(get b_loop)" == 403 ]] && ok "b: proxy refuses host loopback (403)" || notok "b: proxy to host loopback: $(get b_loop)"
  [[ "$(get b_meta)" == 403 ]] && ok "b: proxy refuses the metadata IP 169.254.169.254 (403)" || notok "b: metadata IP: $(get b_meta)"
  [[ "$(get c_ext)" == "200:EXTOK" ]] && ok "c: proxy tunnels to the allowed $hostip:$p2 (200, banner)" || notok "c: allowed target: $(get c_ext)"
  [[ "$(get e_env)" == "http://127.0.0.1:3128 localhost,127.0.0.1,::1" ]] && ok "c: exec gets HTTPS_PROXY/NO_PROXY" || notok "c: proxy env: $(get e_env)"
  host_ns="$(readlink /proc/$daemon_pid/ns/net)"
  [[ -n "$(get d_ns)" && "$(get d_ns)" != "$host_ns" ]] && ok "own net namespace ($(get d_ns) != daemon $host_ns)" || notok "netns: $(get d_ns) vs $host_ns"
  P hibernate n1 >/dev/null 2>&1 && P resume n1 >/dev/null 2>&1
  r2="$(P exec n1 -- /usr/bin/python3 -c "$probe" "$hostip" "$p1" "$p2" 2>&1 | awk '$1=="c_ext"{print $2}')"
  [[ "$r2" == "200:EXTOK" ]] && ok "hibernate + resume: proxy back and working" || notok "after resume: $r2"
  P destroy n1 >/dev/null 2>&1

  # --- d. crash + re-adopt -----------------------------------------------------
  out="$(P spawn n6 --image minimal -- /usr/bin/python3 -c "$probe" "$hostip" "$p1" "$p2" loop "$mark-n6" 2>&1)" || { notok "spawn n6"; diag "$out"; }
  ws6="$PELICAN_DATA_DIR/instances/n6/workspace"
  for _ in $(seq 50); do [[ -s "$ws6/loop" ]] && break; sleep 0.1; done
  grep -q EXTOK "$ws6/loop" 2>/dev/null && ok "d: n6 program reaches the allowed target from its start" || { notok "d: n6 first CONNECT"; diag "$(cat "$ws6/loop" 2>&1)"; }
  kill -KILL "$daemon_pid"; wait "$daemon_pid" 2>/dev/null; daemon_pid=""
  sleep 1
  grep -q EXTOK "$ws6/loop" 2>/dev/null && notok "d: proxy still answers with the daemon dead?" || ok "d: daemon killed: the instance's proxy is gone with it ($(cat "$ws6/loop" 2>/dev/null))"
  mark_running "$mark-n6" && ok "d: n6 survives the daemon's kill -9" || notok "d: n6 died with the daemon"
  # A second deployment (other data dir, same uid) started in the dead
  # daemon's runtime leaf must not claim its tree: refused, n6 untouched.
  imp="$work/impostor"; mkdir -p "$imp/etc" "$imp/data" "$imp/run"; chmod 700 "$imp/run"
  cp "$PELICAN_CONFIG_DIR/pelican.toml" "$imp/etc/"
  iout="$(bash -c 'echo $$ >"$1/cgroup.procs" && PELICAN_CONFIG_DIR="$2/etc" PELICAN_DATA_DIR="$2/data" PELICAN_RUN_DIR="$2/run" exec timeout 15 "$3" daemon --foreground' _ "$D/dmn/pelican/runtime" "$imp" "$PELICAN" 2>&1 </dev/null)"; irc=$?
  if [[ $irc -ne 0 && $irc -ne 124 ]] && grep -q "not marked as this deployment's" <<<"$iout"; then ok "d: a second deployment in the same delegated tree is refused (rc $irc)"; else notok "d: second deployment not refused (rc $irc)"; diag "$iout"; fi
  mark_running "$mark-n6" && ok "d: n6 untouched by the refused second deployment" || notok "d: the second deployment killed n6"
  start_daemon || { notok "d: daemon up after crash"; diag "$(tail -n 20 "$logf")"; }
  grep -q 'restart: n6: egress proxy restored' "$logf" && ok "d: re-adopt: daemon log says the proxy for n6 is restored" || { notok "d: re-adopt: no restore message"; diag "$(grep -i 'n6\|restart\|egress' "$logf" | tail -n 8)"; }
  got=0
  for _ in $(seq 30); do grep -q EXTOK "$ws6/loop" 2>/dev/null && { got=1; break; }; sleep 0.2; done
  [[ $got -eq 1 ]] && ok "d: re-adopt: the running program reaches the allowed target through the restored proxy" || { notok "d: re-adopt: proxy not working"; diag "$(cat "$ws6/loop" 2>&1)"; }
  P destroy n6 >/dev/null 2>&1

  # --- e. network = "host": legacy, loud ---------------------------------------
  stop_daemon
  write_cfg host
  start_daemon && ok "daemon up (network = host)" || { notok "daemon up (host)"; diag "$(tail -n 20 "$logf")"; }
  P status 2>&1 | grep -q 'network: WARNING' && ok "e: status warns about network = host" || notok "e: status lacks the warning"
  out="$(P spawn n2 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)"
  grep -q 'shares the host network namespace' <<<"$out" && ok "e: spawn warns: shares the host network namespace" || { notok "e: spawn output lacks the warning"; diag "$out"; }
  r3="$(P exec n2 -- /usr/bin/python3 -c "$probe" "$hostip" "$p1" "$p2" 2>&1 | awk '$1=="a_loop"{print $2}')"
  [[ "$r3" == "open:HOSTLOOP" ]] && ok "e: network = host reaches host loopback (legacy)" || notok "e: network = host: $r3"
  P destroy n2 >/dev/null 2>&1
  stop_daemon
  echo "1..$n"
  exit $failed
fi

# ---------------------------------------------------------------------------
# Outer run (root): helpers, temp user, delegated cgroup.
# ---------------------------------------------------------------------------
if [[ $(id -u) -ne 0 ]]; then echo "1..0 # skip: run as root (it drops to a temp user with a delegated cgroup)"; exit 0; fi
command -v python3 >/dev/null || { echo "1..0 # skip: no python3"; exit 0; }
command -v setpriv >/dev/null || { echo "1..0 # skip: no setpriv"; exit 0; }

mark="lightnetmark-$$-$RANDOM"
hcg="/sys/fs/cgroup/pelican-test-a2-lightnet-h$$" hcg_ours=0
D="/sys/fs/cgroup/pelican-test-a2-lightnet-rl-$$" D_ours=0
rl_user="ptlightnet$$"; rl_user="${rl_user:0:31}"; rl_created=0
work="" bin=""
rmtree() {
  local top="$1"
  [[ -d "$top" ]] || return 0
  echo 1 >"$top/cgroup.kill" 2>/dev/null
  for _ in $(seq 50); do [[ "$(cat "$top/cgroup.events" 2>/dev/null)" == *"populated 0"* ]] && break; sleep 0.1; done
  find "$top" -depth -mindepth 1 -type d -exec rmdir {} \; 2>/dev/null
  rmdir "$top" 2>/dev/null || echo "# t_lightnet: could not remove $top" >&2
}
cleanup() {
  [[ $D_ours -eq 1 ]] && rmtree "$D"
  [[ $hcg_ours -eq 1 ]] && rmtree "$hcg"
  kill_mark "$mark"
  if [[ $rl_created -eq 1 ]]; then
    kill_uid "$rl_user"; sleep 0.2
    userdel "$rl_user" 2>/dev/null || echo "# t_lightnet: could not delete user $rl_user" >&2
  fi
  [[ -n "$work" ]] && rm -rf "$work"
  [[ -n "$bin" ]] && rm -rf "$bin"
}
trap cleanup EXIT

hostip="$(ip -4 -o addr show scope global 2>/dev/null | awk '{sub(/\/.*/,"",$4); print $4; exit}')"
[[ -n "$hostip" ]] || { echo "Bail out! no global IPv4 address on this host"; exit 1; }
if id -u "$rl_user" >/dev/null 2>&1; then echo "Bail out! user $rl_user exists"; exit 1; fi
useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
rl_created=1
mkdir "$D" || { echo "Bail out! cannot create $D"; exit 1; }
D_ours=1
chown "$rl_user:" "$D" "$D/cgroup.procs" "$D/cgroup.subtree_control" "$D/cgroup.threads"
echo 256M >"$D/memory.max" 2>/dev/null || true

work="$(mktemp -d /tmp/pelican-lightnet-XXXX)"; chown "$rl_user:" "$work"; chmod 700 "$work"
bin="$(mktemp -d /tmp/pelican-lightnet-bin-XXXX)"
cp "$PELICAN" "$bin/pelican"; cp "${BASH_SOURCE[0]}" "$bin/t.sh"; cp "$E2E_SAFE" "$bin/safe.sh"
chmod 755 "$bin" "$bin/pelican" "$bin/t.sh" "$bin/safe.sh"

# --- host helpers, in their own test cgroup ----------------------------------
mkdir "$hcg" && hcg_ours=1
cat >"$bin/helpers.py" <<'EOF'
import socket, sys, threading, time
hostip, out = sys.argv[1], sys.argv[2]
def serve(s, banner):
    while True:
        c, _ = s.accept()
        try: c.sendall(banner)
        except OSError: pass
        c.close()
l1 = socket.socket(); l1.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l1.bind(("127.0.0.1", 0)); l1.listen(16)
l2 = socket.socket(); l2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l2.bind((hostip, 0)); l2.listen(16)
for s, b in ((l1, b"HOSTLOOP\n"), (l2, b"EXTOK\n")):
    threading.Thread(target=serve, args=(s, b), daemon=True).start()
open(out, "w").write("%d %d\n" % (l1.getsockname()[1], l2.getsockname()[1]))
time.sleep(600)
EOF
(echo "$BASHPID" >"$hcg/cgroup.procs"; exec python3 "$bin/helpers.py" "$hostip" "$bin/ports" "$mark") >/dev/null 2>&1 &
disown
for _ in $(seq 50); do [[ -s "$bin/ports" ]] && break; sleep 0.1; done
read -r p1 p2 <"$bin/ports" || { echo "Bail out! helpers did not start"; exit 1; }
[[ "$(python3 -c "import socket;s=socket.create_connection(('127.0.0.1',$p1),2);print(s.recv(64).decode().strip())")" == HOSTLOOP ]] || { echo "Bail out! host loopback helper"; exit 1; }
echo "# outer: rootless run as $rl_user in $D (work=$work)"

# shellcheck disable=SC2016
bash -c 'echo $$ >"$1/cgroup.procs" && shift && exec "$@"' _ "$D" \
  setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
  env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$work" XDG_RUNTIME_DIR="$work" LIGHTNET_INNER=1 \
  LN_HOSTIP="$hostip" LN_P1="$p1" LN_P2="$p2" LN_MARK="$mark" LN_WORK="$work" \
  PELICAN="$bin/pelican" bash "$bin/t.sh" >"$bin/inner.tap" 2>&1
got=0
while IFS= read -r l; do
  case "$l" in
    "not ok "*) got=1; notok "$(sed -E 's/^not ok [0-9]+ - //' <<<"$l")" ;;
    "ok "*) got=1; ok "$(sed -E 's/^ok [0-9]+ - //' <<<"$l")" ;;
    "1..0 "*) echo "$l"; exit 0 ;;
    "1.."*) ;;
    *) echo "$l" ;;
  esac
done <"$bin/inner.tap"
[[ $got -eq 1 ]] || notok "inner run produced no results"
echo "1..$n"
[[ $failed -eq 0 ]]
