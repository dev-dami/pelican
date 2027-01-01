#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# p6-fix: named processes with restart on-resume/always come back when their
# hibernated instance is resumed; port forwards survive a daemon restart.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_p6fix_resume.sh      # root only (else a TAP skip)
#
# Instance d1 (no program, image minimal): processes web1 (on-resume), web2
# (always), web3 (never), web4 (on-resume, killed by the user), web5 (no
# restart flag: today's behaviour) are started; hibernate; resume. web1 and
# web2 run again, the others do not. A token port forward to d1 is made, the
# daemon is stopped and started again: `port list` still shows it with the
# same address, and it listens again once d1 runs; the token still works.
# Creates: mktemp dir, cgroup tree /sys/fs/cgroup/pelican-test-p6fix-<pid>.
set -uo pipefail
PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_p6fix_resume: no binary at $PELICAN" >&2; exit 2; }
n=0 failed=0
ok() { n=$((n + 1)); echo "ok $n - $*"; }
nok() { n=$((n + 1)); failed=1; echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else nok "$what"; fi; }
if [[ $(id -u) -ne 0 ]]; then echo "1..1"; echo "ok 1 - # SKIP needs root"; exit 0; fi
P() { timeout 60 "$PELICAN" "$@"; }
mark="p6fixmark-$$"
W="$(mktemp -d /tmp/pelican-p6fix-XXXXXX)"
export PELICAN_CONFIG_DIR="$W/c" PELICAN_DATA_DIR="$W/d" PELICAN_RUN_DIR="$W/r"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$W/c" "$W/d" "$W/r"; chmod 700 "$W" "$W/c" "$W/d" "$W/r"
cg="/sys/fs/cgroup/pelican-test-p6fix-$$"; cg_ours=0; [[ -e $cg ]] || cg_ours=1
DP=""
kill_tree() { [[ -d $1 ]] || return 0; while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d); for _ in $(seq 50); do [[ -z "$(find "$1" -name cgroup.procs -size +0 2>/dev/null)" ]] && break; sleep 0.1; done; find "$1" -depth -type d -exec rmdir {} \; 2>/dev/null; }
stop_daemon() { [[ -n "$DP" ]] && { kill "$DP" 2>/dev/null; for _ in $(seq 100); do kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done; kill -9 "$DP" 2>/dev/null; wait "$DP" 2>/dev/null; }; DP=""; }
sb="ptp6s$$"; sb="${sb:0:31}"; sb_created=0
cleanup() { stop_daemon; kill_mark "$mark"; [[ $sb_created -eq 1 ]] && userdel "$sb" 2>/dev/null; [[ $cg_ours -eq 1 ]] && kill_tree "$cg"; rm -rf "$W"; }
trap cleanup EXIT
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
sb_created=1
mkdir "$cg" 2>/dev/null || { echo "Bail out! cannot create $cg"; exit 1; }
echo "+cpu +memory +pids" >"$cg/cgroup.subtree_control"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[host]
memory = "512MiB"
cpu = 2.0
[runtime]
max_active_instances = 4
[instance]
memory_default = "64MiB"
memory_min = "16MiB"
memory_max = "128MiB"
[networks.web]
outbound = "none"
[security]
sandbox_user = "$sb"
EOF
chmod 600 "$PELICAN_CONFIG_DIR/pelican.toml"
start_daemon() {
  "$PELICAN" daemon --foreground --cgroup-root "$cg/base" >>"$W/daemon.log" 2>&1 &
  DP=$!
  for _ in $(seq 100); do "$PELICAN" status >/dev/null 2>&1 && return 0; kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done
  echo "# daemon did not come up:"; tail -n 20 "$W/daemon.log" | sed 's/^/#   /'
  return 1
}
running() { mark_running "$mark-$1\$"; }
wait_running() { local i; for i in $(seq $((${2:-10} * 10))); do running "$1" && return 0; sleep 0.1; done; return 1; }
wait_state() { local i s; for i in $(seq $((${2:-20} * 10))); do s="$(P status d1 2>/dev/null | sed -n 's/^state: *//p' | awk '{print $1}')"; [[ $s == "$1" ]] && return 0; sleep 0.1; done; return 1; }

start_daemon || { echo "Bail out! no daemon"; exit 1; }
P image create minimal >/dev/null 2>&1 || P image list 2>/dev/null | grep -q minimal || echo "# image create minimal failed"
P spawn d1 --image minimal --network web >/dev/null 2>&1; check "spawn d1 (no program)" test $? -eq 0
svc() { # name restart-flag...
  local nm="$1"; shift
  P proc start d1 "$nm" "$@" -- /bin/sh -c "while :; do sleep 1; done; : $mark-$nm"
}
svc web1 --restart on-resume >"$W/svc1.out" 2>&1; check "proc start web1 --restart on-resume" test $? -eq 0; sed "s/^/# /" "$W/svc1.out" | head -3
svc web2 --restart always >/dev/null 2>&1; check "proc start web2 --restart always" test $? -eq 0
svc web3 --restart never >/dev/null 2>&1; check "proc start web3 --restart never" test $? -eq 0
svc web4 --restart on-resume >/dev/null 2>&1; check "proc start web4 --restart on-resume" test $? -eq 0
svc web5 >/dev/null 2>&1; check "proc start web5 (no flag)" test $? -eq 0
out="$(P proc start d1 bad --restart sometimes -- /bin/true 2>&1)"; rc=$?
check "a bad --restart value is refused and names on-resume" bash -c '[ "$1" -ne 0 ] && grep -q "on-resume" <<<"$2"' _ "$rc" "$out"
for p in web1 web2 web3 web4 web5; do check "$p is running" wait_running "$p"; done
P proc kill d1 web4 >/dev/null 2>&1
check "web4 was killed by the user" bash -c '. "$1"; sleep 1; ! mark_running "$2-web4\$"' _ "$E2E_SAFE" "$mark"

P hibernate d1 >/dev/null 2>&1; check "hibernate d1" wait_state evicted 20
check "after the hibernate nothing of d1 runs" bash -c '. "$1"; sleep 1; ! mark_running "$2-web"' _ "$E2E_SAFE" "$mark"
check "the resume list was saved" test -s "$W/d/instances/d1/procs/_resume.json"
P resume d1 >/dev/null 2>&1; check "resume d1" test $? -eq 0
check "web1 (on-resume) runs again" wait_running web1
check "web2 (always) runs again" wait_running web2
check "web3 (never) stays down" bash -c '. "$1"; sleep 1; ! mark_running "$2-web3\$"' _ "$E2E_SAFE" "$mark"
check "web4 (killed by the user) stays down" bash -c '. "$1"; ! mark_running "$2-web4\$"' _ "$E2E_SAFE" "$mark"
check "web5 (no flag) stays down: today's behaviour" bash -c '. "$1"; ! mark_running "$2-web5\$"' _ "$E2E_SAFE" "$mark"
check "the resume list is consumed" bash -c '[ ! -e "$1" ]' _ "$W/d/instances/d1/procs/_resume.json"
check "proc ls shows web1 running" bash -c '"$1" proc ls d1 | grep -q "^web1 .*running"' _ "$PELICAN"

# Port forwards survive a daemon restart.
pf="$(P port d1 8000 2>&1)"; rc=$?
check "port d1 8000" test $rc -eq 0
addr="$(grep -Eo '127\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+' <<<"$pf" | head -1)"
tok="$(grep -Eo '[0-9a-f]{64}' <<<"$pf" | head -1)"
check "the forward has an address and a token ($addr)" test -n "$addr" -a -n "$tok"
check "the forward is recorded beside the instance" test -s "$W/d/instances/d1/ports"
check "the ports file is private (0600)" bash -c '[ "$(stat -c %a "$1")" = 600 ]' _ "$W/d/instances/d1/ports"
stop_daemon
if start_daemon; then
  pl="$(P port list 2>&1)"
  check "after a daemon restart port list still shows d1:8000" grep -q 'd1.*8000' <<<"$pl"
  check "... at the same address ($addr)" grep -q "$addr" <<<"$pl"
  P resume d1 >/dev/null 2>&1
  # The restart hibernated d1; its resume (anchor via the restored on-resume processes) brings the netns back.
  check "web1 (on-resume) runs again after the daemon restart + resume" wait_running web1 15
  pf2="$(P port d1 8000 2>&1)"
  check "asking for the forward again returns the same token" grep -q "$tok" <<<"$pf2"
  check "the forward listens again at $addr (port list: no 'not listening')" bash -c 'for i in $(seq 50); do l="$("$1" port list 2>&1 | grep "^d1:8000")"; grep -q "$2" <<<"$l" && ! grep -q "not listening" <<<"$l" && exit 0; sleep 0.2; done; exit 1' _ "$PELICAN" "$addr"
  P port close d1 8000 >/dev/null 2>&1
  check "port close removes the record" bash -c '[ ! -e "$1" ]' _ "$W/d/instances/d1/ports"
else
  nok "daemon restarts"
fi
P destroy d1 >/dev/null 2>&1
echo "1..$n"
[[ $failed -eq 0 ]]
