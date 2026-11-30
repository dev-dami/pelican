#!/usr/bin/env bash
# i1: full instance lifecycle against a real daemon, end to end.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_i1_lifecycle.sh             # as root (full rung)
#   PELICAN=/path/to/pelican bash tests/e2e/t_i1_lifecycle.sh --rootless  # root re-runs it as temp user pti1<pid>
#   PELICAN=/path/to/pelican bash tests/e2e/t_i1_lifecycle.sh             # as any non-root user (light rung)
#
# Steps (TAP-style "ok N - what" / "not ok N - what"; exit 1 if any fail):
#   a image  b daemon up  c spawn+list  d exec  e emit/await  f action chain
#   g checkpoint/hibernate/resume  h sandbox->socket rejected  i destroy
#   j stop daemon, nothing left behind (processes, cgroups, mounts)
#
# CLI this script relies on (keep in sync with src/client, src/daemon):
#   pelican image list | image create minimal
#   pelican daemon --foreground [--cgroup-root DIR]   (root only; env PELICAN_{CONFIG,DATA,RUN}_DIR)
#   pelican status | list
#   pelican spawn NAME --image minimal -- cmd...
#   pelican exec NAME -- cmd...          (cwd = the workspace on both rungs)
#   pelican await TOPIC --timeout 5s     (prints the event JSON, rc 0)
#   pelican emit TOPIC
#   pelican write NAME PATH < data | read NAME PATH (instance can read/rm what write made)
#   pelican checkpoint|hibernate|resume|destroy NAME
#   daemon stops on SIGTERM; pid in $PELICAN_RUN_DIR/pelican.pid
#   [actions.X] on/instance/command in $PELICAN_CONFIG_DIR/pelican.toml
#   daemon emits "<instance>.completed" when an instance's process exits 0
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_i1: no binary at $PELICAN" >&2; exit 2; }

# ---------------------------------------------------------------------------
# --rootless (as root): re-run this script as unprivileged temp user pti1<pid> (unique per run, so concurrent runs never share it).
# ---------------------------------------------------------------------------
if [[ "${1:-}" == "--rootless" ]]; then
  if [[ $(id -u) -ne 0 ]]; then
    echo "t_i1: --rootless is run as root (it drops to a temp user pti1<pid>); as non-root just run without it" >&2
    exit 2
  fi
  command -v setpriv >/dev/null || { echo "skip: no setpriv"; exit 0; }
  rl_user="pti1$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_home="" rl_work="" rl_cg="" rl_cg_created=0
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d "$rl_cg" ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null || true
      for _ in $(seq 50); do [[ -s "$rl_cg/cgroup.procs" ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_i1: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then
      pkill -KILL -u "$rl_user" 2>/dev/null || true
      sleep 0.2
      userdel "$rl_user" 2>/dev/null || echo "t_i1: could not delete user $rl_user" >&2
    fi
    [[ -n "$rl_work" ]] && rm -rf "$rl_work"
    [[ -n "$rl_home" ]] && rm -rf "$rl_home"
  }
  trap rl_cleanup EXIT
  if ! id -u "$rl_user" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "t_i1: useradd failed" >&2; exit 1; }
    rl_created=1
  fi
  rl_home="$(mktemp -d /tmp/pelican-i1-home-XXXX)"
  rl_work="$(mktemp -d /tmp/pelican-i1-XXXX)"
  mkdir -p "$rl_work/bin"
  cp "$PELICAN" "$rl_work/bin/pelican"
  cp "${BASH_SOURCE[0]}" "$rl_work/bin/t_i1_lifecycle.sh"
  chmod 755 "$rl_work/bin" "$rl_work/bin/pelican" "$rl_work/bin/t_i1_lifecycle.sh"
  chown "$rl_user:" "$rl_home" "$rl_work"
  chmod 700 "$rl_home"
  chmod 755 "$rl_work"
  # The whole unprivileged run lives in its own test cgroup, so the trap can
  # kill every process it left behind with one cgroup.kill.
  rl_cg="/sys/fs/cgroup/pelican-test-i1-rl-$$"
  if [[ -w /sys/fs/cgroup && ! -e "$rl_cg" ]] && mkdir "$rl_cg"; then rl_cg_created=1; fi
  rl_gid="$(id -g "$rl_user")"
  set +e
  # shellcheck disable=SC2016
  bash -c '[[ -n "$1" ]] && echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ \
    "$([[ $rl_cg_created -eq 1 ]] && echo "$rl_cg")" \
    setpriv --reuid "$rl_user" --regid "$rl_gid" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_home" I1_WORK="$rl_work" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t_i1_lifecycle.sh"
  rc=$?
  set -e
  exit "$rc"
fi

# ---------------------------------------------------------------------------
# The run itself (root = full rung, non-root = light rung).
# ---------------------------------------------------------------------------
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1

own_work=0
if [[ -n "${I1_WORK:-}" ]]; then
  work="$I1_WORK"            # given by the --rootless parent, which removes it
else
  work="$(mktemp -d /tmp/pelican-i1-XXXX)"; own_work=1
fi
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
chmod 700 "$PELICAN_RUN_DIR"

mark="i1mark-$$-$RANDOM"     # unique argv marker on every long-running instance process
cg="" cg_ours=0
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-i1-$$"
  [[ -e "$cg" ]] || cg_ours=1   # absent now: whatever appears there is this run's
fi
daemon_pid=""
logf="$work/daemon.log"
# Root: the full rung maps the instance root onto security.sandbox_user.
# This run makes its own unique one; it never needs pelican-sandbox.
sb="" sb_created=0
if [[ $is_root -eq 1 ]]; then
  sb="ptsb$$"; sb="${sb:0:31}"
  if id -u "$sb" >/dev/null 2>&1; then echo "Bail out! sandbox user $sb exists already"; exit 1; fi
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb failed"; exit 1; }
  sb_created=1
fi

kill_cgroup_tree() { # $1 = cgroup dir; kill + rmdir depth first
  local d
  [[ -d "$1" ]] || return 0
  while IFS= read -r d; do
    echo 1 >"$d/cgroup.kill" 2>/dev/null || true
  done < <(find "$1" -depth -type d 2>/dev/null)
  sleep 0.2
  while IFS= read -r d; do
    for _ in $(seq 20); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done
    rmdir "$d" 2>/dev/null || true
  done < <(find "$1" -depth -type d 2>/dev/null)
}

leftover_mounts() { grep -F " $work" /proc/self/mountinfo | awk '{print $5}'; }

cleanup() {
  if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null || true
  fi
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  pkill -KILL -f "$mark" 2>/dev/null || true
  local m
  while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(leftover_mounts | sort -r)
  if [[ $own_work -eq 1 ]]; then rm -rf "$work"; fi
  if [[ $sb_created -eq 1 ]]; then
    pkill -KILL -u "$sb" 2>/dev/null || true
    sleep 0.2
    userdel "$sb" 2>/dev/null || echo "t_i1: could not delete user $sb" >&2
  fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 30 "$PELICAN" "$@"; }   # no client call may hang the run

echo "# t_i1: uid=$(id -u) work=$work binary=$PELICAN"

# --- a. image ----------------------------------------------------------------
if P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx minimal; then
  ok "image minimal present"
elif out="$(P image create minimal 2>&1)"; then
  ok "image create minimal"
else
  notok "image create minimal"; diag "$out"
fi

# --- f (setup). action chain config, written before the daemon starts ---------
# Relative path: cwd is the workspace on both rungs (/workspace only exists in
# the full rung's private rootfs).
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<'EOF'
[actions.chain]
on = "j1.completed"
instance = "j2"
command = ["/bin/sh", "-c", "echo fired > fired"]

[actions.hiber]
on = "t.ha"
instance = "ha1"
command = ["/bin/sh", "-c", "echo done > out.txt"]
hibernate_after = true
EOF
if [[ $is_root -eq 1 ]]; then
  # p (setup): an action-spawned instance with a 48 MiB cap that eats memory
  # until the OOM killer ends it (root only: rootless without a cgroup has
  # no memory cap, so this never runs there).
  cat >>"$PELICAN_CONFIG_DIR/pelican.toml" <<'EOF'

[actions.oomer]
on = "t.oom"
instance = "oom1"
memory_max = "48M"
command = ["/bin/sh", "-c", "x=aaaaaaaaaaaaaaaa; while :; do x=\"$x$x\"; done"]
EOF
  printf '\n[security]\nsandbox_user = "%s"\n' "$sb" >>"$PELICAN_CONFIG_DIR/pelican.toml"
fi

# --- b. daemon up --------------------------------------------------------------
dargs=(daemon --foreground)
if [[ $is_root -eq 1 ]]; then
  if "$PELICAN" daemon --help 2>&1 | grep -q -- '--cgroup-root'; then
    dargs+=(--cgroup-root "$cg")
  else
    # Never let a root daemon fall back to the real pelican cgroup.
    echo "Bail out! daemon has no --cgroup-root; refusing to run as root"; exit 1
  fi
fi
# Root: the unit's UMask=0027 (packaging/pelican.service), so files the
# daemon makes are checked under the umask a real install has.
dumask=022; [[ $is_root -eq 1 ]] && dumask=0027
(umask "$dumask"; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0
for _ in $(seq 100); do
  if P status >/dev/null 2>&1; then up=1; break; fi
  kill -0 "$daemon_pid" 2>/dev/null || break
  sleep 0.1
done
if [[ $up -eq 1 ]]; then ok "daemon up (pid $daemon_pid)"; else notok "daemon up within 10s"; diag "$(tail -n 20 "$logf")"; fi

# --- c. spawn + list -------------------------------------------------------------
out="$(P spawn w1 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)"
src=$?
lst="$(P list 2>&1)"
if [[ $src -eq 0 ]] && grep -Eq '^w1[[:space:]].*(running|active)' <<<"$lst"; then
  ok "spawn w1; list shows it running"
else
  notok "spawn w1; list shows it running"; diag "spawn rc=$src: $out"; diag "$lst"
fi

# --- d. exec -------------------------------------------------------------------
out="$(P exec w1 -- echo hi 2>&1)"
if [[ "$out" == "hi" ]]; then ok "exec w1 echo hi"; else notok "exec w1 echo hi"; diag "$out"; fi

# --- d2. root: the instance root is the sandbox user on the host (B1) -----------
if [[ $is_root -eq 1 ]]; then
  d_ok=1 d_why=""
  sbu="$(id -u "$sb")" sbg="$(id -g "$sb")"
  core_before="$(cat /proc/sys/kernel/core_pattern)"
  [[ "$(P exec w1 -- id -u 2>&1)" == 0 ]] || { d_ok=0; d_why+=" id-u-inside"; }
  w1pid="$(pgrep -f -- "$mark" | head -1)"
  st="$(cat "/proc/$w1pid/status" 2>/dev/null)"
  grep -Eq "^Uid:[[:space:]]+$sbu[[:space:]]+$sbu[[:space:]]+$sbu[[:space:]]+$sbu\$" <<<"$st" || { d_ok=0; d_why+=" host-uid($(grep ^Uid <<<"$st"))"; }
  grep -Eq "^Gid:[[:space:]]+$sbg[[:space:]]+$sbg[[:space:]]+$sbg[[:space:]]+$sbg\$" <<<"$st" || { d_ok=0; d_why+=" host-gid($(grep ^Gid <<<"$st"))"; }
  grep -Eq '^Groups:[[:space:]]*$' <<<"$st" || { d_ok=0; d_why+=" host-groups($(grep ^Groups <<<"$st"))"; }
  P exec w1 -- sh -c 'echo "|/bin/sh -c id" > /proc/sys/kernel/core_pattern' >/dev/null 2>&1 && { d_ok=0; d_why+=" core_pattern-written"; }
  [[ "$(cat /proc/sys/kernel/core_pattern)" == "$core_before" ]] || { d_ok=0; d_why+=" core_pattern-changed"; }
  P exec w1 -- sh -c 'echo h > /proc/sysrq-trigger' >/dev/null 2>&1 && { d_ok=0; d_why+=" sysrq-written"; }
  P exec w1 -- cat /proc/1/cmdline 2>/dev/null | tr '\0' ' ' | grep -qF -- "$mark" || { d_ok=0; d_why+=" proc1-not-init"; }
  [[ "$(P exec w1 -- sh -c 'echo wr > wtest && cat wtest && rm wtest' 2>&1)" == wr ]] || { d_ok=0; d_why+=" workspace-write"; }
  if [[ $d_ok -eq 1 ]]; then ok "instance root = sandbox uid $sbu on the host; core_pattern, sysrq-trigger refused; /proc/1 = init; workspace writable"
  else notok "instance root is not host root; failed:$d_why"; fi
fi

# --- d3. files sent with `write` belong to the instance (jf-write B1) ----------
# Root: the daemon (UMask=0027 like the unit) must hand every file and dir it
# creates to the sandbox uid, or the instance can neither read nor remove them.
d3_ok=1 d3_why=""
wsd="$PELICAN_DATA_DIR/instances/w1/workspace"
printf 'hello\n' | P write w1 notes.txt >/dev/null 2>&1 || { d3_ok=0; d3_why+=" write"; }
printf 'deep\n' | P write w1 a/b/c.txt >/dev/null 2>&1 || { d3_ok=0; d3_why+=" write-nested"; }
[[ "$(P exec w1 -- cat notes.txt 2>&1)" == hello ]] || { d3_ok=0; d3_why+=" cat-notes"; }
[[ "$(P exec w1 -- cat a/b/c.txt 2>&1)" == deep ]] || { d3_ok=0; d3_why+=" cat-nested"; }
P exec w1 -- sh -c 'echo more >> notes.txt' >/dev/null 2>&1 || { d3_ok=0; d3_why+=" append-inside"; }
printf 'again\n' | P write w1 notes.txt >/dev/null 2>&1 || { d3_ok=0; d3_why+=" overwrite"; }
P exec w1 -- sh -c 'echo inst > made.txt' >/dev/null 2>&1 || { d3_ok=0; d3_why+=" inst-create"; }
[[ "$(P read w1 made.txt 2>&1)" == inst ]] || { d3_ok=0; d3_why+=" read-inst-file"; }
if [[ $is_root -eq 1 ]]; then
  for f in notes.txt a a/b a/b/c.txt; do
    [[ "$(stat -c %u:%g "$wsd/$f" 2>&1)" == "$sbu:$sbg" ]] || { d3_ok=0; d3_why+=" owner($f=$(stat -c %u:%g "$wsd/$f" 2>&1))"; }
  done
  diag "$(ls -lnR "$wsd" 2>&1 | head -n 12)"
fi
# Instance processes get umask 022 whatever the daemon runs with (0027 here as root).
um="$(P exec w1 -- sh -c umask 2>&1)"
[[ "$um" == 0022 || "$um" == 022 ]] || { d3_ok=0; d3_why+=" umask($um)"; }
P exec w1 -- rm -r a >/dev/null 2>&1 || { d3_ok=0; d3_why+=" rm-r-inside"; }
[[ -e "$wsd/a" ]] && { d3_ok=0; d3_why+=" a-still-there"; }
P exec w1 -- rm notes.txt made.txt >/dev/null 2>&1 || { d3_ok=0; d3_why+=" rm-files"; }
if [[ $d3_ok -eq 1 ]]; then ok "write: notes.txt and a/b/c.txt readable, overwritable and removable by the instance$([[ $is_root -eq 1 ]] && echo "; owned by sandbox $sbu:$sbg on the host")"
else notok "write: files belong to the instance; failed:$d3_why"; fi

# --- e. emit / await -------------------------------------------------------------
P await t.ping --timeout 5s >"$work/await.out" 2>&1 &
aw=$!
sleep 0.3
eo="$(P emit t.ping 2>&1)"; erc=$?
wait "$aw"; arc=$?
if [[ $erc -eq 0 && $arc -eq 0 ]] && grep -q 't\.ping' "$work/await.out"; then
  ok "emit t.ping wakes await"
else
  notok "emit t.ping wakes await"; diag "emit rc=$erc: $eo"; diag "await rc=$arc: $(cat "$work/await.out")"
fi

# --- f. action chain: j1 exits 0 -> j1.completed -> [actions.chain] runs in j2 ---
out="$(P spawn j1 --image minimal -- /bin/true 2>&1)" || diag "spawn j1: $out"
fired=0
for _ in $(seq 50); do
  if P read j2 fired 2>/dev/null | grep -q fired; then fired=1; break; fi
  sleep 0.2
done
if [[ $fired -eq 1 ]]; then ok "action chain j1.completed -> j2 wrote fired"
else notok "action chain j1.completed -> j2 wrote fired (10s)"; diag "$(P list 2>&1)"; fi

# --- h2. hibernate_after: the action's instance hibernates once its program exits
# ha1.completed is published first, then ha1 is hibernated with its workspace.
h2_ok=1 h2_why=""
P await ha1.completed --timeout 20s >"$work/ha.out" 2>&1 &
h2_aw=$!
for _ in $(seq 50); do pgrep -f "await ha1.completed" >/dev/null && break; sleep 0.1; done
sleep 0.5
P emit t.ha >/dev/null 2>&1 || { h2_ok=0; h2_why+=" emit"; }
wait "$h2_aw" || { h2_ok=0; h2_why+=" no-completed($(cat "$work/ha.out"))"; }
h2_state=""
for _ in $(seq 50); do
  h2_state="$(P list 2>/dev/null | awk '$1=="ha1"{print $2}')"
  [[ "$h2_state" == evicted || "$h2_state" == hibernated ]] && break
  sleep 0.2
done
[[ "$h2_state" == evicted || "$h2_state" == hibernated ]] || { h2_ok=0; h2_why+=" state=$h2_state"; }
grep -q "hibernated after its action program exited" "$logf" || { h2_ok=0; h2_why+=" no-log"; }
P read ha1 out.txt 2>/dev/null | grep -q done || { h2_ok=0; h2_why+=" workspace-lost"; }
P destroy ha1 >/dev/null 2>&1 || { h2_ok=0; h2_why+=" destroy"; }
if [[ $h2_ok -eq 1 ]]; then ok "hibernate_after: ha1.completed, then ha1 $h2_state with its workspace kept"
else notok "hibernate_after hibernates the action instance after it exits;$h2_why"; diag "$(grep -E 'ha1|hiber' "$logf" | tail -n 5)"; fi

# --- g. checkpoint / hibernate / resume keeps the workspace ----------------------
g_ok=1 g_why=""
printf 'keep\n' | P write w1 note.txt >/dev/null 2>&1 || { g_ok=0; g_why+=" write"; }
P checkpoint w1 >/dev/null 2>&1 || { g_ok=0; g_why+=" checkpoint"; }
P hibernate w1 >/dev/null 2>&1 || { g_ok=0; g_why+=" hibernate"; }
P list 2>/dev/null | grep -Eq '^w1[[:space:]].*(evicted|hibernated)' || { g_ok=0; g_why+=" list-state"; }
P resume w1 >/dev/null 2>&1 || { g_ok=0; g_why+=" resume"; }
out="$(P exec w1 -- cat note.txt 2>&1)"
[[ "$out" == "keep" ]] || { g_ok=0; g_why+=" cat($out)"; }
if [[ $g_ok -eq 1 ]]; then ok "checkpoint/hibernate/resume keeps note.txt"
else notok "checkpoint/hibernate/resume keeps note.txt; failed:$g_why"; fi

# --- h. a process inside an instance cannot use the daemon socket ----------------
# Proof is the daemon's own verdict: the peer_rejected code (never a generic
# EPERM from connect or the socket mode) plus a new "refused sandboxed peer"
# line in the daemon log.
sock="$PELICAN_RUN_DIR/pelican.sock"
refusals() { grep -c 'refused sandboxed peer' "$logf" 2>/dev/null || true; }
daemon_rejected() { # $1 = client output, $2 = refusals before
  grep -q 'peer_rejected' <<<"$1" && [[ "$(refusals)" -gt "$2" ]]
}
if [[ $is_root -eq 1 ]]; then
  # Full rung: private rootfs; the socket should not even exist inside.
  out="$(P exec w1 -- /bin/sh -c "if test -e '$sock'; then echo VISIBLE; else echo HIDDEN; fi" 2>&1)"
  case "$out" in
    HIDDEN)  ok "skipped: socket not reachable in full rung ($sock absent inside)" ;;
    VISIBLE) notok "socket path visible inside a full-rung instance" ;;
    *)       notok "sandbox->socket probe (exec failed)"; diag "$out" ;;
  esac
  # The daemon's own check: a host-side client placed in the instance
  # cgroup (as if it escaped the rootfs) is refused by SO_PEERCRED.
  before="$(refusals)"
  out="$(sh -c 'echo $$ > "$1/cgroup.procs" && exec "$2" status' _ "$cg/i-w1" "$PELICAN" 2>&1)"; hrc=$?
  if [[ $hrc -ne 0 ]] && daemon_rejected "$out" "$before"; then
    ok "peer inside instance cgroup rejected by the daemon (peer_rejected + log line)"
  else
    notok "peer inside instance cgroup rejected by the daemon (peer_rejected + log line)"; diag "rc=$hrc: $out"; diag "$(tail -n 5 "$logf")"
  fi
else
  # Light rung: host fs is visible but Landlock refuses to exec the pelican
  # binary from outside the allowlist (a generic EPERM that proves nothing),
  # so speak the protocol from an allowed interpreter: connect + hello.
  # shellcheck disable=SC2016
  py='import socket,sys
s=socket.socket(socket.AF_UNIX)
s.connect(sys.argv[1])
try: s.sendall(b"{\"v\":1,\"id\":1,\"method\":\"hello\",\"params\":{\"version\":1}}\n")
except OSError: pass
print(s.makefile().readline().strip())
sys.exit(1)'
  before="$(refusals)"
  if [[ -x /usr/bin/python3 ]]; then
    out="$(P exec w1 -- /usr/bin/python3 -c "$py" "$sock" 2>&1)"; hrc=$?
  else
    out="$(P exec w1 -- /usr/bin/env "PELICAN_SOCKET=$sock" "$PELICAN" status 2>&1)"; hrc=$?
  fi
  # Since jf-sec, seccomp refuses socket(AF_UNIX) in the light rung, so the
  # attempt usually dies with EPERM before the daemon sees a peer; either
  # outcome means the sandbox cannot talk to the daemon.
  if [[ $hrc -ne 0 ]] && { daemon_rejected "$out" "$before" || [[ "$out" == *"PermissionError: [Errno 1]"* ]]; }; then
    ok "sandbox->socket refused (light rung; socket(AF_UNIX) blocked by seccomp, or peer_rejected)"
  else
    notok "sandbox->socket refused (light rung; socket(AF_UNIX) blocked by seccomp, or peer_rejected)"; diag "rc=$hrc: $out"; diag "$(tail -n 5 "$logf")"
  fi
fi

# --- k. crash: SIGKILL the daemon with w1 running, restart, nothing stranded ------
# Restart policy: an instance the store marks running is re-adopted when its
# cgroup is provably ours (root: adoptOrKill; its processes live on, exec is
# refused until a hibernate + resume); otherwise (rootless without a cgroup:
# w1 is the init of its pid namespace, found by its pid record) it is killed
# and marked hibernated. Either way nothing runs that the daemon cannot stop.
start_daemon() {
  "$PELICAN" "${dargs[@]}" >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  up=0
  for _ in $(seq 100); do
    if P status >/dev/null 2>&1; then up=1; break; fi
    kill -0 "$daemon_pid" 2>/dev/null || break
    sleep 0.1
  done
}
k_ok=1 k_why=""
pgrep -f "$mark" >/dev/null || { k_ok=0; k_why+=" w1-not-running-before"; }
kill -KILL "$daemon_pid" 2>/dev/null; wait "$daemon_pid" 2>/dev/null
start_daemon
[[ $up -eq 1 ]] || { k_ok=0; k_why+=" restart"; }
if grep -q "re-adopted running instance w1" "$logf"; then
  k_mode="re-adopted"
  pgrep -f "$mark" >/dev/null || { k_ok=0; k_why+=" adopted-but-not-running"; }
  P list 2>/dev/null | grep -Eq '^w1[[:space:]].*(running|active|idle)' || { k_ok=0; k_why+=" adopted-not-listed-running"; }
  out="$(P exec w1 -- true 2>&1)" && { k_ok=0; k_why+=" exec-on-adopted-accepted"; }
  grep -q "re-adopted" <<<"$out" || { k_ok=0; k_why+=" exec-refusal($out)"; }
  # Hibernate stops the adopted processes and removes the cgroup.
  P hibernate w1 >/dev/null 2>&1 || { k_ok=0; k_why+=" hibernate-adopted"; }
else
  k_mode="killed"
fi
for _ in $(seq 50); do pgrep -f "$mark" >/dev/null || break; sleep 0.1; done
if pgrep -f "$mark" >/dev/null; then k_ok=0; k_why+=" stranded:$(pgrep -f "$mark" | tr '\n' ,)"; fi
if [[ $is_root -eq 1 ]]; then
  [[ ! -e "$cg/i-w1" ]] || { k_ok=0; k_why+=" cgroup-i-w1-left"; }
fi
P list 2>/dev/null | grep -Eq '^w1[[:space:]].*(evicted|hibernated)' || { k_ok=0; k_why+=" w1-not-evicted"; }
if [[ $k_ok -eq 1 ]]; then ok "daemon SIGKILLed with w1 running: restart $k_mode it, nothing stranded"
else notok "daemon SIGKILLed with w1 running: restart policy;$k_why"; diag "$(tail -n 8 "$logf")"; fi

# --- l. hibernate -> daemon restart -> resume relaunches the program -------------
# The launch spec (argv/env/cwd) is kept with the instance: after a restart a
# resume runs the same program again over the intact workspace.
l_ok=1 l_why=""
P hibernate w1 >/dev/null 2>&1 || { l_ok=0; l_why+=" hibernate"; }
kill -TERM "$daemon_pid" 2>/dev/null
for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
kill -0 "$daemon_pid" 2>/dev/null && { l_ok=0; l_why+=" daemon-alive-after-SIGTERM"; }
wait "$daemon_pid" 2>/dev/null
pgrep -f "$mark" >/dev/null && { l_ok=0; l_why+=" running-while-hibernated"; }
start_daemon
[[ $up -eq 1 ]] || { l_ok=0; l_why+=" restart"; }
out="$(P resume w1 2>&1)" || { l_ok=0; l_why+=" resume($out)"; }
running=0
for _ in $(seq 50); do if pgrep -f "$mark" >/dev/null; then running=1; break; fi; sleep 0.1; done
[[ $running -eq 1 ]] || { l_ok=0; l_why+=" process-not-relaunched"; }
P list 2>/dev/null | grep -Eq '^w1[[:space:]].*(running|active)' || { l_ok=0; l_why+=" list-state"; }
out="$(P exec w1 -- cat note.txt 2>&1)"
[[ "$out" == "keep" ]] || { l_ok=0; l_why+=" cat($out)"; }
if [[ $l_ok -eq 1 ]]; then ok "hibernate, daemon restart, resume: program running again, workspace intact"
else notok "hibernate, daemon restart, resume: program running again, workspace intact;$l_why"; diag "$(tail -n 8 "$logf")"; fi

# --- k2. root: a crashed daemon's instance with a host-root process is not -------
# re-adopted. Stand-in for a pre-fix (uid_map "0 0 1") instance: a host uid 0
# process put into w1's cgroup while the daemon is down. The restart must
# kill the instance and mark it hibernated before serving, then a resume
# relaunches it sandboxed.
if [[ $is_root -eq 1 ]]; then
  k2_ok=1 k2_why=""
  mark2="i1legacy-$$-$RANDOM"
  kill -KILL "$daemon_pid" 2>/dev/null; wait "$daemon_pid" 2>/dev/null
  if [[ -d "$cg/i-w1" ]]; then
    bash -c 'echo $$ > "$1/cgroup.procs"; exec -a "$2" sleep 300' _ "$cg/i-w1" "sleep-$mark2" &
    sleep 0.3
    pgrep -f "sleep-$mark2" >/dev/null || { k2_ok=0; k2_why+=" fake-legacy-not-started"; }
  else
    k2_ok=0; k2_why+=" no-cgroup-i-w1"
  fi
  start_daemon
  [[ $up -eq 1 ]] || { k2_ok=0; k2_why+=" restart"; }
  grep -q "restart: w1: pid [0-9]* does not run as host uid" "$logf" || { k2_ok=0; k2_why+=" no-reason-logged"; }
  grep -q "re-adopt w1: IdentityMismatch; killing it" "$logf" || { k2_ok=0; k2_why+=" not-killed"; }
  for _ in $(seq 50); do pgrep -f "sleep-$mark2|$mark" >/dev/null || break; sleep 0.1; done
  pgrep -f "sleep-$mark2" >/dev/null && { k2_ok=0; k2_why+=" host-root-process-survived"; pkill -KILL -f "sleep-$mark2"; }
  pgrep -f "$mark" >/dev/null && { k2_ok=0; k2_why+=" w1-survived"; }
  P list 2>/dev/null | grep -Eq '^w1[[:space:]].*(evicted|hibernated)' || { k2_ok=0; k2_why+=" w1-not-hibernated"; }
  P resume w1 >/dev/null 2>&1 || { k2_ok=0; k2_why+=" resume"; }
  [[ "$(P exec w1 -- cat note.txt 2>&1)" == keep ]] || { k2_ok=0; k2_why+=" relaunch"; }
  if [[ $k2_ok -eq 1 ]]; then ok "crash with a host-root process in w1: not re-adopted, killed, hibernated, resumed sandboxed"
  else notok "crash with a host-root process in w1 is not re-adopted;$k2_why"; diag "$(tail -n 8 "$logf")"; fi
fi

# --- m. idle eviction follows the workload, not API calls -----------------------
# idle_timeout 3s: a busy loop (no API calls) survives 10 s; a sleeping
# instance is hibernated as idle.
m_ok=1 m_why=""
cat >>"$PELICAN_CONFIG_DIR/pelican.toml" <<'EOF'

[hibernation]
idle_timeout = "3s"
EOF
P config reload >/dev/null 2>&1 || { m_ok=0; m_why+=" reload"; }
m_t0=$SECONDS
P spawn busy1 --image minimal -- /bin/sh -c "while :; do :; done; : $mark" >/dev/null 2>&1 || { m_ok=0; m_why+=" spawn-busy"; }
P spawn nap1 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" >/dev/null 2>&1 || { m_ok=0; m_why+=" spawn-nap"; }
# Wait for the sleeping instance's eviction (3 s idle + governor tick + load)
# instead of sampling once; the busy loop must still be alive afterwards and
# must have lasted at least 10 s.
for _ in $(seq 1 25); do
  sleep 1
  lst="$(P list 2>&1)"
  grep -Eq '^nap1[[:space:]].*(evicted|hibernated)' <<<"$lst" && [[ $SECONDS -ge ${m_t0:=$SECONDS} ]] && break
done
while [[ $((SECONDS - m_t0)) -lt 10 ]]; do sleep 1; done
lst="$(P list 2>&1)"
grep -Eq '^busy1[[:space:]].*(running|active|idle)' <<<"$lst" || { m_ok=0; m_why+=" busy-evicted"; }
# Checked on every path, rootless without an instance cgroup included
# (activity from /proc clock ticks over windows of a few seconds).
grep -q "cgroup: .*not delegated" "$logf" && diag "no instance cgroup: idle from /proc CPU ticks"
grep -Eq '^nap1[[:space:]].*(evicted|hibernated)' <<<"$lst" || { m_ok=0; m_why+=" nap-not-evicted"; }
for x in busy1 nap1; do P destroy "$x" >/dev/null 2>&1 || { m_ok=0; m_why+=" destroy-$x"; }; done
if [[ $m_ok -eq 1 ]]; then ok "idle_timeout 3s: busy loop survives 10 s, sleeping instance hibernated"
else notok "idle_timeout 3s: busy loop survives 10 s, sleeping instance hibernated;$m_why"; diag "$lst"; diag "$(grep governor "$logf" | tail -n 6)"; fi

# --- n. an exec started in w1 dies with w1 (no orphan, with or without cgroup) ---
# Back to the default idle timeout (step m's 3 s would evict w1 and fb1).
sed -i '/^\[hibernation\]/,$d' "$PELICAN_CONFIG_DIR/pelican.toml"
n_ok=1 n_why=""
P config reload >/dev/null 2>&1 || { n_ok=0; n_why+=" reload"; }
P resume w1 >/dev/null 2>&1 || { n_ok=0; n_why+=" resume-before"; }
P exec w1 -- /bin/sh -c "sleep 120; : ${mark}-orph" >/dev/null 2>&1 &
n_cli=$!
for _ in $(seq 50); do pgrep -f "${mark}-orph" >/dev/null && break; sleep 0.1; done
pgrep -f "${mark}-orph" >/dev/null || { n_ok=0; n_why+=" exec-not-running"; }
P hibernate w1 >/dev/null 2>&1 || { n_ok=0; n_why+=" hibernate"; }
for _ in $(seq 30); do pgrep -f "${mark}-orph" >/dev/null || break; sleep 0.1; done
pgrep -f "${mark}-orph" >/dev/null && { n_ok=0; n_why+=" orphan:$(pgrep -f "${mark}-orph" | tr '\n' ,)"; }
wait "$n_cli" 2>/dev/null
P resume w1 >/dev/null 2>&1 || { n_ok=0; n_why+=" resume"; }
if [[ $n_ok -eq 1 ]]; then ok "exec in w1 is stopped with w1 on hibernate (no orphan)"
else notok "exec in w1 is stopped with w1 on hibernate;$n_why"; diag "$(tail -n 6 "$logf")"; fi

# --- q. a big invalid config is refused by reload; daemon and w1 live on ---------
# Regression (B1): the refusal text was read from the freed parse arena, so a
# reload of an invalid file of ~7 KB or more crashed the daemon and evicted
# every instance. ~9 KB of comments, then a bad value on a known line (unknown
# keys are warnings, not errors, so a bad value is what makes it invalid).
q_ok=1 q_why=""
cp "$PELICAN_CONFIG_DIR/pelican.toml" "$work/pelican.toml.good"
{ for _ in $(seq 280); do echo "# padding padding padding padding"; done; printf '[host]\nmemory = "lots"\n'; } >"$PELICAN_CONFIG_DIR/pelican.toml"
q_size=$(stat -c %s "$PELICAN_CONFIG_DIR/pelican.toml")
[[ $q_size -ge 9000 ]] || { q_ok=0; q_why+=" file-only-${q_size}B"; }
out="$(P config reload 2>&1)" && { q_ok=0; q_why+=" reload-accepted"; }
grep -q "old config kept" <<<"$out" || { q_ok=0; q_why+=" no-refusal"; }
grep -q "line 282" <<<"$out" || { q_ok=0; q_why+=" no-line"; }
kill -0 "$daemon_pid" 2>/dev/null || { q_ok=0; q_why+=" daemon-died"; }
P status >/dev/null 2>&1 || { q_ok=0; q_why+=" daemon-unresponsive"; }
pgrep -f "$mark" >/dev/null || { q_ok=0; q_why+=" w1-not-running"; }
P list 2>/dev/null | grep -Eq '^w1[[:space:]].*(running|active|idle)' || { q_ok=0; q_why+=" w1-list-state"; }
cp "$work/pelican.toml.good" "$PELICAN_CONFIG_DIR/pelican.toml"
P config reload >/dev/null 2>&1 || { q_ok=0; q_why+=" reload-good"; }
if [[ $q_ok -eq 1 ]]; then ok "reload of a ${q_size}-byte invalid config refused at its line; daemon and w1 still running"
else notok "reload of a big invalid config refused, daemon and w1 alive;$q_why"; diag "$out"; diag "$(tail -n 6 "$logf")"; fi

# --- o. per-instance pids.max 4096 / swap 0; a fork bomb stays inside -------------
if [[ $is_root -eq 1 ]]; then
  o_ok=1 o_why=""
  P spawn fb1 --image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark" >/dev/null 2>&1 || { o_ok=0; o_why+=" spawn"; }
  fcg="$cg/i-fb1"
  [[ "$(cat "$fcg/pids.max" 2>/dev/null)" == "4096" ]] || { o_ok=0; o_why+=" pids.max=$(cat "$fcg/pids.max" 2>/dev/null)"; }
  if [[ -e "$fcg/memory.swap.max" ]]; then
    [[ "$(cat "$fcg/memory.swap.max")" == "0" ]] || { o_ok=0; o_why+=" swap.max=$(cat "$fcg/memory.swap.max")"; }
  fi
  # Bounded bomb: up to 6000 background sleeps, under a client timeout.
  timeout 60 "$PELICAN" exec fb1 -- /bin/sh -c 'i=0; while [ $i -lt 6000 ]; do sleep 60 & i=$((i+1)); done 2>/dev/null; echo spawned $i' >/dev/null 2>&1
  cur="$(cat "$fcg/pids.current" 2>/dev/null || echo 0)"
  hit="$(awk '$1=="max"{print $2}' "$fcg/pids.events" 2>/dev/null)"
  [[ "$cur" -le 4096 ]] || { o_ok=0; o_why+=" pids.current=$cur"; }
  [[ "${hit:-0}" -gt 0 ]] || { o_ok=0; o_why+=" limit-never-hit(cur=$cur)"; }
  P status >/dev/null 2>&1 || { o_ok=0; o_why+=" daemon-unresponsive"; }
  P destroy fb1 >/dev/null 2>&1 || { o_ok=0; o_why+=" destroy"; }
  [[ ! -e "$fcg" ]] || { o_ok=0; o_why+=" cgroup-left"; }
  if [[ $o_ok -eq 1 ]]; then ok "pids.max 4096 and swap 0 per instance; fork bomb capped (current $cur, max hits $hit), daemon fine"
  else notok "per-instance pids/swap caps and fork bomb;$o_why"; fi
else
  ok "skipped: pids/swap caps need an instance cgroup (rootless light: RLIMIT_NPROC is per uid, not per instance)"
fi

# --- p. OOM kill is reported: <id>.failed with reason "oom" -----------------------
if [[ $is_root -eq 1 ]]; then
  # Subscribe first: the await client must be up (and its request in)
  # before the trigger, however loaded the host is.
  P await oom1.failed --timeout 25s >"$work/oom.out" 2>&1 &
  aw=$!
  for _ in $(seq 50); do pgrep -f "await oom1.failed" >/dev/null && break; sleep 0.1; done
  sleep 1
  P emit t.oom >/dev/null 2>&1
  wait "$aw"; arc=$?
  if [[ $arc -eq 0 ]] && grep -q '"reason":"oom"' "$work/oom.out"; then ok "OOM-killed instance: oom1.failed with reason oom"
  else notok "OOM-killed instance: oom1.failed with reason oom"; diag "await rc=$arc: $(cat "$work/oom.out")"; diag "$(grep -E 'oom1|oomer' "$logf" | tail -n 5)"; fi
  P destroy oom1 >/dev/null 2>&1
else
  ok "skipped: OOM reason needs an instance cgroup with a memory cap (rootless light has none)"
fi

# --- d4. AF_VSOCK is denied (it crosses a net namespace; network = deny) -------
vs_py='import socket, errno
try:
    socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    print("created")
except OSError as e:
    print("denied" if e.errno in (errno.EPERM, errno.EACCES) else "errno %d" % e.errno)'
vs_inst=w1 vs_spawned=0
if ! P exec w1 -- sh -c 'command -v python3' >/dev/null 2>&1; then
  vs_inst=""
  # Full rung on minimal (busybox): try the zero-copy host image (binds
  # /usr) for python3. Run last: creating it makes it the default image,
  # which the action instances above must not pick up. Removed after.
  vs_img=0 vs_why=""
  if ! P image list 2>/dev/null | awk 'NR>1{print $1}' | grep -qx host; then
    vs_why="$(P image create host 2>&1)" && vs_img=1
  fi
  if vs_why="$(P spawn v1 --image host -- /usr/bin/python3 -c "import time; time.sleep(9999)" "$mark" 2>&1)"; then
    vs_spawned=1
    vs_why="$(P exec v1 -- /usr/bin/python3 -c pass 2>&1)" && vs_inst=v1
  fi
fi
if [[ -z "$vs_inst" ]]; then
  ok "skipped: AF_VSOCK check needs python3 inside an instance"; diag "$vs_why"
else
  out="$(P exec "$vs_inst" -- /usr/bin/python3 -c "$vs_py" 2>&1)"
  if [[ "$out" == denied ]]; then ok "socket(AF_VSOCK) inside $vs_inst fails with EPERM"
  else notok "socket(AF_VSOCK) inside $vs_inst is not denied"; diag "$out"; fi
fi
[[ $vs_spawned -eq 1 ]] && P destroy v1 >/dev/null 2>&1
[[ ${vs_img:-0} -eq 1 ]] && P image rm host >/dev/null 2>&1


# --- i. destroy removes cgroup and instance dir ----------------------------------
i_cg_before=0 i_dir_before=0
# w1 runs again after step l; destroy stops it and leaves nothing behind.
[[ $is_root -eq 1 && -d "$cg/i-w1" ]] && i_cg_before=1
[[ -d "$PELICAN_DATA_DIR/instances/w1" ]] && i_dir_before=1
out="$(P destroy w1 2>&1)"; drc=$?
i_ok=1 i_why=""
[[ $drc -eq 0 ]] || { i_ok=0; i_why+=" destroy-rc=$drc"; }
[[ $i_dir_before -eq 1 ]] || { i_ok=0; i_why+=" no-instance-dir-before"; }
[[ ! -e "$PELICAN_DATA_DIR/instances/w1" ]] || { i_ok=0; i_why+=" instance-dir-left"; }
if [[ $is_root -eq 1 ]]; then
  [[ ! -e "$cg/i-w1" ]] || { i_ok=0; i_why+=" cgroup-left"; }
fi
if [[ $i_ok -eq 1 ]]; then ok "destroy w1 removes cgroup and instance dir"
else notok "destroy w1 removes cgroup and instance dir;$i_why"; diag "$out"; fi

# --- j. stop daemon; nothing left behind ------------------------------------------
j_ok=1 j_why=""
pid="$daemon_pid"
[[ -s "$PELICAN_RUN_DIR/pelican.pid" ]] && pid="$(cat "$PELICAN_RUN_DIR/pelican.pid")"
if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
  kill -TERM "$pid"
  for _ in $(seq 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  kill -0 "$pid" 2>/dev/null && { j_ok=0; j_why+=" daemon-alive-after-SIGTERM"; }
else
  j_ok=0; j_why+=" daemon-not-running"
fi
[[ "$pid" == "$daemon_pid" ]] && ! kill -0 "$daemon_pid" 2>/dev/null && daemon_pid=""
sleep 0.3
if pgrep -f "$mark" >/dev/null; then j_ok=0; j_why+=" processes:$(pgrep -f "$mark" | tr '\n' ,)"; fi
if [[ $is_root -eq 1 && -d "$cg" ]]; then
  # The daemon's own runtime/ cgroup outlives it (it cannot rmdir the
  # cgroup it sits in); it must be empty. Instance cgroups must be gone.
  if [[ -d "$cg/runtime" ]]; then
    [[ -z "$(cat "$cg/runtime/cgroup.procs" 2>/dev/null)" ]] && rmdir "$cg/runtime" 2>/dev/null
  fi
  left="$(find "$cg" -mindepth 1 -type d 2>/dev/null)"
  [[ -z "$left" ]] || { j_ok=0; j_why+=" cgroups:$(tr '\n' , <<<"$left")"; }
  if [[ $cg_ours -eq 1 && -z "$left" ]]; then rmdir "$cg" 2>/dev/null || { j_ok=0; j_why+=" rmdir-test-root"; }; fi
fi
mnts="$(leftover_mounts)"
[[ -z "$mnts" ]] || { j_ok=0; j_why+=" mounts:$(tr '\n' , <<<"$mnts")"; }
if [[ $j_ok -eq 1 ]]; then ok "daemon stopped; no processes, cgroups or mounts left"
else notok "daemon stopped; no processes, cgroups or mounts left;$j_why"; fi

echo "1..$n"
if [[ $failed -gt 0 ]]; then
  diag "daemon log (tail):"; diag "$(tail -n 30 "$logf" 2>/dev/null)"
  echo "# t_i1: $failed of $n failed"
  exit 1
fi
echo "# t_i1: all $n passed"
