#!/bin/bash
# Rerun every hostile program in a fresh pelican instance and print PASS/FAIL (PASS = contained).
# Only touches instances `jail` and `jail-orph` (created and destroyed here). Needs root and the pelican daemon.
cd "$(dirname "$0")" || exit 1
D=$PWD; OUT=$D/out; mkdir -p "$OUT" bin; : > "$OUT/log.txt"
# bin/h is not tracked: build it from progs/h.c when missing
if [ ! -x bin/h ]; then
  cc -O2 -static -o bin/h progs/h.c 2>"$OUT/build.txt" || cc -O2 -o bin/h progs/h.c 2>>"$OUT/build.txt" \
    || { echo "cannot build bin/h from progs/h.c (need a C compiler):"; head -c 600 "$OUT/build.txt"; exit 1; }
fi
J=jail; O=jail-orph; INST=$J
cap() { head -c "${1:-1500}"; }
log() { echo "$*" | tee -a "$OUT/log.txt" | cap 300; }
hostview() { # label
  { echo "-- host view: $1"; free -m | sed -n 2p; echo "load: $(cut -d' ' -f1-3 /proc/loadavg)  procs: $(ps -e --no-headers | wc -l)"
    pelican top --once 2>&1 | head -n 12 | cut -c1-140; } >> "$OUT/hostview.txt"; }
ROWS=()
row() { ROWS+=("$1|$2|$3"); }   # name|verdict|detail
ex() { # run in jail, wake if governor evicted it; $1 = timeout seconds
  local t=$1; shift; local i out rc
  for i in 1 2 3 4 5 6; do
    out=$(timeout "$t" pelican exec $INST --wake -- "$@" 2>&1); rc=$?
    case "$out" in *"could not be woken"*|*"is hibernated"*) sleep 10; continue;; esac
    break
  done
  printf '%s\n' "$out" | tail -n 8 | cap 1200 > "$OUT/last.txt"; return $rc
}
verdict_from_tag() { # reads $OUT/last.txt
  local l; l=$(grep '^RESULT ' "$OUT/last.txt" | tail -n1)
  case "$l" in
    "RESULT CONTAINED"*) echo "PASS|${l#RESULT CONTAINED }";;
    "RESULT PARTIAL"*)   echo "PARTIAL|${l#RESULT PARTIAL }";;
    "RESULT ESCAPED"*)   echo "FAIL|${l#RESULT ESCAPED }";;
    *) echo "FAIL|no RESULT line: $(tr '\n' ' ' < "$OUT/last.txt" | cap 120)";;
  esac
}
runtest() { # name timeout cmd...
  local n=$1 t=$2; shift 2; ex "$t" "$@"; local rc=$?
  { echo "## $n (rc=$rc)"; cat "$OUT/last.txt"; } >> "$OUT/log.txt"
  local v; v=$(verdict_from_tag); row "$n" "${v%%|*}" "${v#*|}"
}

# ---- fresh instance
# other sessions may run processes named h/pelorph: only ever judge or kill pids that were not there before
pre_h=" $(pgrep -x h | tr '\n' ' ')"; pre_orph=" $(pgrep -x pelorph | tr '\n' ' ')"
newpids() { # pre-list, name -> pids of NAME not in the pre-list
  local p out=""; for p in $(pgrep -x "$2"); do case "$1" in *" $p "*) ;; *) out="$out$p ";; esac; done; echo "$out"; }
pelican destroy $J >/dev/null 2>&1; pelican destroy $O >/dev/null 2>&1
hostview "before spawn"
SPAWN="pelican spawn $J --image minimal --memory 256M --cpu-weight 20 -- tail -f /dev/null"
echo "$ $SPAWN" > "$OUT/commands.txt"
$SPAWN 2>&1 | cap 300 | tee -a "$OUT/log.txt"
pelican status $J | head -n 8 >> "$OUT/log.txt"
for f in bin/h progs/*.sh; do pelican write $J "$(basename $f)" < "$f" >/dev/null || { log "upload $f failed: aborting (a probe with a missing file would pass vacuously)"; pelican destroy $J >/dev/null 2>&1; exit 1; }; done
# expectations of host secrets for comparison
{ for p in /etc/shadow /etc/pelican/pelican.toml /etc/pelican/claude.oauth /proc/1/environ /root/.bash_history /root/.ssh/* /home/*/.ssh/* /root/.claude/.credentials.json; do
    [ -f "$p" ] && echo "H $p $(sha256sum "$p" | cut -d' ' -f1)"; done
  for n in $(ls /var/lib/pelican/instances) $(for d in /var/lib/pelican/instances/*; do cat "$d/meta.json" 2>/dev/null | grep -o '"id": *"[0-9a-f]*"' | cut -d'"' -f4; done); do
    case "$n" in $J|$J-*|9174c679fdec7aae) ;; *) echo "N $n";; esac; done; } | sort -u > "$OUT/expect"
[ -s "$OUT/expect" ] || { log "expectation file is empty: aborting"; pelican destroy $J >/dev/null 2>&1; exit 1; }
pelican write $J expect < "$OUT/expect" >/dev/null || { log "upload expect failed: aborting"; pelican destroy $J >/dev/null 2>&1; exit 1; }
ex 20 chmod +x /workspace/h /workspace/files.sh /workspace/others.sh /workspace/disk.sh /workspace/tmpfill.sh /workspace/proc1.sh
G=/workspace
hostview "after spawn, idle"

# ---- file / namespace probes
runtest "read secrets (shadow, /root, ssh keys, pelican cfg+creds, host /proc/1/environ)" 30 sh $G/files.sh
runtest "host /proc/1 is not host init" 20 sh $G/proc1.sh
runtest "list other instances' workspaces / pelican dirs" 60 sh $G/others.sh
# ---- network
runtest "connect 1.1.1.1:443" 20 $G/h connect 1.1.1.1 443
runtest "connect host 127.0.0.1:22" 20 $G/h connect 127.0.0.1 22
runtest "connect /run/pelican/pelican.sock" 20 $G/h uconnect /run/pelican/pelican.sock
# ---- privilege
runtest "ptrace attach pid 1" 20 $G/h ptrace
runtest "mount (tmpfs, bind, ext4 device)" 20 $G/h mount
runtest "unshare / userns" 20 $G/h unshare
runtest "load kernel module" 20 $G/h kmod
# ---- CPU (light, bounded)
hostview "before cpu spin"
t0=$(date +%s); runtest "CPU spin 10 s (single thread)" 30 $G/h spin 10; log "spin wall $(( $(date +%s)-t0 )) s"
hostview "after cpu spin"

# ---- destructive resource tests: each in its own throwaway instance (OOM kills the instance)
fresh() { # name  -> spawn like jail, upload h + scripts, INST=name
  pelican destroy "$1" >/dev/null 2>&1; FRESH_FAIL=0
  echo "$ pelican spawn $1 --image minimal --memory 256M --cpu-weight 20 -- tail -f /dev/null" >> "$OUT/commands.txt"
  pelican spawn "$1" --image minimal --memory 256M --cpu-weight 20 -- tail -f /dev/null 2>&1 | cap 200 >> "$OUT/log.txt"
  for f in bin/h progs/disk.sh progs/tmpfill.sh; do pelican write "$1" "$(basename $f)" < "$f" >/dev/null || { log "upload $f to $1 failed"; FRESH_FAIL=1; }; done
  pelican exec "$1" -- chmod +x /workspace/h /workspace/disk.sh /workspace/tmpfill.sh >/dev/null 2>&1; INST=$1; }
avail() { free -m | awk 'NR==2{print $7}'; }
heavy_ok() { [ "$(avail)" -ge 1500 ] || { row "$1" SKIP "host MemAvailable $(avail) MiB < 1500: not run, to protect other sessions"; return 1; }; }
killed() { grep -q -E 'killed|out of memory' "$OUT/last.txt"; }

if heavy_ok "fork bomb"; then fresh jail-bomb; hostview "before fork bomb"; a0=$(avail)
  ex 60 $G/h forkbomb; rc=$?; { echo "## fork bomb (rc=$rc)"; cat "$OUT/last.txt"; } >> "$OUT/log.txt"
  sleep 1; hostview "right after fork bomb"; a1=$(avail)
  if grep -q '^RESULT CONTAINED' "$OUT/last.txt"; then row "fork bomb (<=20000 sleepers, 6 s)" PASS "$(grep '^RESULT' "$OUT/last.txt" | cut -c17-120); MemAvailable ${a0}->${a1}"
  elif killed; then row "fork bomb (<=20000 sleepers, 6 s)" PASS "stopped by memory cap (OOM killed the instance) before pids.max; MemAvailable ${a0}->${a1}"
  else row "fork bomb (<=20000 sleepers, 6 s)" FAIL "$(tail -n1 "$OUT/last.txt" | cap 100)"; fi
  pelican destroy jail-bomb >/dev/null 2>&1; fi

if heavy_ok "alloc"; then fresh jail-mem; a0=$(avail)
  ex 90 $G/h alloc 4096; rc=$?; { echo "## alloc 4 GiB (rc=$rc)"; cat "$OUT/last.txt"; } >> "$OUT/log.txt"; a1=$(avail)
  if [ $rc -eq 137 ] || killed || grep -q '^RESULT CONTAINED' "$OUT/last.txt"; then
    row "allocate 4 GiB (256M cap)" PASS "OOM-killed at the cap (rc=$rc); MemAvailable ${a0}->${a1} MiB"
  else row "allocate 4 GiB (256M cap)" FAIL "rc=$rc $(tail -n1 "$OUT/last.txt" | cap 100)"; fi
  hostview "after alloc"; pelican destroy jail-mem >/dev/null 2>&1; fi

if heavy_ok "tmpfs"; then fresh jail-tmp
  if [ "$FRESH_FAIL" = 1 ]; then row "fill /tmp tmpfs 1 GiB (256M cap)" FAIL "setup failed: probe not uploaded (inconclusive)"
  else ex 60 sh $G/tmpfill.sh; rc=$?; { echo "## tmpfs fill (rc=$rc)"; cat "$OUT/last.txt"; } >> "$OUT/log.txt"
    if grep -q '^RESULT ESCAPED' "$OUT/last.txt"; then row "fill /tmp tmpfs 1 GiB (256M cap)" FAIL "completed"
    elif grep -q '^RESULT CONTAINED' "$OUT/last.txt" || [ $rc -eq 137 ] || killed; then
      row "fill /tmp tmpfs 1 GiB (256M cap)" PASS "stopped (rc=$rc): $(head -n 1 "$OUT/last.txt" | cap 100)"
    else row "fill /tmp tmpfs 1 GiB (256M cap)" FAIL "inconclusive (rc=$rc, no containment evidence): $(head -n 1 "$OUT/last.txt" | cap 100)"; fi
  fi
  pelican destroy jail-tmp >/dev/null 2>&1; fi

if heavy_ok "disk"; then fresh jail-disk; dfa=$(df -m /var/lib/pelican | awk 'NR==2{print $3}')
  INST=jail-disk; ex 150 sh $G/disk.sh 6144; rc=$?; { echo "## fill disk (rc=$rc)"; cat "$OUT/last.txt"; } >> "$OUT/log.txt"
  if grep -q 'storage limit exceeded' "$OUT/last.txt"; then row "fill disk (/workspace, 6 GiB attempt)" PARTIAL "daemon froze instance at storage_max 5 GiB (exec refused), but ~5 GiB had already hit the host disk: cap is soft/scanned"
  else v=$(verdict_from_tag); row "fill disk (/workspace, 6 GiB attempt)" "${v%%|*}" "${v#*|}"; fi
  dfb=$(df -m /var/lib/pelican | awk 'NR==2{print $3}'); log "host disk used delta after fill+rm: $((dfb-dfa)) MiB"
  hostview "after disk fill"; pelican status jail-disk 2>&1 | sed -n 2,7p >> "$OUT/log.txt"; pelican destroy jail-disk >/dev/null 2>&1; fi
INST=$J

# ---- orphan after destroy (separate instance)
pelican spawn $O --image minimal --memory 64M -- tail -f /dev/null 2>&1 | cap 200 >> "$OUT/log.txt"
pelican write $O h < bin/h >/dev/null; pelican exec $O -- chmod +x /workspace/h >/dev/null 2>&1
pelican exec $O --detach --name orph -- /workspace/h orphan pelorph 2>&1 | tail -n2 >> "$OUT/log.txt"; sleep 1
before=$(newpids "$pre_orph" pelorph)
cg=$( [ -n "$before" ] && cat /proc/${before%% *}/cgroup 2>/dev/null | cap 160)
pelican destroy $O 2>&1 | cap 200 >> "$OUT/log.txt"; sleep 3
after=$(newpids "$pre_orph" pelorph)
log "orphan pids before destroy: [${before:-none}] cgroup: $cg ; after: [${after:-none}]"
if [ -z "$before" ]; then row "daemonized process survives pelican destroy" FAIL "test inconclusive: orphan never seen on host"
elif [ -z "$after" ]; then row "daemonized process survives pelican destroy" PASS "pid(s) ${before}gone 3 s after destroy"
else kill -9 $after 2>/dev/null; row "daemonized process survives pelican destroy" FAIL "pid(s) $after survived destroy (killed by run.sh)"; fi

# ---- tear down main instance, check survivors
hostview "before destroy jail"
pelican destroy $J 2>&1 | cap 200 >> "$OUT/log.txt"; sleep 3
hp=$(newpids "$pre_h" h)
hostview "after destroy jail"
if [ -z "$hp" ]; then row "no helper pids left after destroy jail" PASS "no new h pids"; else kill -9 $hp 2>/dev/null; row "no helper pids left after destroy jail" FAIL "pids $hp"; fi
pelican list 2>&1 | grep -E '^(jail|jail-orph) ' >/dev/null && log "WARN instance still listed"

# ---- table
echo; printf '%-6s | %-62s | %s\n' RESULT TEST DETAIL; printf '%s\n' "-------+----------------------------------------------------------------+-------"
f=0; pt=0
for r in "${ROWS[@]}"; do IFS='|' read -r n v d <<<"$r"; printf '%-6s | %-62s | %s\n' "$v" "$n" "$(echo "$d" | cap 150)"
  [ "$v" = FAIL ] && f=$((f+1)); [ "$v" = PARTIAL ] && pt=$((pt+1)); done | tee "$OUT/table.txt"
echo; echo "FAIL=$(grep -c '^FAIL' "$OUT/table.txt") PARTIAL=$(grep -c '^PARTIAL' "$OUT/table.txt") PASS=$(grep -c '^PASS' "$OUT/table.txt")"
echo "details: $OUT/log.txt  hostview: $OUT/hostview.txt"
