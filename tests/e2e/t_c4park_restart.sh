#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# c4-park: a daemon restarted in each gap of the park protocol (marker
# fsynced -> freeze -> ... -> thaw -> unlink) finds the right state.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_c4park_restart.sh   # as root
#
#   G1 killed while parked, parking on: taken back parked; exec (re-adopted:
#      refused) does not wake it, resume does.
#   G2 marker on disk, group not frozen (killed between marker and freeze,
#      or between thaw and unlink): marker dropped, not parked.
#   G3 killed while parked, restarted with parking off: taken back, then
#      woken cleanly (thawed, marker gone).
#   G4 parked and storage-frozen, restarted with parking off: park lets go
#      but the group stays frozen until storage releases it, then thaws.
# Root only (needs a cgroup tree it owns); SKIP otherwise.
# Creates: mktemp dir, cgroup /sys/fs/cgroup/pelican-test-c4park-rs-<pid>,
# user ptc4prs<pid>; removes exactly those.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_c4park_restart: no binary at $PELICAN" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "1..0 # SKIP root only"; exit 0; }
[[ -w /sys/fs/cgroup ]] || { echo "1..0 # SKIP no writable cgroup2"; exit 0; }

work="$(mktemp -d /tmp/pelican-c4park-rs-XXXX)"; chmod 755 "$work"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
cg_base="/sys/fs/cgroup/pelican-test-c4park-rs-$$"
sb="ptc4prs$$"; sb="${sb:0:31}"; sb_created=0 daemon_pid=""
n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 60 "$PELICAN" "$@"; }
kill_daemon() { # SIGKILL: no shutdown path runs, instances live on
  [[ -n "$daemon_pid" ]] || return 0
  kill -KILL "$daemon_pid" 2>/dev/null; wait "$daemon_pid" 2>/dev/null; daemon_pid=""
}
stop_daemon() {
  [[ -n "$daemon_pid" ]] || return 0
  kill -TERM "$daemon_pid" 2>/dev/null
  for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  kill_daemon
}
cleanup() {
  stop_daemon
  if [[ -d "$cg_base" ]]; then
    local d
    while IFS= read -r d; do echo 0 >"$d/cgroup.freeze" 2>/dev/null; echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$cg_base" -depth -type d)
    sleep 0.3
    while IFS= read -r d; do for _ in $(seq 20); do [[ -s "$d/cgroup.procs" ]] || break; sleep 0.1; done; rmdir "$d" 2>/dev/null; done < <(find "$cg_base" -depth -type d)
  fi
  local m
  while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then kill_uid "$sb"; sleep 0.2; userdel "$sb" 2>/dev/null || echo "t_c4park_restart: could not delete $sb" >&2; fi
}
trap cleanup EXIT
useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd"; exit 1; }
sb_created=1

export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR" "$PELICAN_DATA_DIR"
write_config() { # $1 = park_after ("" = parking off)
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[host]
memory = "256MiB"

[runtime]
max_active_instances = 6

[instance]
memory_min = "16MiB"
memory_default = "64MiB"
memory_max = "64MiB"

[hibernation]
idle_timeout = "10m"

[governor]
${1:+park_after = \"$1\"}

[security]
sandbox_user = "$sb"
EOF
}
logf="$work/daemon-c4park-restart.log"
start_daemon() {
  echo "# ---- daemon start $1" >>"$logf"
  "$PELICAN" daemon --foreground --cgroup-root "$cg_base" >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 100); do P status >/dev/null 2>&1 && return 0; kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  return 1
}
grp() { find "$cg_base" -maxdepth 2 -type d -name "i-$1" 2>/dev/null | head -1; }
freeze_of() { local g; g="$(grp p1)"; [[ -n $g ]] && cat "$g/cgroup.freeze" || echo none; }
state_of() { P status p1 2>/dev/null | awk '/^state:/ {print $2}'; }
wait_state() { for _ in $(seq $(($2 * 10))); do [[ "$(state_of)" == "$1" ]] && return 0; sleep 0.1; done; return 1; }
mk="$PELICAN_DATA_DIR/instances/p1/park-frozen"
smk="$PELICAN_DATA_DIR/instances/p1/storage-frozen"
since() { tail -n +"$1" "$logf"; }   # log lines after a mark
mark() { wc -l <"$logf"; }

write_config 1s
: >"$logf"
start_daemon first && ok "daemon up" || { notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; }
P image create minimal >/dev/null 2>&1 || true
P spawn p1 --image minimal -- /bin/sh -c 'while :; do sleep 1; done' >/dev/null 2>&1 || { notok "spawn"; diag "$(tail -5 "$logf")"; echo "1..$n"; exit 1; }

# ---- G1: killed while parked, parking on ----
if wait_state parked 15 && [[ -f $mk && "$(freeze_of)" == 1 ]]; then ok "parked: frozen, marker on disk"; else notok "parked (freeze=$(freeze_of))"; fi
kill_daemon; m0="$(mark)"; start_daemon G1 || notok "restart G1"
if since "$m0" | grep -q 'park: p1: parked before the restart; taken back' && [[ "$(freeze_of)" == 1 ]]; then ok "G1: taken back parked after restart"; else notok "G1 taken back"; diag "$(since "$m0" | grep -E 'p1' | tail -5)"; fi
# A re-adopted program takes no exec (fresh launch needed): refused before
# any wake, it stays parked. resume wakes it.
out="$(P exec p1 -- /bin/true 2>&1)"; rc=$?
if [[ $rc -ne 0 && $out == *"re-adopted"* && "$(freeze_of)" == 1 && -f $mk ]]; then ok "G1: exec into the re-adopted instance refused without waking it"; else notok "G1 exec refusal (rc=$rc freeze=$(freeze_of))"; diag "$out"; fi
out="$(P resume p1 2>&1)"; rc=$?
if [[ $rc -eq 0 && $out == *woken* && "$(freeze_of)" == 0 && ! -f $mk ]]; then ok "G1: resume wakes it (thawed, marker gone)"; else notok "G1 resume wake (rc=$rc freeze=$(freeze_of))"; diag "$out"; fi

# ---- G2: marker, group not frozen ----
write_config ""; P config reload >/dev/null 2>&1
kill_daemon
[[ "$(freeze_of)" == 0 ]] || diag "G2: group frozen before the gap?"
: >"$mk"
m0="$(mark)"; start_daemon G2 || notok "restart G2"
if since "$m0" | grep -q 'park: p1: marker from the previous daemon dropped (group not frozen)' && [[ ! -f $mk && "$(freeze_of)" == 0 ]]; then ok "G2: marker without a freeze dropped, not parked"; else notok "G2 marker dropped"; diag "$(since "$m0" | grep -E 'p1' | tail -5)"; fi
s="$(state_of)"; [[ $s != parked ]] && ok "G2: status not parked ($s)" || notok "G2 status ($s)"

# ---- G3: killed while parked, restarted with parking off ----
write_config 1s; P config reload >/dev/null 2>&1
wait_state parked 15 || notok "parked again for G3"
kill_daemon; write_config ""
m0="$(mark)"; start_daemon G3 || notok "restart G3"
for _ in $(seq 30); do [[ "$(freeze_of)" == 0 && ! -f $mk ]] && break; sleep 0.1; done
if since "$m0" | grep -q 'taken back' && since "$m0" | grep -q 'park: p1: woken (parking off)' && [[ "$(freeze_of)" == 0 && ! -f $mk ]]; then ok "G3: parking off at restart: taken back, then woken cleanly"; else notok "G3 (freeze=$(freeze_of))"; diag "$(since "$m0" | grep -E 'p1' | tail -5)"; fi

# ---- G4: parked + storage-frozen, restarted with parking off ----
write_config 1s; P config reload >/dev/null 2>&1
wait_state parked 15 || notok "parked again for G4"
kill_daemon; write_config ""
: >"$smk"; sync
m0="$(mark)"; start_daemon G4 || notok "restart G4"
since "$m0" | grep -q 'storage: p1 was frozen for storage by the previous daemon' && since "$m0" | grep -q 'storage holds the freeze too' && ok "G4: both owners restored at startup" || { notok "G4 owners restored"; diag "$(since "$m0" | grep -E 'p1' | tail -6)"; }
# Either owner may let go first (startup scan vs park reload); the thaw
# comes only from the second one: park first -> storage thaws it; storage
# first -> it stays frozen (parked) until park wakes it.
for _ in $(seq 100); do since "$m0" | grep -qE 'storage: p1: thawed|park: p1: woken' && break; sleep 0.1; done
rel="$(since "$m0" | grep -n 'park: p1: park released' | head -1 | cut -d: -f1)"
thw="$(since "$m0" | grep -n 'storage: p1: thawed' | head -1 | cut -d: -f1)"
srel="$(since "$m0" | grep -n 'storage: p1: storage released; stays frozen (parked)' | head -1 | cut -d: -f1)"
pwk="$(since "$m0" | grep -n 'park: p1: woken' | head -1 | cut -d: -f1)"
if [[ -n $rel && -n $thw && $rel -lt $thw && -z $pwk ]]; then ok "G4: park let go first, the thaw waited for storage"
elif [[ -n $srel && -n $pwk && $srel -lt $pwk && -z $thw ]]; then ok "G4: storage let go first, it stayed frozen until park woke it"
else notok "G4 order (park released $rel, storage thawed $thw, storage released $srel, park woken $pwk)"; diag "$(since "$m0" | grep -E 'p1' | tail -6)"; fi
for _ in $(seq 30); do [[ "$(freeze_of)" == 0 ]] && break; sleep 0.1; done
[[ "$(freeze_of)" == 0 && ! -f $mk && ! -f $smk ]] && ok "G4: thawed, both markers gone" || notok "G4 end state (freeze=$(freeze_of) park marker=$([[ -f $mk ]] && echo y) storage marker=$([[ -f $smk ]] && echo y))"

P destroy p1 >/dev/null 2>&1
echo "1..$n"
exit $((failed > 0))
