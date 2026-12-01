#!/usr/bin/env bash
# dx-lifecycle: lifecycle policies against a real daemon (ADR 0002 §3).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_lifecycle.sh   # as root: root run, then rootless (delegated) run
#   (non-root: a TAP skip; the rootless run needs root to delegate a cgroup)
#
# Each mode's observable behaviour with second-scale timers: an unknown
# policy is refused; ephemeral is destroyed when its run ends and at
# max_lifetime; reactive hibernates after idle_timeout (graceful SIGTERM)
# and an exec wakes it; manual never hibernates by idle and an exec does
# not wake it; scheduled hibernates when its run ends and wakes on each
# tick; status shows the mode and the next transition; a daemon restart
# keeps the timers (root run); under budget pressure the resident instance
# (named by its profile's lifecycle) survives while a persistent one is
# evicted, and a second resident whose floor no longer fits is refused.
#
# Root run: tree at /sys/fs/cgroup/pelican-test-dx-lifecycle-<pid>/base.
# Rootless run: temp user ptdxlc<pid> in its own delegated cgroup
# /sys/fs/cgroup/pelican-test-dx-lifecycle-rl-<pid>, tree at <D>/dmn/pelican.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_dx_lifecycle: no binary at $PELICAN" >&2; exit 2; }

n=0 failed=0
ok() { n=$((n + 1)); echo "ok $n - $*"; }
nok() { n=$((n + 1)); failed=1; echo "not ok $n - $*"; }
skip() { n=$((n + 1)); echo "ok $n - # SKIP $*"; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else nok "$what"; fi; }
P() { timeout 60 "$PELICAN" "$@"; }
state_of() { P status "$1" 2>/dev/null | sed -n 's/^state: *//p' | awk '{print $1}'; }
wait_state() { local i; for i in $(seq $((${3:-20} * 10))); do [[ "$(state_of "$1")" == "$2" ]] && return 0; sleep 0.1; done; echo "# $1 state '$(state_of "$1")', want '$2'"; return 1; }
gone() { local i; for i in $(seq $((${2:-20} * 10))); do P status "$1" >/dev/null 2>&1 || return 0; sleep 0.1; done; echo "# $1 still exists: $(state_of "$1")"; return 1; }
logcount() { grep -c "$1" "$W/daemon-dx-lifecycle.log" 2>/dev/null || true; }
wait_log() { local i; for i in $(seq $((${3:-20} * 10))); do [[ $(logcount "$1") -ge $2 ]] && return 0; sleep 0.1; done; echo "# log has $(logcount "$1") x '$1', want $2"; return 1; }

inner="${DXLC_INNER:-}"
mark="dxlcmark-$$"

W=""; DP=""; CG_ARGS=()
write_config() { # $1 = host.memory, $2 = instance.memory_max
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
# dx-lifecycle e2e
[host]
memory = "$1"
cpu = 2.0

[runtime]
max_active_instances = 4

[scheduler]
cooldown = "1s"

[hibernation]
idle_timeout = "1h"

[instance]
memory_default = "48MiB"
memory_min = "16MiB"
memory_max = "${2:-128MiB}"
${SB_LINE:-}

[profiles.small]
memory_min = "48MiB"
memory_max = "96MiB"

[profiles.res]
memory_min = "48MiB"
memory_max = "96MiB"
lifecycle = "resident"

[lifecycle.eph]
mode = "ephemeral"
max_lifetime = "7s"

[lifecycle.react]
mode = "reactive"
idle_timeout = "3s"
eviction = "graceful"
grace = "2s"

[lifecycle.sleepy]
mode = "manual"
idle_timeout = "2s"

[lifecycle.tick]
mode = "scheduled"
schedule = "@every 5s"
EOF
  chmod 600 "$PELICAN_CONFIG_DIR/pelican.toml"
}
start_daemon() {
  if [[ -n "${PELICAN_DAEMON_WRAP:-}" ]]; then
    dmn daemon --foreground "${CG_ARGS[@]}" >>"$W/daemon-dx-lifecycle.log" 2>&1 &
  else
    "$PELICAN" daemon --foreground "${CG_ARGS[@]}" >>"$W/daemon-dx-lifecycle.log" 2>&1 &
  fi
  DP=$!
  for _ in $(seq 100); do "$PELICAN" status >/dev/null 2>&1 && return 0; kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done
  echo "# daemon did not come up:"; tail -n 20 "$W/daemon-dx-lifecycle.log" | sed 's/^/#   /'
  return 1
}
stop_daemon() {
  [[ -n "$DP" ]] && { kill "$DP" 2>/dev/null; for _ in $(seq 100); do kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done; kill -9 "$DP" 2>/dev/null; wait "$DP" 2>/dev/null; }
  DP=""
}
setup_dirs() {
  W="$(mktemp -d /tmp/pelican-dxlc-XXXXXX)"
  export PELICAN_CONFIG_DIR="$W/c" PELICAN_DATA_DIR="$W/d" PELICAN_RUN_DIR="$W/r"
  mkdir -p "$W/c" "$W/d" "$W/r"; chmod 700 "$W" "$W/c" "$W/d" "$W/r"
}
cleanup_dirs() { stop_daemon; pkill -KILL -f "$mark" 2>/dev/null; [[ -n "$W" ]] && rm -rf "$W"; W=""; }

steps() { # $1 = tree base, $2 = root|rootless
  local base="$1" kind="$2" out rc
  P image create minimal >/dev/null 2>&1 || P image list 2>/dev/null | grep -q minimal || echo "# image create minimal failed"
  loop=(--image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark")

  out="$(P spawn x1 --lifecycle nope "${loop[@]}" 2>&1)"; rc=$?
  check "$kind: unknown lifecycle refused, named" bash -c '[ "$1" -ne 0 ] && grep -q "unknown lifecycle .nope." <<<"$2"' _ "$rc" "$out"

  # ephemeral: the run ends -> destroyed.
  out="$(P spawn e1 --lifecycle ephemeral --image minimal -- /bin/sh -c "sleep 1; : $mark" 2>&1)"; rc=$?
  check "$kind: spawn --lifecycle ephemeral (built-in)" [ $rc -eq 0 ]
  [[ $rc -eq 0 ]] || echo "$out" | sed 's/^/# /'
  check "$kind: ephemeral: destroyed once its program exits" gone e1 15

  # ephemeral with max_lifetime: destroyed while still running.
  out="$(P spawn e2 --lifecycle eph "${loop[@]}" 2>&1)"; rc=$?
  check "$kind: spawn --lifecycle eph" [ $rc -eq 0 ]
  check "$kind: status shows lifecycle eph (ephemeral) and next: destroy" bash -c '"$1" status e2 | grep -Eq "^lifecycle: eph \(ephemeral\), next: destroy in [0-9]+s"' _ "$PELICAN"
  check "$kind: list --json carries lifecycle_mode and next_transition" bash -c '"$1" list --json | grep -q "\"lifecycle_mode\":\"ephemeral\",\"next_transition\":\"destroy\""' _ "$PELICAN"
  check "$kind: ephemeral: destroyed at max_lifetime (7s) while running" gone e2 20

  # reactive: idle_timeout 3s -> hibernated (graceful); an exec wakes it.
  out="$(P spawn r1 --lifecycle react "${loop[@]}" 2>&1)"; rc=$?
  check "$kind: spawn --lifecycle react" [ $rc -eq 0 ]
  check "$kind: reactive: hibernated after idle_timeout" wait_state r1 evicted 20
  check "$kind: reactive: stopped gracefully (SIGTERM first)" wait_log "lifecycle r1: idle_timeout (reactive): SIGTERM" 1 2
  out="$(P exec r1 -- /bin/true 2>&1)"; rc=$?
  check "$kind: reactive: an exec wakes it (auto_resume)" [ $rc -eq 0 ]
  [[ $rc -eq 0 ]] || echo "$out" | sed 's/^/# /'
  check "$kind: reactive: running again after the wake" bash -c '[ "$("$1" status r1 | sed -n "s/^state: *//p" | cut -d" " -f1)" != evicted ]' _ "$PELICAN"

  # dx-env: a named process (dev server) keeps an instance without a
  # program from idle hibernation; once it stops, the idle hibernate stops
  # every leaf and the namespace anchor. Ephemeral max_lifetime destroys
  # one with its dev server.
  dev=(-- /bin/sh -c "while :; do sleep 1; done; : devsrv-$mark")
  out="$(P spawn d1 --lifecycle react --image minimal 2>&1)"; rc=$?
  check "$kind: spawn d1 --lifecycle react (no program)" [ $rc -eq 0 ]
  out="$(P proc start d1 web "${dev[@]}" 2>&1)"; rc=$?
  check "$kind: reactive: proc start web (dev server)" [ $rc -eq 0 ]
  [[ $rc -eq 0 ]] || echo "$out" | sed 's/^/# /'
  sleep 7
  check "$kind: reactive: a running named process keeps it from idle hibernation" bash -c '[ "$("$1" status d1 | sed -n "s/^state: *//p" | cut -d" " -f1)" != evicted ]' _ "$PELICAN"
  P proc kill d1 web >/dev/null 2>&1
  check "$kind: reactive: hibernated once the named process is gone" wait_state d1 evicted 20
  check "$kind: reactive: nothing of d1 left running (leaves, anchor)" bash -c '! pgrep -f "devsrv-$1" >/dev/null' _ "$mark"
  out="$(P spawn e4 --lifecycle eph --image minimal 2>&1)"; rc=$?
  check "$kind: spawn e4 --lifecycle eph (no program)" [ $rc -eq 0 ]
  out="$(P proc start e4 web "${dev[@]}" 2>&1)"; rc=$?
  check "$kind: ephemeral: proc start web (dev server)" [ $rc -eq 0 ]
  check "$kind: ephemeral: destroyed at max_lifetime with its dev server" gone e4 20
  check "$kind: ephemeral: the dev server and anchor are gone" bash -c 'sleep 1; ! pgrep -f "devsrv-$1" >/dev/null' _ "$mark"

  # manual: idle_timeout 2s ignored; exec does not wake; resume does.
  out="$(P spawn m1 --lifecycle sleepy "${loop[@]}" 2>&1)"; rc=$?
  check "$kind: spawn --lifecycle sleepy (manual)" [ $rc -eq 0 ]
  sleep 5
  check "$kind: manual: not hibernated by idle" bash -c '[ "$("$1" status m1 | sed -n "s/^state: *//p" | cut -d" " -f1)" != evicted ]' _ "$PELICAN"
  P hibernate m1 >/dev/null 2>&1
  out="$(P exec m1 -- /bin/true 2>&1)"; rc=$?
  check "$kind: manual: an exec does not wake it" bash -c '[ "$1" -ne 0 ] && [ "$("$2" status m1 | sed -n "s/^state: *//p" | cut -d" " -f1)" = evicted ]' _ "$rc" "$PELICAN"
  check "$kind: manual: explicit resume wakes it" bash -c '"$1" resume m1 && [ "$("$1" status m1 | sed -n "s/^state: *//p" | cut -d" " -f1)" != evicted ]' _ "$PELICAN"
  P destroy m1 >/dev/null 2>&1

  # scheduled: runs, sleeps when the run ends, wakes every 5 s.
  out="$(P spawn s1 --lifecycle tick --image minimal -- /bin/sh -c "sleep 1; : $mark" 2>&1)"; rc=$?
  check "$kind: spawn --lifecycle tick (scheduled)" [ $rc -eq 0 ]
  check "$kind: scheduled: hibernated when its run ends" wait_state s1 evicted 10
  check "$kind: scheduled: status says next: wake" bash -c '"$1" status s1 | grep -Eq "^lifecycle: tick \(scheduled\), next: wake"' _ "$PELICAN"
  check "$kind: scheduled: woken by two schedule ticks" wait_log "lifecycle s1: schedule tick: woken" 2 16
  out="$(P spawn s2 --lifecycle tick 2>&1)"; rc=$?
  check "$kind: scheduled without a program refused" bash -c '[ "$1" -ne 0 ] && grep -q "needs a program" <<<"$2"' _ "$rc" "$out"

  # Restart keeps the timers (root: rootless cannot re-enter its cgroup).
  if [[ $kind == root ]]; then
    P spawn e3 --lifecycle eph "${loop[@]}" >/dev/null 2>&1
    local ticks; ticks=$(logcount "lifecycle s1: schedule tick: woken")
    stop_daemon
    if start_daemon; then
      check "$kind: restart: e3 still recorded as eph" bash -c '"$1" status e3 | grep -q "^lifecycle: eph (ephemeral)"' _ "$PELICAN"
      check "$kind: restart: ephemeral max_lifetime still fires" gone e3 20
      check "$kind: restart: the schedule keeps ticking" wait_log "lifecycle s1: schedule tick: woken" $((ticks + 1)) 12
    else
      nok "$kind: daemon restarts"
    fi
  else
    skip "$kind: restart (the daemon cannot re-enter its delegated cgroup)"
  fi
  P destroy s1 >/dev/null 2>&1; P destroy r1 >/dev/null 2>&1

  # Resident via the profile's lifecycle; pressure evicts the persistent one.
  out="$(P spawn rs1 --profile res "${loop[@]}" 2>&1)"; rc=$?
  check "$kind: spawn --profile res (lifecycle = resident)" [ $rc -eq 0 ]
  check "$kind: status shows lifecycle resident" bash -c '"$1" status rs1 | grep -q "^lifecycle: resident (resident)"' _ "$PELICAN"
  out="$(P spawn p1 --profile small --lifecycle persistent "${loop[@]}" 2>&1)"; rc=$?
  check "$kind: spawn p1 --lifecycle persistent" [ $rc -eq 0 ]
  write_config 80MiB 80MiB
  out="$(P config reload 2>&1)"; echo "$out" | sed 's/^/# /'
  check "$kind: pressure: persistent p1 evicted by the governor" wait_state p1 evicted 30
  check "$kind: pressure: resident rs1 survives" bash -c 'sleep 3; [ "$("$1" status rs1 | sed -n "s/^state: *//p" | cut -d" " -f1)" != evicted ]' _ "$PELICAN"
  out="$(P spawn rs2 --lifecycle resident --profile small "${loop[@]}" 2>&1)"; rc=$?
  check "$kind: a second resident over the pool is refused" bash -c '[ "$1" -ne 0 ] && grep -q "is resident" <<<"$2"' _ "$rc" "$out"
  [[ $rc -eq 0 ]] && echo "$out" | sed 's/^/# /'
  grep -E "lifecycle|governor: evict" "$W/daemon-dx-lifecycle.log" | tail -n 12 | sed 's/^/# log: /'
}

# ---------------------------------------------------------------------------
# Rootless inner run (as the temp user, inside its delegated cgroup).
# ---------------------------------------------------------------------------
if [[ "$inner" == rootless ]]; then
  trap cleanup_dirs EXIT
  rel="$(sed -n 's/^0:://p' /proc/self/cgroup)"
  D="/sys/fs/cgroup$rel"
  mkdir "$D/cli" "$D/dmn" && echo $$ >"$D/cli/cgroup.procs" && echo "+cpu +memory +pids" >"$D/cgroup.subtree_control" \
    || { nok "rootless: set up cli/dmn under the delegated $D"; echo "1..$n"; exit 1; }
  dmn() { echo $BASHPID >"$D/dmn/cgroup.procs" && exec "$PELICAN" "$@"; }
  PELICAN_DAEMON_WRAP=1
  setup_dirs
  write_config 512MiB
  if ! start_daemon; then nok "rootless: daemon starts in delegated $D/dmn"; echo "1..$n"; exit 1; fi
  ok "rootless: daemon starts in delegated $D/dmn"
  if "$PELICAN" status | grep -q "cgroup: .* (delegated)"; then
    steps "$D/dmn/pelican" rootless
  else
    "$PELICAN" status | sed 's/^/# /'
    nok "rootless: daemon has a delegated cgroup tree"
  fi
  echo "1..$n"
  exit $failed
fi

if [[ $(id -u) -ne 0 ]]; then
  echo "ok 1 - # SKIP not root: the root run needs /sys/fs/cgroup writes and the rootless run needs root to delegate a cgroup"
  echo "1..1"; exit 0
fi

O="/sys/fs/cgroup/pelican-test-dx-lifecycle-$$"; O_created=0
D="/sys/fs/cgroup/pelican-test-dx-lifecycle-rl-$$"; D_created=0
rl_user="ptdxlc$$"; rl_user="${rl_user:0:31}"; rl_created=0; rl_home=""; rl_work=""
sb="ptdxlsb$$"; sb="${sb:0:31}"; sb_created=0
rmtree() {
  local top="$1"
  [[ -d "$top" ]] || return 0
  echo 1 >"$top/cgroup.kill" 2>/dev/null
  for _ in $(seq 50); do [[ "$(cat "$top/cgroup.events" 2>/dev/null)" == *"populated 0"* ]] && break; sleep 0.1; done
  find "$top" -depth -mindepth 1 -type d -exec rmdir {} \; 2>/dev/null
  rmdir "$top" 2>/dev/null || echo "# t_dx_lifecycle: could not remove $top" >&2
}
cleanup() {
  cleanup_dirs
  [[ $O_created -eq 1 ]] && rmtree "$O"
  [[ $D_created -eq 1 ]] && rmtree "$D"
  if [[ $rl_created -eq 1 ]]; then
    pkill -KILL -u "$rl_user" 2>/dev/null; sleep 0.2
    userdel "$rl_user" 2>/dev/null || echo "# t_dx_lifecycle: could not delete user $rl_user" >&2
  fi
  if [[ $sb_created -eq 1 ]]; then
    pkill -KILL -u "$sb" 2>/dev/null; sleep 0.2
    userdel "$sb" 2>/dev/null || echo "# t_dx_lifecycle: could not delete user $sb" >&2
  fi
  [[ -n "$rl_work" ]] && rm -rf "$rl_work"
  [[ -n "$rl_home" ]] && rm -rf "$rl_home"
}
trap cleanup EXIT

if useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" 2>/dev/null; then
  sb_created=1
  SB_LINE=$'\n[security]\nsandbox_user = "'"$sb"'"'
fi
if mkdir "$O" 2>/dev/null; then
  O_created=1
  echo "+cpu +memory +pids" >"$O/cgroup.subtree_control"
  setup_dirs
  write_config 512MiB
  CG_ARGS=(--cgroup-root "$O/base")
  if start_daemon; then
    ok "root: daemon starts with its tree at $O/base"
    steps "$O/base" root
  else
    nok "root: daemon starts with its tree at $O/base"
  fi
  cleanup_dirs
  CG_ARGS=()
else
  skip "root: cannot create $O"
fi
SB_LINE=""

if ! command -v setpriv >/dev/null || ! command -v useradd >/dev/null; then
  skip "rootless: no setpriv/useradd"
elif ! useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" 2>/dev/null; then
  skip "rootless: useradd failed"
else
  rl_created=1
  if ! mkdir "$D" 2>/dev/null; then
    skip "rootless: cannot create $D"
  else
    D_created=1
    echo 512M >"$D/memory.max" 2>/dev/null
    chown "$rl_user:" "$D" "$D/cgroup.procs" "$D/cgroup.subtree_control" "$D/cgroup.threads"
    rl_home="$(mktemp -d /tmp/pelican-dxlc-home-XXXX)"
    rl_work="$(mktemp -d /tmp/pelican-dxlc-rl-XXXX)"
    cp "$PELICAN" "$rl_work/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/t.sh"
    chmod 755 "$rl_work" "$rl_work/pelican" "$rl_work/t.sh"
    chown "$rl_user:" "$rl_home"; chmod 700 "$rl_home"
    echo "# rootless run as $rl_user in $D"
    # shellcheck disable=SC2016
    bash -c 'echo $$ >"$1/cgroup.procs" && shift && exec "$@"' _ "$D" \
      setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
      env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_home" XDG_RUNTIME_DIR="$rl_home" DXLC_INNER=rootless \
      PELICAN="$rl_work/pelican" bash "$rl_work/t.sh" >"$rl_work/inner.tap" 2>&1
    got=0
    while IFS= read -r l; do
      case "$l" in
        "not ok "*) got=1; nok "$(sed -E 's/^not ok [0-9]+ - //' <<<"$l")" ;;
        "ok "*) got=1; ok "$(sed -E 's/^ok [0-9]+ - //' <<<"$l")" ;;
        "1.."*) ;;
        *) echo "# $l" ;;
      esac
    done <"$rl_work/inner.tap"
    [[ $got -eq 1 ]] || nok "rootless: inner run produced no results"
  fi
fi

echo "1..$n"
exit $failed
