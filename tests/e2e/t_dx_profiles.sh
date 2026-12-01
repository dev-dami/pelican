#!/usr/bin/env bash
# dx-profiles: [profiles.<name>] against a real daemon (ADR 0002 §4).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_profiles.sh   # as root: root run, then rootless (delegated) run
#   (non-root: a TAP skip; the rootless run needs root to delegate a cgroup)
#
# Two profiles; a spawn with each (and one by the [instance] profile
# default) shows its limits in the instance cgroup files (cpu.max,
# cpu.weight, pids.max, memory.max); a profile above the operator ceilings
# is clamped; an unknown profile or a --memory outside the profile is
# refused; list/status show the profile; `config reload` changes
# memory_max and cpu_max of a running instance live; under budget pressure
# (floors above the pool) the governor evicts the evictable instance and
# keeps the hibernate = false one; a second non-evictable spawn whose floor
# no longer fits is refused; a daemon restart keeps the recorded values.
#
# Root run: tree at /sys/fs/cgroup/pelican-test-dx-profiles-<pid>/base.
# Rootless run: temp user ptdxprof<pid> in its own delegated cgroup
# /sys/fs/cgroup/pelican-test-dx-profiles-rl-<pid>, tree at <D>/dmn/pelican.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_dx_profiles: no binary at $PELICAN" >&2; exit 2; }

n=0 failed=0
ok() { n=$((n + 1)); echo "ok $n - $*"; }
nok() { n=$((n + 1)); failed=1; echo "not ok $n - $*"; }
skip() { n=$((n + 1)); echo "ok $n - # SKIP $*"; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else nok "$what"; fi; }
rd() { tr -d '\n' <"$1" 2>/dev/null; }
P() { timeout 60 "$PELICAN" "$@"; }
# wait_file FILE WANT [secs]: until FILE reads WANT.
wait_file() { local i; for i in $(seq $((${3:-15} * 10))); do [[ "$(rd "$1")" == "$2" ]] && return 0; sleep 0.1; done; echo "# $1 = '$(rd "$1")', want '$2'"; return 1; }
state_of() { P status "$1" 2>/dev/null | sed -n 's/^state: *//p' | awk '{print $1}'; }
wait_state() { local i; for i in $(seq $((${3:-20} * 10))); do [[ "$(state_of "$1")" == "$2" ]] && return 0; sleep 0.1; done; echo "# $1 state '$(state_of "$1")', want '$2'"; return 1; }

inner="${DXPROF_INNER:-}"
mark="dxprofmark-$$"

W=""; DP=""; CG_ARGS=()
write_config() { # $1 = host.memory, $2 = instance.memory_max, $3 = small memory_max, $4 = small cpu_max
  cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
# dx-profiles e2e
[host]
memory = "$1"
cpu = 2.0

[runtime]
max_active_instances = 4

[scheduler]
cooldown = "1s"

[instance]
memory_default = "64MiB"
memory_min = "16MiB"
memory_max = "$2"
pids_max = 512
profile = "small"
${SB_LINE:-}

[profiles.small]
memory_min = "48MiB"
memory_max = "$3"
cpu_weight = 50
cpu_max = $4
pids_max = 64

[profiles.big]
memory_min = "64MiB"
memory_max = "1GiB"
cpu_weight = 200
pids_max = 100000
hibernate = false
lifecycle = "resident"
EOF
  chmod 600 "$PELICAN_CONFIG_DIR/pelican.toml"
}
start_daemon() {
  if [[ -n "${PELICAN_DAEMON_WRAP:-}" ]]; then
    dmn daemon --foreground "${CG_ARGS[@]}" >>"$W/daemon-dx-profiles.log" 2>&1 &
  else
    "$PELICAN" daemon --foreground "${CG_ARGS[@]}" >>"$W/daemon-dx-profiles.log" 2>&1 &
  fi
  DP=$!
  for _ in $(seq 100); do "$PELICAN" status >/dev/null 2>&1 && return 0; kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done
  echo "# daemon did not come up:"; tail -n 20 "$W/daemon-dx-profiles.log" | sed 's/^/#   /'
  return 1
}
stop_daemon() {
  [[ -n "$DP" ]] && { kill "$DP" 2>/dev/null; for _ in $(seq 100); do kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done; kill -9 "$DP" 2>/dev/null; wait "$DP" 2>/dev/null; }
  DP=""
}
setup_dirs() {
  W="$(mktemp -d /tmp/pelican-dxprof-XXXXXX)"
  export PELICAN_CONFIG_DIR="$W/c" PELICAN_DATA_DIR="$W/d" PELICAN_RUN_DIR="$W/r"
  mkdir -p "$W/c" "$W/d" "$W/r"; chmod 700 "$W" "$W/c" "$W/d" "$W/r"
}
cleanup_dirs() { stop_daemon; pkill -KILL -f "$mark" 2>/dev/null; [[ -n "$W" ]] && rm -rf "$W"; W=""; }

grp() { echo "$1/i-$2"; }

steps() { # $1 = tree base, $2 = root|rootless
  local base="$1" kind="$2" out rc
  P image create minimal >/dev/null 2>&1 || P image list 2>/dev/null | grep -q minimal || echo "# image create minimal failed"
  run=(--image minimal -- /bin/sh -c "while :; do sleep 1; done; : $mark")

  out="$(P spawn s1 --profile small "${run[@]}" 2>&1)"; rc=$?
  check "$kind: spawn --profile small" [ $rc -eq 0 ]
  [[ $rc -eq 0 ]] || echo "$out" | sed 's/^/# /'
  out="$(P spawn b1 --profile big "${run[@]}" 2>&1)"; rc=$?
  check "$kind: spawn --profile big" [ $rc -eq 0 ]
  [[ $rc -eq 0 ]] || echo "$out" | sed 's/^/# /'
  out="$(P spawn d1 "${run[@]}" 2>&1)"; rc=$?
  check "$kind: spawn without --profile (instance.profile = small)" [ $rc -eq 0 ]

  local s1 b1 d1; s1="$(grp "$base" s1)"; b1="$(grp "$base" b1)"; d1="$(grp "$base" d1)"
  check "$kind: small: cpu.max 0.5 CPU" wait_file "$s1/cpu.max" "50000 100000"
  check "$kind: small: cpu.weight 50" wait_file "$s1/cpu.weight" "50"
  check "$kind: small: pids.max 64" wait_file "$s1/pids.max" "64"
  check "$kind: small: memory.max 96MiB" wait_file "$s1/memory.max" "100663296"
  check "$kind: big: cpu.weight 200" wait_file "$b1/cpu.weight" "200"
  check "$kind: big: cpu.max none" wait_file "$b1/cpu.max" "max 100000"
  check "$kind: big: pids.max clamped to instance.pids_max 512" wait_file "$b1/pids.max" "512"
  check "$kind: big: memory.max clamped to instance.memory_max 256MiB" wait_file "$b1/memory.max" "268435456"
  check "$kind: default profile: d1 has small's pids.max 64" wait_file "$d1/pids.max" "64"

  out="$(P list 2>&1)"
  check "$kind: list has a PROFILE column naming small and big" bash -c 'grep -q PROFILE <<<"$1" && grep -Eq "^s1 .* small " <<<"$1" && grep -Eq "^b1 .* big " <<<"$1"' _ "$out"
  check "$kind: status d1 says profile: small" bash -c '"$1" status d1 | grep -q "^profile: small"' _ "$PELICAN"
  check "$kind: list --json row carries profile" bash -c '"$1" list --json | grep -q "\"profile\":\"big\""' _ "$PELICAN"

  out="$(P spawn x1 --profile nope "${run[@]}" 2>&1)"; rc=$?
  check "$kind: unknown profile refused, named" bash -c '[ "$1" -ne 0 ] && grep -q "unknown profile .nope." <<<"$2"' _ "$rc" "$out"
  out="$(P spawn x2 --profile small --memory 200MiB "${run[@]}" 2>&1)"; rc=$?
  check "$kind: --memory above the profile's memory_max refused" bash -c '[ "$1" -ne 0 ] && grep -q "profile .small. memory_min/max" <<<"$2"' _ "$rc" "$out"
  P destroy d1 >/dev/null 2>&1

  # Live reload: small memory_max 96 -> 128MiB, cpu_max 0.5 -> 1.0.
  write_config 512MiB 256MiB 128MiB 1.0
  out="$(P config reload 2>&1)"; rc=$?
  echo "$out" | sed 's/^/# /'
  check "$kind: reload reports the profile change applied live" bash -c 'grep -q "profiles applied live to: s1 (memory_max, cpu_max)" <<<"$1"' _ "$out"
  check "$kind: reload: s1 memory.max 128MiB live" wait_file "$s1/memory.max" "134217728"
  check "$kind: reload: s1 cpu.max 1 CPU live" wait_file "$s1/cpu.max" "100000 100000"
  check "$kind: reload: s1 still running (no relaunch)" [ "$(state_of s1)" != evicted ]

  # A restart keeps the recorded values: the stopped instance resumes with
  # them, even with the profile edited back meanwhile (the record wins until
  # a reload re-resolves it). Rootless: the daemon cannot re-enter its
  # delegated cgroup once it has children (no internal processes), so skip.
  if [[ $kind == root ]]; then
    stop_daemon
    write_config 512MiB 256MiB 96MiB 0.5
    if start_daemon; then
      P resume s1 >/dev/null 2>&1
      check "$kind: restart + resume: s1 keeps its recorded cpu.max 1 CPU" wait_file "$s1/cpu.max" "100000 100000"
      check "$kind: restart + resume: s1 keeps its recorded memory.max 128MiB" wait_file "$s1/memory.max" "134217728"
      check "$kind: restart: status still shows the profile" bash -c '"$1" status s1 | grep -q "^profile: small"' _ "$PELICAN"
      P resume b1 >/dev/null 2>&1
      check "$kind: restart + resume: b1 back with cpu.weight 200" wait_file "$b1/cpu.weight" "200"
    else
      nok "$kind: daemon restarts"
    fi
  else
    skip "$kind: restart (the daemon cannot re-enter its delegated cgroup)"
  fi

  # Budget pressure: pool 96MiB < floors 48 (s1) + 64 (b1): the governor
  # evicts s1 (evictable), never b1 (hibernate = false).
  write_config 96MiB 96MiB 96MiB 1.0
  out="$(P config reload 2>&1)"; rc=$?
  echo "$out" | sed 's/^/# /'
  check "$kind: pressure: evictable s1 evicted by the governor" wait_state s1 evicted 30
  check "$kind: pressure: hibernate=false b1 survives" bash -c 'sleep 3; [ "$("$1" status b1 | sed -n "s/^state: *//p" | cut -d" " -f1)" != evicted ]' _ "$PELICAN"
  out="$(P spawn b2 --profile big "${run[@]}" 2>&1)"; rc=$?
  check "$kind: a second non-evictable spawn over the pool is refused" bash -c '[ "$1" -ne 0 ] && grep -q "hibernate = false" <<<"$2"' _ "$rc" "$out"
  [[ $rc -eq 0 ]] && echo "$out" | sed 's/^/# /'
  grep -E "governor|profiles" "$W/daemon-dx-profiles.log" | tail -n 8 | sed 's/^/# log: /'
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
  write_config 512MiB 256MiB 96MiB 0.5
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

O="/sys/fs/cgroup/pelican-test-dx-profiles-$$"; O_created=0
D="/sys/fs/cgroup/pelican-test-dx-profiles-rl-$$"; D_created=0
rl_user="ptdxprof$$"; rl_user="${rl_user:0:31}"; rl_created=0; rl_home=""; rl_work=""
sb="ptdxpsb$$"; sb="${sb:0:31}"; sb_created=0
rmtree() {
  local top="$1"
  [[ -d "$top" ]] || return 0
  echo 1 >"$top/cgroup.kill" 2>/dev/null
  for _ in $(seq 50); do [[ "$(cat "$top/cgroup.events" 2>/dev/null)" == *"populated 0"* ]] && break; sleep 0.1; done
  find "$top" -depth -mindepth 1 -type d -exec rmdir {} \; 2>/dev/null
  rmdir "$top" 2>/dev/null || echo "# t_dx_profiles: could not remove $top" >&2
}
cleanup() {
  cleanup_dirs
  [[ $O_created -eq 1 ]] && rmtree "$O"
  [[ $D_created -eq 1 ]] && rmtree "$D"
  if [[ $rl_created -eq 1 ]]; then
    pkill -KILL -u "$rl_user" 2>/dev/null; sleep 0.2
    userdel "$rl_user" 2>/dev/null || echo "# t_dx_profiles: could not delete user $rl_user" >&2
  fi
  if [[ $sb_created -eq 1 ]]; then
    pkill -KILL -u "$sb" 2>/dev/null; sleep 0.2
    userdel "$sb" 2>/dev/null || echo "# t_dx_profiles: could not delete user $sb" >&2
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
  write_config 512MiB 256MiB 96MiB 0.5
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
    rl_home="$(mktemp -d /tmp/pelican-dxprof-home-XXXX)"
    rl_work="$(mktemp -d /tmp/pelican-dxprof-rl-XXXX)"
    cp "$PELICAN" "$rl_work/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/t.sh"
    chmod 755 "$rl_work" "$rl_work/pelican" "$rl_work/t.sh"
    chown "$rl_user:" "$rl_home"; chmod 700 "$rl_home"
    echo "# rootless run as $rl_user in $D"
    # shellcheck disable=SC2016
    bash -c 'echo $$ >"$1/cgroup.procs" && shift && exec "$@"' _ "$D" \
      setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
      env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_home" XDG_RUNTIME_DIR="$rl_home" DXPROF_INNER=rootless \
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
