#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# f-reload: `config set` and `config reload` apply host cpu/pids limits to
# the running daemon's cgroup without a restart, and a setting that cannot
# take effect live is a non-zero exit that names it.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_freload_live.sh   # as root: root run, then rootless (delegated) run
#   (non-root: every case is a TAP skip; the rootless run needs root to delegate a cgroup)
#
# Root run: the cgroup tree sits at <O>/mid/base, O = /sys/fs/cgroup/pelican-test-f-reload-<pid>.
# O and mid enable only +cpu +memory, so pids is not available to the base
# until the test (as the operator) enables it: Pelican must never write O or
# mid itself, and must report instance.pids_max / host.pids_max meanwhile.
# Rootless run: temp user ptfreload<pid> in its own delegated cgroup
# /sys/fs/cgroup/pelican-test-f-reload-rl-<pid> (chowned to it), tree at <D>/pelican.
#
# CLI this relies on: pelican daemon --foreground [--cgroup-root DIR],
# config set k=v..., config reload, status; env PELICAN_{CONFIG,DATA,RUN}_DIR.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_freload: no binary at $PELICAN" >&2; exit 2; }

n=0 failed=0
ok() { n=$((n + 1)); echo "ok $n - $*"; }
nok() { n=$((n + 1)); failed=1; echo "not ok $n - $*"; }
skip() { n=$((n + 1)); echo "ok $n - # SKIP $*"; }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else nok "$what"; fi; }
# rcgrep eq|ne TEXT: $rc is (not) 0 and $out contains TEXT.
rcgrep() { [ "$rc" -"$1" 0 ] && grep -q -- "$2" <<<"$out"; }
rd() { tr -d '\n' <"$1" 2>/dev/null; }

inner="${FRELOAD_INNER:-}"

# ---------------------------------------------------------------------------
# The daemon-facing steps, shared by both runs. $1 = tree base path.
# ---------------------------------------------------------------------------
W=""; DP=""
start_daemon() { # $@ = extra daemon args
  W="$(mktemp -d /tmp/pelican-freload-XXXXXX)"
  export PELICAN_CONFIG_DIR="$W/c" PELICAN_DATA_DIR="$W/d" PELICAN_RUN_DIR="$W/r"
  mkdir -p "$W/c" "$W/d" "$W/r"; chmod 700 "$W" "$W/c" "$W/d" "$W/r"
  cat >"$W/c/pelican.toml" <<'EOF'
# f-reload e2e
[host]
memory = "256MiB"
cpu = 2.0

[runtime]
max_active_instances = 8

[instance]
memory_default = "64MiB"
memory_min = "16MiB"
memory_max = "128MiB"
EOF
  chmod 600 "$W/c/pelican.toml"
  if [[ -n "${PELICAN_DAEMON_WRAP:-}" ]]; then
    dmn daemon --foreground "$@" >"$W/daemon-freload.log" 2>&1 &
  else
    "$PELICAN" daemon --foreground "$@" >"$W/daemon-freload.log" 2>&1 &
  fi
  DP=$!
  for _ in $(seq 100); do "$PELICAN" status >/dev/null 2>&1 && return 0; kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done
  echo "# daemon did not come up:"; sed 's/^/#   /' "$W/daemon-freload.log"
  return 1
}
stop_daemon() {
  [[ -n "$DP" ]] && { kill "$DP" 2>/dev/null; for _ in $(seq 100); do kill -0 "$DP" 2>/dev/null || break; sleep 0.1; done; kill -9 "$DP" 2>/dev/null; wait "$DP" 2>/dev/null; }
  DP=""
  [[ -n "$W" ]] && rm -rf "$W"; W=""
}

steps() { # $1 = base, $2 = root|rootless
  local base="$1" kind="$2" out rc sum
  check "$kind: daemon applied host.cpu at start (cpu.max 200000)" [ "$(rd "$base/cpu.max")" = "200000 100000" ]

  if [[ $kind == root ]]; then
    # mid enables cpu and memory for the base, not pids: the instances
    # cannot get pids.max, so nothing reports a clean reload.
    out="$("$PELICAN" config set host.cpu=1.5 2>&1)"; rc=$?
    echo "$out" | sed 's/^/# /'
    check "root: pids not available for instances -> config set exits non-zero" [ $rc -ne 0 ]
    check "root: the outcome names instance.pids_max and says why" grep -q "instance.pids_max: pids controller not available in $base" <<<"$out"
    check "root: and never says config reloaded" bash -c '! grep -q "config reloaded" <<<"$1"' _ "$out"
    check "root: host.cpu was still applied live" [ "$(rd "$base/cpu.max")" = "150000 100000" ]
    check "root: status shows the drift" bash -c '"$1" status | grep -q "not live: instance.pids_max"' _ "$PELICAN"
    check "root: doctor shows the drift (drift.json)" bash -c '"$1" doctor | grep -q "instance.pids_max"' _ "$PELICAN"
    out="$("$PELICAN" config set host.pids_max=500 2>&1)"; rc=$?
    check "root: host.pids_max with pids off on $O/mid -> non-zero, parent named, not written" grep -q "host.pids_max: pids controller not enabled on $O/mid, which Pelican does not own" <<<"$out"
    check "root: Pelican did not touch $O/mid/cgroup.subtree_control" [ "$(rd "$O/mid/cgroup.subtree_control")" = "cpu memory" ]
    # The operator delegates pids; a plain reload enables it for instances
    # (in the base, which is Pelican's) and applies.
    echo "+pids" >"$O/cgroup.subtree_control"; echo "+pids" >"$O/mid/cgroup.subtree_control"
    out="$("$PELICAN" config reload 2>&1)"; rc=$?
    echo "$out" | sed 's/^/# /'
    check "root: once delegated, reload exits 0" rcgrep eq "config reloaded"
    check "root: pids.max is 500 live" [ "$(rd "$base/pids.max")" = "500" ]
    check "root: status no longer shows drift" bash -c '! "$1" status | grep -Eq "not live: (host|instance)\.(cpu|pids)"' _ "$PELICAN"
  else
    out="$("$PELICAN" config set host.cpu=1.5 2>&1)"; rc=$?
    check "rootless: config set host.cpu=1.5 exits 0 and says reloaded" rcgrep eq "config reloaded"
    check "rootless: cpu.max changed live to 150000 without a restart" [ "$(rd "$base/cpu.max")" = "150000 100000" ]
    out="$("$PELICAN" config set host.pids_max=500 2>&1)"; rc=$?
    check "rootless: config set host.pids_max=500 exits 0" [ $rc -eq 0 ]
    check "rootless: pids.max is 500 live" [ "$(rd "$base/pids.max")" = "500" ]
  fi

  sed -i 's/^cpu = .*/cpu = 1.0/' "$PELICAN_CONFIG_DIR/pelican.toml"
  out="$("$PELICAN" config reload 2>&1)"; rc=$?
  check "$kind: edit + config reload exits 0" rcgrep eq "config reloaded"
  check "$kind: cpu.max now 100000" [ "$(rd "$base/cpu.max")" = "100000 100000" ]

  # A pids cap below the running tasks + headroom is refused, not written.
  out="$("$PELICAN" config set host.pids_max=5 2>&1)"; rc=$?
  check "$kind: pids cap below usage refused (non-zero, named)" rcgrep ne "host.pids_max: refused:"
  check "$kind: pids.max kept at 500" [ "$(rd "$base/pids.max")" = "500" ]
  out="$("$PELICAN" config set host.pids_max=500 2>&1)"; rc=$?
  check "$kind: back to 500 exits 0" [ $rc -eq 0 ]

  # config set on another file: not reloaded, says which file the daemon reads.
  out="$("$PELICAN" config set --config "$W/other.toml" host.cpu=1.2 2>&1)"; rc=$?
  check "$kind: set on another file: non-zero, names the daemon's file" rcgrep ne "the daemon reads $PELICAN_CONFIG_DIR/pelican.toml: not reloaded"

  # A setting read only at startup: non-zero, named "needs a daemon restart".
  out="$("$PELICAN" config set runtime.max_instances=500 2>&1)"; rc=$?
  check "$kind: restart-only change exits non-zero" [ $rc -ne 0 ]
  check "$kind: and names runtime.max_instances as needing a restart" grep -q "runtime.max_instances: needs a daemon restart" <<<"$out"
  out="$("$PELICAN" config set runtime.max_instances=1000 2>&1)"; rc=$?
  check "$kind: setting it back exits 0" [ $rc -eq 0 ]

  # Invalid config: refused, file untouched, daemon alive, limits kept.
  sum="$(sha256sum <"$PELICAN_CONFIG_DIR/pelican.toml")"
  out="$("$PELICAN" config set instance.memory_max=1GiB 2>&1)"; rc=$?
  check "$kind: invalid set refused (non-zero, nothing changed)" rcgrep ne "nothing changed"
  check "$kind: file unchanged after the refused set" [ "$(sha256sum <"$PELICAN_CONFIG_DIR/pelican.toml")" = "$sum" ]
  cp "$PELICAN_CONFIG_DIR/pelican.toml" "$W/good.toml"
  printf '[host]\ncpu = "lots"\n' >"$PELICAN_CONFIG_DIR/pelican.toml"
  out="$("$PELICAN" config reload 2>&1)"; rc=$?
  check "$kind: invalid file -> reload non-zero, old config kept" rcgrep ne "old config kept"
  check "$kind: daemon alive after the refused reload" "$PELICAN" status
  check "$kind: cpu.max still 100000" [ "$(rd "$base/cpu.max")" = "100000 100000" ]
  cp "$W/good.toml" "$PELICAN_CONFIG_DIR/pelican.toml"

  # Multi-key set in an order that is invalid one key at a time.
  out="$("$PELICAN" config set host.memory=192MiB instance.memory_max=96MiB instance.memory_default=48MiB 2>&1)"; rc=$?
  check "$kind: multi-key set (dependent keys, any order) exits 0" [ $rc -eq 0 ]
  check "$kind: --no-reload writes without reloading" bash -c '"$1" config set --no-reload host.cpu=0.5 2>&1 | grep -q "not reloaded" && [ "$(tr -d "\n" <"$2/cpu.max")" = "100000 100000" ]' _ "$PELICAN" "$base"
}

# ---------------------------------------------------------------------------
# Rootless inner run (as the temp user, inside its delegated cgroup).
# ---------------------------------------------------------------------------
if [[ "$inner" == rootless ]]; then
  trap stop_daemon EXIT
  rel="$(sed -n 's/^0:://p' /proc/self/cgroup)"
  D="/sys/fs/cgroup$rel"
  # The daemon moves everything in its delegated cgroup into its tree, and
  # it refuses clients inside the tree: the CLI (this script) sits in a
  # sibling, the daemon in D/dmn (both made by this user under D).
  mkdir "$D/cli" "$D/dmn" && echo $$ >"$D/cli/cgroup.procs" && echo "+cpu +memory +pids" >"$D/cgroup.subtree_control" \
    || { nok "rootless: set up cli/dmn under the delegated $D"; echo "1..$n"; exit 1; }
  dmn() { echo $BASHPID >"$D/dmn/cgroup.procs" && exec "$PELICAN" "$@"; }
  PELICAN_DAEMON_WRAP=1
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

# ---------------------------------------------------------------------------
# Root run.
# ---------------------------------------------------------------------------
O="/sys/fs/cgroup/pelican-test-f-reload-$$"; O_created=0
D="/sys/fs/cgroup/pelican-test-f-reload-rl-$$"; D_created=0
rl_user="ptfreload$$"; rl_user="${rl_user:0:31}"; rl_created=0; rl_home=""; rl_work=""
rmtree() { # remove a cgroup subtree depth-first (after cgroup.kill)
  local top="$1"
  [[ -d "$top" ]] || return 0
  echo 1 >"$top/cgroup.kill" 2>/dev/null
  for _ in $(seq 50); do [[ "$(cat "$top/cgroup.events" 2>/dev/null)" == *"populated 0"* ]] && break; sleep 0.1; done
  find "$top" -depth -mindepth 1 -type d -exec rmdir {} \; 2>/dev/null
  rmdir "$top" 2>/dev/null || echo "# t_freload: could not remove $top" >&2
}
cleanup() {
  stop_daemon
  [[ $O_created -eq 1 ]] && rmtree "$O"
  [[ $D_created -eq 1 ]] && rmtree "$D"
  if [[ $rl_created -eq 1 ]]; then
    kill_uid "$rl_user"; sleep 0.2
    userdel "$rl_user" 2>/dev/null || echo "# t_freload: could not delete user $rl_user" >&2
  fi
  [[ -n "$rl_work" ]] && rm -rf "$rl_work"
  [[ -n "$rl_home" ]] && rm -rf "$rl_home"
}
trap cleanup EXIT

if mkdir "$O" 2>/dev/null; then
  O_created=1
  # The operator's levels: O and mid enable cpu and memory, not pids.
  echo "+cpu +memory" >"$O/cgroup.subtree_control"
  mkdir "$O/mid"
  echo "+cpu +memory" >"$O/mid/cgroup.subtree_control"
  if start_daemon --cgroup-root "$O/mid/base"; then
    ok "root: daemon starts with its tree at $O/mid/base"
    if "$PELICAN" status | grep -q "cgroup: $O/mid/base (root)"; then
      steps "$O/mid/base" root
    else
      "$PELICAN" status | sed 's/^/# /'; nok "root: daemon has its cgroup tree"
    fi
  else
    nok "root: daemon starts with its tree at $O/mid/base"
  fi
  stop_daemon
else
  skip "root: cannot create $O"
fi

# Rootless run, in a cgroup delegated to a temp user.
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
    chown "$rl_user:" "$D" "$D/cgroup.procs" "$D/cgroup.subtree_control" "$D/cgroup.threads"
    rl_home="$(mktemp -d /tmp/pelican-freload-home-XXXX)"
    rl_work="$(mktemp -d /tmp/pelican-freload-rl-XXXX)"
    cp "$PELICAN" "$rl_work/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/t.sh"; cp "$E2E_SAFE" "$rl_work/safe.sh"
    chmod 755 "$rl_work" "$rl_work/pelican" "$rl_work/t.sh" "$rl_work/safe.sh"
    chown "$rl_user:" "$rl_home"; chmod 700 "$rl_home"
    echo "# rootless run as $rl_user in $D"
    # shellcheck disable=SC2016
    bash -c 'echo $$ >"$1/cgroup.procs" && shift && exec "$@"' _ "$D" \
      setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
      env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_home" XDG_RUNTIME_DIR="$rl_home" FRELOAD_INNER=rootless \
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
