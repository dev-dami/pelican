#!/usr/bin/env bash
# d5-migrate: a v0.1.0-alpha.1 data dir upgraded by the current daemon.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_d5_migrate.sh
#   PELICAN_ALPHA1=/path/to/pelican-0.1.0-alpha.1 ...   # skip building it
#
# The v0.1.0-alpha.1 binary comes from $PELICAN_ALPHA1, else from a cache
# (${TMPDIR:-/tmp}/pelican-d5m-alpha1-<sha>/pelican), else it is built from
# `git archive v0.1.0-alpha.1` of this repo (about a minute, -j2). Without
# git, zig or the tag, the data dir is seeded from the repo's alpha.1 journal
# fixture instead (src/store/testdata/alpha1-used) and the instance checks
# are skipped.
#
# Steps (TAP), root (the daemons get --cgroup-root
# /sys/fs/cgroup/pelican-test-d5m-<pid>, removed on exit):
#   old      alpha.1 daemon: spawn `keep`, write a file, emit an event, stop.
#            Its pelican.toml uses the deprecated agents.turn_timeout and a
#            scalar agents.claude.
#   dryrun   on a copy: `migrate --check` exits 3, `--dry-run` lists the steps,
#            `migrate --config --dry-run` prints the config diff, and the copy
#            is unchanged.
#   upgrade  the current daemon starts on it: FORMAT = current, the instance
#            is listed and its file reads back, a new emit gets a seq above
#            the old one (journal continued); the daemon NEVER rewrites the
#            config (byte-identical, no backup) and warns about the
#            deprecated keys, naming the new ones; `migrate --check` exits 0.
#   config   `migrate --config` (explicit) rewrites it with a backup beside
#            the file and the same meaning; a second run has nothing to do.
#   prune    a second start (nothing to migrate) removes leftover backups
#            (planted: an earlier alpha made them).
#   newer    FORMAT forced to 99: the daemon refuses to start, says
#            downgrade is not supported, and FORMAT is untouched;
#            `migrate --check` exits 1.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_d5_migrate: no binary at $PELICAN" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "1..0 # SKIP needs root (cgroup root for the daemons)"; exit 0; }

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
skip()  { n=$((n + 1)); echo "ok $n # SKIP $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
check() { local name="$1"; shift; if "$@"; then ok "$name"; else notok "$name"; return 1; fi; }

base="$(mktemp -d /tmp/pelican-d5m-XXXX)"
cg="/sys/fs/cgroup/pelican-test-d5m-$$"
daemon_pid=""
dstop() {
  if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null || true
  fi
  [[ -n "$daemon_pid" ]] && wait "$daemon_pid" 2>/dev/null
  daemon_pid=""
}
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
finish() {
  dstop
  kill_cgroup_tree "$cg"
  [[ -d "$cg" ]] && echo "t_d5_migrate: could not remove $cg" >&2
  rm -rf "$base"
}
trap finish EXIT
trap 'exit 143' TERM INT

work="$base/w"
mkdir -p "$work/etc" "$work/data" "$work/run"
chmod 700 "$work/run" "$work/data"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
cat >"$work/etc/pelican.toml" <<'EOF'
# d5-migrate e2e: an alpha.1-era config with keys now deprecated
[agents]
claude = "/opt/claude-d5m/bin/claude"   # pinned path
turn_timeout = "90s"   # long turns

[limits]
max_turn_timeout = "6h"
EOF
cp "$work/etc/pelican.toml" "$base/orig.toml"

# dstart BIN LOG: start BIN's daemon, wait for status.
dstart() {
  "$1" daemon --foreground --cgroup-root "$cg" >>"$2" 2>&1 </dev/null &
  daemon_pid=$!
  for _ in $(seq 150); do
    timeout 10 "$1" status >/dev/null 2>&1 && return 0
    kill -0 "$daemon_pid" 2>/dev/null || { wait "$daemon_pid" 2>/dev/null; daemon_pid=""; return 1; }
    sleep 0.1
  done
  return 1
}
P() { timeout 30 "$PELICAN" "$@"; }

# ---------------------------------------------------------------- alpha.1
alpha1="${PELICAN_ALPHA1:-}"
if [[ -z "$alpha1" ]] && command -v git >/dev/null && command -v zig >/dev/null && git -C "$repo" rev-parse -q --verify v0.1.0-alpha.1 >/dev/null 2>&1; then
  sha="$(git -C "$repo" rev-parse --short v0.1.0-alpha.1)"
  cache="${TMPDIR:-/tmp}/pelican-d5m-alpha1-$sha"
  if [[ ! -x "$cache/pelican" ]]; then
    diag "building v0.1.0-alpha.1 ($sha) into $cache (one time)"
    src="$(mktemp -d "${TMPDIR:-/tmp}/pelican-d5m-alpha1-src-XXXX")"
    if git -C "$repo" archive v0.1.0-alpha.1 | tar -x -C "$src" && (cd "$src" && zig build -j2 -Doptimize=ReleaseSmall >"$src/build.log" 2>&1); then
      mkdir -p "$cache" && cp "$src/zig-out/bin/pelican" "$cache/pelican"
    else
      diag "alpha.1 build failed: $(tail -n 5 "$src/build.log" 2>/dev/null)"
    fi
    rm -rf "$src"
  fi
  [[ -x "$cache/pelican" ]] && alpha1="$cache/pelican"
fi

have_inst=0 old_seq=""
if [[ -n "$alpha1" && -x "$alpha1" ]] && "$alpha1" version 2>/dev/null | grep -q '0.1.0-alpha.1'; then
  if dstart "$alpha1" "$work/old.log"; then
    out="$("$alpha1" spawn keep 2>&1)" || diag "$out"
    printf 'kept across the upgrade\n' | "$alpha1" write keep notes.txt >/dev/null 2>&1
    out="$("$alpha1" emit d5m.before '{"x":1}' 2>&1)"
    old_seq="$(grep -oE 'seq=[0-9]+' <<<"$out" | cut -d= -f2)"
    if [[ "$("$alpha1" read keep notes.txt 2>/dev/null)" == "kept across the upgrade" && -n "$old_seq" ]]; then
      ok "old: alpha.1 daemon made an instance with a file and journaled an event (seq $old_seq)"
      have_inst=1
    else notok "old: alpha.1 setup"; diag "$out"; diag "$(tail -n 10 "$work/old.log")"; fi
    dstop
  else notok "old: alpha.1 daemon starts"; diag "$(tail -n 10 "$work/old.log")"; fi
else
  skip "old: no v0.1.0-alpha.1 binary (set PELICAN_ALPHA1); seeding the alpha.1 journal fixture"
  cp -r "$repo/src/store/testdata/alpha1-used/journal" "$work/data/journal"
fi
[[ ! -e "$work/data/FORMAT" ]] && ok "old: the alpha.1 data dir has no FORMAT" || notok "old: unexpected FORMAT"

# ---------------------------------------------------------------- dry run
cp -a "$work" "$base/copy"
out="$(P migrate --check --data-dir "$base/copy/data" --config-dir "$base/copy/etc" 2>&1)"; rc=$?
check "dryrun: migrate --check exits 3 (pending) on the alpha.1 dir" test "$rc" -eq 3 || diag "rc=$rc $out"
out="$(P migrate --dry-run --data-dir "$base/copy/data" --config-dir "$base/copy/etc" 2>&1)"; rc=$?
if [[ $rc -eq 0 && "$out" == *"format 0"*"dry run"* && "$out" == *"journal-alpha1"* && "$out" == *"not touched at start"* ]]; then
  ok "dryrun: --dry-run lists the steps (the config step only says the file is not touched)"
else notok "dryrun: --dry-run report"; diag "rc=$rc $out"; fi
out="$(P migrate --config --dry-run --config-dir "$base/copy/etc" 2>&1)"; rc=$?
if [[ $rc -eq 0 && "$out" == *"would rewrite agents.turn_timeout"* && "$out" == *"would rewrite agents.claude"* && "$out" == *'- claude = "/opt/claude-d5m/bin/claude"'* && "$out" == *'+ command = "/opt/claude-d5m/bin/claude"'* && "$out" == *"dry run"* ]]; then
  ok "dryrun: migrate --config --dry-run prints the diff and writes nothing"
else notok "dryrun: --config --dry-run"; diag "rc=$rc $out"; fi
check "dryrun: nothing was written (copy still identical)" diff -rq "$work" "$base/copy" || diag "$(diff -r "$work" "$base/copy" | head)"
rm -rf "$base/copy"

# ---------------------------------------------------------------- upgrade
if dstart "$PELICAN" "$work/new.log"; then
  ok "upgrade: the current daemon starts on the alpha.1 data dir"
  cur="$(sed -n 's/^format = //p' "$work/data/FORMAT" 2>/dev/null)"
  check "upgrade: FORMAT written (format $cur)" test -n "$cur" || diag "$(cat "$work/data/FORMAT" 2>&1)"
  grep -q 'migrate: data dir .* format 0 .* -> ' "$work/new.log" && ok "upgrade: the daemon logged the migration" || { notok "upgrade: migration log"; diag "$(grep migrate "$work/new.log")"; }
  if [[ $have_inst -eq 1 ]]; then
    lst="$(P list 2>&1)"
    [[ "$lst" == *keep* ]] && ok "upgrade: instance 'keep' survived" || { notok "upgrade: instance listed"; diag "$lst"; }
    got="$(P read keep notes.txt 2>&1)"
    [[ "$got" == "kept across the upgrade" ]] && ok "upgrade: its workspace file reads back" || { notok "upgrade: read back"; diag "$got"; }
    printf 'written after\n' | P write keep after.txt >/dev/null 2>&1 && [[ "$(P read keep after.txt 2>&1)" == "written after" ]] && ok "upgrade: the instance takes new writes" || notok "upgrade: write after upgrade"
    out="$(P emit d5m.after '{"x":2}' 2>&1)"; new_seq="$(grep -oE 'seq=[0-9]+' <<<"$out" | cut -d= -f2)"
    if [[ -n "$new_seq" ]] && (( new_seq > old_seq )); then ok "upgrade: the journal continues (seq $old_seq -> $new_seq)"; else notok "upgrade: journal seq"; diag "$out"; fi
  else
    skip "upgrade: instance checks need the alpha.1 binary"
    out="$(P emit d5m.after '{"x":2}' 2>&1)"
    [[ "$out" == *seq=* ]] && ok "upgrade: the alpha.1 fixture journal opens and takes an emit" || { notok "upgrade: emit on the fixture journal"; diag "$out"; }
  fi
  st="$(P status 2>&1)"
  grep -q '^journal: ok' <<<"$st" && ok "upgrade: journal ok" || { notok "upgrade: journal status"; diag "$st"; }
  cmp -s "$work/etc/pelican.toml" "$base/orig.toml" && ok "upgrade: the daemon left pelican.toml byte-identical (it never rewrites the operator's config)" || { notok "upgrade: config touched"; diag "$(cat "$work/etc/pelican.toml")"; }
  [[ ! -e "$work/data/migrate-backup" && -z "$(ls "$work/etc" | grep -v '^pelican.toml$')" ]] && ok "upgrade: no backup dir, no extra file next to the config" || { notok "upgrade: stray files"; diag "$(ls -R "$work/etc" "$work/data/migrate-backup" 2>&1)"; }
  if grep -q 'agents.claude is deprecated, use \[agents.claude\] command' "$work/new.log" && grep -q 'agents.turn_timeout is deprecated, use limits.turn_timeout' "$work/new.log"; then
    ok "upgrade: the daemon warns about both deprecated keys and names the new ones"
  else notok "upgrade: deprecation warning"; diag "$(grep -i 'deprecat\|config' "$work/new.log")"; fi
  [[ "$(P config get agents.claude 2>&1)" == *claude-d5m* ]] && ok "upgrade: the deprecated keys still work as they did" || notok "upgrade: deprecated key lost"
  out="$(P migrate --check 2>&1)"; rc=$?
  check "upgrade: migrate --check exits 0 (current)" bash -c '[[ $1 -eq 0 && "$2" == *current* ]]' _ "$rc" "$out" || diag "rc=$rc $out"
  dstop
else
  notok "upgrade: the current daemon starts on the alpha.1 data dir"; diag "$(tail -n 20 "$work/new.log")"
fi

# ---------------------------------------------------------------- config
out="$(P migrate --config 2>&1)"; rc=$?
cfg="$(cat "$work/etc/pelican.toml")"
agents_tbl="$(awk '/^\[/{t=$0; next} t=="[agents]"' "$work/etc/pelican.toml")"
limits_tbl="$(awk '/^\[/{t=$0; next} t=="[limits]"' "$work/etc/pelican.toml")"
if [[ $rc -eq 0 && "$cfg" == *$'[agents.claude]\ncommand = "/opt/claude-d5m/bin/claude"   # pinned path'* && "$limits_tbl" == *'turn_timeout = "90s"   # long turns'* && "$agents_tbl" != *turn_timeout* && "$agents_tbl" != *claude* && "$cfg" == *"# d5-migrate e2e"* ]]; then
  ok "config: migrate --config rewrote pelican.toml (agents.claude -> [agents.claude] command, turn_timeout -> [limits]), comments kept"
else notok "config: migrate --config rewrite"; diag "rc=$rc $out"; diag "$cfg"; fi
[[ "$out" == *'- claude = '* && "$out" == *"backup: $work/etc/pelican.toml.pelican-bak"* ]] && ok "config: it printed the diff and the backup path" || { notok "config: diff/backup output"; diag "$out"; }
cmp -s "$work/etc/pelican.toml.pelican-bak" "$base/orig.toml" && ok "config: the original is backed up beside the file" || { notok "config: backup"; diag "$(ls "$work/etc")"; }
[[ "$(P config get limits.turn_timeout 2>&1)" == *90s* || "$(P config get limits.turn_timeout 2>&1)" == *1m30s* ]] && [[ "$(P config get agents.claude 2>&1)" == *claude-d5m* ]] && ok "config: the rewritten config means the same (limits.turn_timeout 90s, agents.claude)" || { notok "config: meaning"; diag "$(P config get limits.turn_timeout 2>&1) / $(P config get agents.claude 2>&1)"; }
out="$(P migrate --config 2>&1)"; rc=$?
[[ $rc -eq 0 && "$out" == *"no deprecated keys"* && ! -e "$work/etc/pelican.toml.pelican-bak.1" ]] && ok "config: a second run has nothing to do (no second backup)" || { notok "config: second run"; diag "rc=$rc $out"; }
out="$(P migrate --config --check 2>&1)"; rc=$?
[[ $rc -ne 0 ]] && ok "config: --config takes only --dry-run and --config-dir" || notok "config: --config --check accepted"

# ---------------------------------------------------------------- prune
# Backups an earlier alpha's start made (the daemon no longer makes any).
mkdir -p "$work/data/migrate-backup/v3-config-keys/config"
cp "$base/orig.toml" "$work/data/migrate-backup/v3-config-keys/config/pelican.toml"
: >"$work/new2.log"
if dstart "$PELICAN" "$work/new2.log"; then
  sleep 0.3
  if [[ ! -e "$work/data/migrate-backup" ]] && grep -q 'removed the migration backups' "$work/new2.log"; then
    ok "prune: the next start (nothing to migrate) removed the backups"
  else notok "prune: backups after the second start"; diag "$(grep migrate "$work/new2.log"; ls "$work/data")"; fi
  if [[ $have_inst -eq 1 ]]; then [[ "$(P read keep notes.txt 2>&1)" == "kept across the upgrade" ]] && ok "prune: instance still fine" || notok "prune: instance after restart"; fi
  # One owner: a second daemon on this data dir (own run dir) refuses at
  # the store lock before any migration step; --prune refuses too.
  mkdir -p "$work/run2"; chmod 700 "$work/run2"
  cfg_before="$(cat "$work/etc/pelican.toml")"; fmt_before="$(cat "$work/data/FORMAT")"
  out2="$(PELICAN_RUN_DIR="$work/run2" timeout 20 "$PELICAN" daemon --foreground --cgroup-root "$cg-second" 2>&1 </dev/null)"; rc2=$?
  if [[ $rc2 -ne 0 && "$out2" == *"locked by another process"* && "$(cat "$work/etc/pelican.toml")" == "$cfg_before" && "$(cat "$work/data/FORMAT")" == "$fmt_before" ]] && timeout 10 "$PELICAN" status >/dev/null 2>&1; then
    ok "lock: a second daemon on the same data dir refuses at the store lock; the first keeps serving"
  else notok "lock: second daemon"; diag "rc=$rc2 $(tail -n 5 <<<"$out2")"; fi
  rmdir "$cg-second" 2>/dev/null || true
  out="$(P migrate --prune 2>&1)"; rc=$?
  [[ $rc -ne 0 && "$out" == *"running pelican daemon"* ]] && ok "lock: migrate --prune refuses while the daemon holds the data dir" || { notok "lock: prune while running"; diag "rc=$rc $out"; }
  dstop
else notok "prune: second start"; diag "$(tail -n 20 "$work/new2.log")"; fi
out="$(P migrate --prune 2>&1)"
[[ "$out" == "no migration backups" ]] && ok "prune: migrate --prune with nothing left says so" || { notok "prune: migrate --prune"; diag "$out"; }

# ---------------------------------------------------------------- newer
printf 'format = 99\nwritten_by = pelican 9.9.9\n' >"$work/data/FORMAT"
: >"$work/newer.log"
if dstart "$PELICAN" "$work/newer.log"; then
  notok "newer: the daemon started on a newer format"; dstop
else
  if grep -q 'Downgrade is not supported' "$work/newer.log" && grep -q 'format 99' "$work/newer.log"; then
    ok "newer: the daemon refuses format 99 and says downgrade is not supported"
  else notok "newer: refusal message"; diag "$(tail -n 10 "$work/newer.log")"; fi
fi
[[ "$(cat "$work/data/FORMAT")" == $'format = 99\nwritten_by = pelican 9.9.9' ]] && ok "newer: FORMAT left untouched" || notok "newer: FORMAT changed"
out="$(P migrate --check 2>&1)"; rc=$?
check "newer: migrate --check exits 1 and names the problem" bash -c '[[ $1 -eq 1 && "$2" == *"Downgrade is not supported"* ]]' _ "$rc" "$out" || diag "rc=$rc $out"

echo "1..$n"
[[ $failed -eq 0 ]]
