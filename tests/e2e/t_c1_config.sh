#!/usr/bin/env bash
# c1 config: get/set/init against real files, comment preservation, atomic
# rewrite, validation errors with line:col, unknown-key warnings, and (when
# run as root) the rootless XDG location under a temp user.
set -euo pipefail
P="$PELICAN"
tmp="$(mktemp -d /tmp/pelican-c1-e2e.XXXXXX)"
user="${PTC1_USER:-ptc1$$}"
user_created=0 # cleanup removes the user only if this run created it
cleanup() {
  if [[ $user_created -eq 1 ]]; then userdel "$user" >/dev/null 2>&1 || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
cfg="$tmp/etc/pelican.toml"

# Missing file: defaults.
[[ "$("$P" config get --config "$cfg" host.memory)" == "6GiB" ]] || fail "default host.memory"
[[ "$("$P" config get --config "$cfg" hibernation.idle_timeout)" == "5m" ]] || fail "default idle_timeout"
[[ "$("$P" config get --config "$cfg" instance.pids_max)" == "4096" ]] || fail "default pids_max"
[[ "$("$P" config get --config "$cfg" instance.swap_max)" == "0B" ]] || fail "default swap_max"
[[ "$("$P" config get --config "$cfg" scheduler.cross_owner_preemption)" == "false" ]] || fail "default cross_owner_preemption"
"$P" config get --config "$cfg" | grep -q '^\[security\]$' || fail "dump has [security]"
"$P" config get --config "$cfg" | grep -q '^network_bandwidth = "100Mbps"$' || fail "dump has rate"

# set on a missing file creates it (and its directory).
"$P" config set --config "$cfg" host.memory 8GiB
[[ "$("$P" config get --config "$cfg" host.memory)" == "8GiB" ]] || fail "set creates file"
grep -q '^memory = "8GiB"$' "$cfg" || fail "file content after set"
# PELICAN_CONFIG_DIR is followed by set/init/get (like the daemon): the
# write lands only there, never in the live /etc/pelican or XDG config.
envd="$tmp/envdir"
declare -A sum_before=()
# The live /etc/pelican is another tenant's; only a run that opts in reads it.
live=()
[[ ${PELICAN_E2E_LIVE:-0} == 1 ]] && live=(/etc/pelican/pelican.toml)
for f in "${live[@]}" "${XDG_CONFIG_HOME:-${HOME:-/nonexistent}/.config}/pelican/pelican.toml"; do
  if [[ -e "$f" ]]; then sum_before["$f"]="$(sha256sum "$f")"; else sum_before["$f"]="absent"; fi
done
PELICAN_CONFIG_DIR="$envd" "$P" config set host.cpu 1.5 || fail "set with PELICAN_CONFIG_DIR"
grep -q '^cpu = 1.5$' "$envd/pelican.toml" || fail "PELICAN_CONFIG_DIR set did not write there"
[[ "$(PELICAN_CONFIG_DIR="$envd" "$P" config get host.cpu)" == "1.5" ]] || fail "PELICAN_CONFIG_DIR get"
rm -f "$envd/pelican.toml"
PELICAN_CONFIG_DIR="$envd" "$P" config init >/dev/null || fail "init with PELICAN_CONFIG_DIR"
[[ -s "$envd/pelican.toml" ]] || fail "PELICAN_CONFIG_DIR init did not write there"
# Elevated (sudo) root: the env overrides are ignored with a note. Checked
# without writing: init without --force on the existing live file refuses.
if [[ ${PELICAN_E2E_LIVE:-0} == 1 && $(id -u) -eq 0 && -f /etc/pelican/pelican.toml ]]; then
  rm -f "$envd/pelican.toml"
  out="$(SUDO_USER=nobody PELICAN_CONFIG_DIR="$envd" "$P" config init 2>&1)" && fail "elevated init over the live file succeeded"
  [[ "$out" == *"ignoring PELICAN_CONFIG_DIR/PELICAN_CONFIG"* ]] || fail "elevated note missing: $out"
  [[ "$out" == *"/etc/pelican/pelican.toml already exists"* ]] || fail "elevated init did not target /etc/pelican: $out"
  [[ ! -e "$envd/pelican.toml" ]] || fail "elevated init followed PELICAN_CONFIG_DIR"
else
  echo "note: elevated-env check skipped (it reads the live /etc/pelican; set PELICAN_E2E_LIVE=1 to run it)"
fi
# init --force replaces only a file named pelican.toml.
echo 'keep = 1' >"$tmp/other.toml"
"$P" config init --config "$tmp/other.toml" --force 2>/dev/null && fail "init --force replaced other.toml"
[[ "$(cat "$tmp/other.toml")" == "keep = 1" ]] || fail "other.toml changed"
for f in "${!sum_before[@]}"; do
  now="absent"; [[ -e "$f" ]] && now="$(sha256sum "$f")"
  [[ "$now" == "${sum_before[$f]}" ]] || fail "PELICAN_CONFIG_DIR run changed $f"
done
# Memory values take human units ("512M", "1G"), never raw bytes only.
"$P" config set --config "$cfg" instance.memory_max 1G || fail "set memory_max 1G"
[[ "$("$P" config get --config "$cfg" instance.memory_max)" == "1GiB" ]] || fail "memory_max 1G"
"$P" config set --config "$cfg" instance.swap_max 512M || fail "set swap_max 512M"
[[ "$("$P" config get --config "$cfg" instance.swap_max)" == "512MiB" ]] || fail "swap_max 512M"

# Hand-written file with comments and a table of its own.
cat >"$cfg" <<'EOF'
# operator notes: keep this comment
[host]
memory = "6GiB"   # budget for pelican
cpu = 3.0

[governor]
park_after = "0s"   # idle parking
EOF
# A hard link pins the original inode, so its number cannot be reused by a
# later file (ext4 reuses freed inode numbers). If set rewrote in place, the
# link would see the new text; after rename-replace it keeps the old text.
orig="$tmp/orig.hardlink"
ln "$cfg" "$orig"
orig_sum="$(sha256sum <"$orig")"
"$P" config set --config "$cfg" host.memory 5GiB
"$P" config set --config "$cfg" host.swap 512M
"$P" config set --config "$cfg" host.cpu 2
"$P" config set --config "$cfg" runtime.max_instances 500
"$P" config set --config "$cfg" governor.park_after 30s
"$P" config set --config "$cfg" governor.no_park '["web-*"]'
grep -q '^# operator notes: keep this comment$' "$cfg" || fail "comment lost"
grep -q '^memory = "5GiB"   # budget for pelican$' "$cfg" || fail "inline comment lost or value wrong"
[[ "$("$P" config get --config "$cfg" host.swap)" == "512MiB" ]] || fail "512M swap"
grep -q '^cpu = 2.0$' "$cfg" || fail "cpu"
grep -q '^\[runtime\]$' "$cfg" || fail "runtime table appended"
[[ "$("$P" config get --config "$cfg" governor.park_after)" == "30s" ]] || fail "governor.park_after"
[[ "$("$P" config get --config "$cfg" governor.no_park)" == '["web-*"]' ]] || fail "governor.no_park"
[[ "$(sha256sum <"$orig")" == "$orig_sum" ]] || fail "not replaced by rename (original inode was edited in place)"
[[ "$(stat -c %h "$orig")" -eq 1 && "$(stat -c %i "$cfg")" != "$(stat -c %i "$orig")" ]] || fail "not replaced by rename (config still linked to the original inode)"
rm -f "$orig"
ls "$tmp/etc" | grep -q '\.tmp\.' && fail "temp file left behind"

# Several pairs in one call: the whole result is validated, so order is free
# (memory_default above the old memory_max, host.memory last, and reversed).
mp="$tmp/multi.toml"; cp "$cfg" "$mp"
"$P" config set --config "$mp" --no-reload instance.memory_default=3GiB instance.memory_max=4GiB host.memory=16GiB || fail "multi-pair set (default,max,host) refused"
"$P" config set --config "$mp" --no-reload host.memory=6GiB instance.memory_max=2GiB instance.memory_default=512MiB || fail "multi-pair set (host,max,default) refused"
[[ "$("$P" config get --config "$mp" instance.memory_default)" == *512* ]] || fail "multi-pair set did not apply"

# Invalid set: refused, file untouched.
before="$(sha256sum "$cfg")"
if "$P" config set --config "$cfg" instance.memory_max 9GiB 2>"$tmp/err"; then fail "accepted memory_max > host.memory"; fi
grep -q 'exceeds the host budget' "$tmp/err" || fail "budget message: $(cat "$tmp/err")"
if "$P" config set --config "$cfg" scheduler.memory_low_watermark 0.95 2>"$tmp/err"; then fail "accepted low >= high"; fi
if "$P" config set --config "$cfg" host.memory lots 2>"$tmp/err"; then fail "accepted bad size"; fi
grep -q 'expected a size' "$tmp/err" || fail "size message"
if "$P" config set --config "$cfg" host.colour red 2>"$tmp/err"; then fail "accepted unknown key"; fi
grep -q "unknown key 'host.colour'" "$tmp/err" || fail "unknown key message"
[[ "$(sha256sum "$cfg")" == "$before" ]] || fail "file changed by a refused set"

# Concurrent sets of different keys: none may be lost (flock on <config>.lock).
conc="$tmp/conc/pelican.toml"
for round in 1 2 3 4 5 6; do
  rm -f "$conc"
  pids=()
  "$P" config set --config "$conc" host.cpu 2 & pids+=($!)
  "$P" config set --config "$conc" host.storage 50GiB & pids+=($!)
  "$P" config set --config "$conc" host.swap 1GiB & pids+=($!)
  "$P" config set --config "$conc" runtime.max_instances 100 & pids+=($!)
  "$P" config set --config "$conc" security.network allow & pids+=($!)
  "$P" config set --config "$conc" hibernation.idle_timeout 30s & pids+=($!)
  "$P" config set --config "$conc" instance.cpu_weight 150 & pids+=($!)
  "$P" config set --config "$conc" host.memory 7GiB & pids+=($!)
  for p in "${pids[@]}"; do wait "$p" || fail "concurrent set failed (round $round)"; done
  got="$("$P" config get --config "$conc")"
  for want in 'cpu = 2.0' 'storage = "50GiB"' 'swap = "1GiB"' 'max_instances = 100' 'network = "allow"' \
    'idle_timeout = "30s"' 'cpu_weight = 150' 'memory = "7GiB"'; do
    grep -qF "$want" <<<"$got" || fail "lost update '$want' in round $round"
  done
done

# Usage errors exit 64.
set +e
"$P" config set --config "$cfg" host.memory >/dev/null 2>&1; [[ $? -eq 64 ]] || fail "set usage exit"
"$P" config get --config >/dev/null 2>&1; [[ $? -eq 64 ]] || fail "--config without path"
"$P" config get --config "$cfg" no.such.key >/dev/null 2>&1; [[ $? -eq 1 ]] || fail "unknown get key exit"
set -e

# Parse errors give file:line:col.
bad="$tmp/bad.toml"
printf '[host]\nmemory = "6GiB"\nnetwork = deny\n' >"$bad"
if "$P" config get --config "$bad" 2>"$tmp/err"; then fail "accepted bare word"; fi
grep -q "$bad:3:11: bare word 'deny'" "$tmp/err" || fail "line:col: $(cat "$tmp/err")"

# Unknown keys warn but load.
warn="$tmp/warn.toml"
printf '[host]\nmemroy = "1GiB"\n' >"$warn"
out="$("$P" config get --config "$warn" host.memory 2>"$tmp/err")"
[[ "$out" == "6GiB" ]] || fail "warned file value"
grep -q "warning: $warn:2:1: unknown key 'host.memroy'" "$tmp/err" || fail "warning text: $(cat "$tmp/err")"

# Inline tables parse (c9 writes env = { ... }); a [host.future]-only file
# gets a real [host] header on set.
inl="$tmp/inline.toml"
printf 'host = { cpu = 2, memory = "8GiB" }\n' >"$inl"
[[ "$("$P" config get --config "$inl" host.memory)" == "8GiB" ]] || fail "inline table get"
printf '[host.future]\nx = 1\n' >"$inl"
"$P" config set --config "$inl" host.cpu 2 2>/dev/null
grep -q '^\[host\]$' "$inl" || fail "implicit [host] header: $(cat "$inl")"
[[ "$("$P" config get --config "$inl" host.cpu 2>/dev/null)" == "2.0" ]] || fail "implicit table round trip"

# Trusted path chain (root): no writes through symlinks or untrusted dirs.
if [[ "$(id -u)" -eq 0 ]]; then
  victim="$(mktemp "$tmp/victim.XXXXXX")" # stand-in for an /etc file
  echo 'secret' >"$victim"
  ln -s "$victim" "$tmp/link.toml"
  if "$P" config set --config "$tmp/link.toml" host.cpu 2 2>"$tmp/err"; then fail "root wrote through a symlink"; fi
  grep -q 'will not read or write a config through a symlink' "$tmp/err" || fail "symlink message: $(cat "$tmp/err")"
  [[ "$(cat "$victim")" == "secret" && -L "$tmp/link.toml" ]] || fail "symlink target changed"
  if "$P" config init --config "$tmp/link.toml" --force 2>/dev/null; then fail "init wrote through a symlink"; fi
  [[ "$(cat "$victim")" == "secret" ]] || fail "init changed symlink target"
  mkdir "$tmp/nobody"
  chown 65534:65534 "$tmp/nobody"
  if "$P" config set --config "$tmp/nobody/pelican.toml" host.cpu 2 2>"$tmp/err"; then fail "root wrote in a uid 65534 dir"; fi
  grep -q "nobody is not trusted (owner uid 65534" "$tmp/err" || fail "untrusted dir message: $(cat "$tmp/err")"
  [[ -z "$(ls -A "$tmp/nobody")" ]] || fail "files created in the untrusted dir"
  ln -s "$tmp/etc" "$tmp/etclink"
  if "$P" config set --config "$tmp/etclink/pelican.toml" host.cpu 2 2>"$tmp/err"; then fail "root wrote via a symlinked dir"; fi
  grep -q 'is a symlink; config writes need a path of real directories' "$tmp/err" || fail "symlinked dir message: $(cat "$tmp/err")"
  # A pre-planted lock that is not ours is refused.
  mkdir "$tmp/lk"
  touch "$tmp/lk/pelican.toml.lock"
  chown 65534 "$tmp/lk/pelican.toml.lock"
  if "$P" config set --config "$tmp/lk/pelican.toml" host.cpu 2 2>"$tmp/err"; then fail "accepted a foreign lock file"; fi
  grep -q 'refusing lock file' "$tmp/err" || fail "lock message: $(cat "$tmp/err")"
  # Our own lock left readable by others (0644) is refused too.
  rm -f "$tmp/lk/pelican.toml.lock"
  install -m 0644 /dev/null "$tmp/lk/pelican.toml.lock"
  if "$P" config set --config "$tmp/lk/pelican.toml" host.cpu 2 2>"$tmp/err"; then fail "accepted a 0644 lock file"; fi
  grep -q 'mode 0644' "$tmp/err" || fail "0644 lock message: $(cat "$tmp/err")"
  # A sticky world-writable dir (like /tmp) cannot hold the config itself.
  mkdir -m 1777 "$tmp/sticky"
  if "$P" config set --config "$tmp/sticky/pelican.toml" host.cpu 2 2>"$tmp/err"; then fail "wrote a config into a sticky dir"; fi
  grep -q 'writable by others (mode 1777)' "$tmp/err" || fail "sticky dir message: $(cat "$tmp/err")"
  [[ -z "$(ls -A "$tmp/sticky")" ]] || fail "files created in the sticky dir"
  # The read path (config get, daemon load) uses the same chain as root.
  if "$P" config get --config "$tmp/link.toml" 2>"$tmp/err"; then fail "root loaded a symlinked config"; fi
  grep -q 'refusing to load: .*will not read or write a config through a symlink' "$tmp/err" || fail "load symlink message: $(cat "$tmp/err")"
  ro="$tmp/ro/pelican.toml"
  "$P" config set --config "$ro" host.cpu 2
  chmod 0666 "$ro"
  if "$P" config get --config "$ro" 2>"$tmp/err"; then fail "root loaded a world-writable config"; fi
  grep -q 'is not trusted (owner uid 0, mode 0666)' "$tmp/err" || fail "load mode message: $(cat "$tmp/err")"
  chmod 0644 "$ro"
  [[ "$("$P" config get --config "$ro" host.cpu)" == "2.0" ]] || fail "trusted load after fix"
fi
ls "$tmp" "$tmp/etc" | grep -q '\.tmp\.' && fail "temp file left behind"

# Rootless: the default location is $XDG_CONFIG_HOME/pelican/pelican.toml.
if [[ "$(id -u)" -eq 0 ]] && command -v useradd >/dev/null && command -v runuser >/dev/null; then
  id "$user" >/dev/null 2>&1 && fail "temp user $user already exists (not ours; left untouched)"
  useradd --no-create-home --home-dir "$tmp/home" --shell /usr/sbin/nologin "$user"
  user_created=1
  mkdir -p "$tmp/home/xdg" "$tmp/bin"
  cp "$P" "$tmp/bin/pelican"
  chmod 755 "$tmp" "$tmp/bin" "$tmp/bin/pelican"
  chown -R "$user" "$tmp/home"
  as_user() { runuser -u "$user" -- env -i HOME="$tmp/home" XDG_CONFIG_HOME="$tmp/home/xdg" "$tmp/bin/pelican" "$@"; }
  if as_user config set host.memory 2GiB 2>"$tmp/err"; then fail "rootless: accepted host.memory below instance.memory_max"; fi
grep -q "xdg/pelican/pelican.toml: instance.memory_max (4GiB) exceeds the host budget" "$tmp/err" || fail "rootless refusal: $(cat "$tmp/err")"
  as_user config set security.network allow
  [[ -f "$tmp/home/xdg/pelican/pelican.toml" ]] || fail "rootless file not at XDG path"
  [[ "$(stat -c %U "$tmp/home/xdg/pelican/pelican.toml")" == "$user" ]] || fail "rootless file owner"
  [[ "$(as_user config get security.network)" == "allow" ]] || fail "rootless get"
  # Without root a symlinked config is followed and the link kept.
  runuser -u "$user" -- sh -c "mkdir -p '$tmp/home/dots' && echo '[host]' >'$tmp/home/dots/p.toml' && ln -s '$tmp/home/dots/p.toml' '$tmp/home/xdg/linked.toml'"
  runuser -u "$user" -- env -i HOME="$tmp/home" "$tmp/bin/pelican" config set --config "$tmp/home/xdg/linked.toml" host.cpu 2
  [[ -L "$tmp/home/xdg/linked.toml" ]] || fail "rootless: symlink replaced"
  grep -q '^cpu = 2.0$' "$tmp/home/dots/p.toml" || fail "rootless: symlink target not written"
  userdel "$user"
  user_created=0
  id "$user" >/dev/null 2>&1 && fail "temp user not removed"
fi
echo ok
