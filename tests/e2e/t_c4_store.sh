#!/usr/bin/env bash
# c4 store: crash + fault injection against the real daemon journal.
# 1. Every acknowledged emit is inside the durable COMMIT boundary
#    (checked after SIGKILL, no clean close).
# 2. Restart after SIGKILL keeps every acknowledged record (seqs keep rising;
#    after a SIGKILL they continue above the seq floor, so they may jump).
# 3. A bit flip in the last acknowledged frame is reported as corruption,
#    never truncated as a torn tail.
# 4. A torn newest COMMIT slot falls back to the older slot; with no valid
#    slot a bad tail fails closed (corrupt, file untouched); with only the
#    older slot valid (newest damaged) a bad tail also fails closed: the
#    older boundary may lag acknowledged frames.
# COMMIT layout: slot 0 at byte 0, slot 1 at byte 4096 (separate blocks).
# Runs as any user (temp data dir; no cgroup or host changes).
set -euo pipefail

fail() { echo "FAIL: $*" >&2; [[ -n "${work:-}" && -f "$work/run/pelican.log" ]] && tail -n 20 "$work/run/pelican.log" >&2; exit 1; }

work="$(mktemp -d /tmp/pelican-c4-e2e.XXXXXX)"
pid=""
cleanup() {
  if [[ -n "$pid" ]]; then kill -9 "$pid" 2>/dev/null || true; fi
  if [[ -n "${cg:-}" && -d "$cg" ]]; then
    for _ in $(seq 40); do [[ -s "$cg/cgroup.procs" ]] || break; sleep 0.05; done
    find "$cg" -depth -type d -exec rmdir {} \; 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

export PELICAN_RUN_DIR="$work/run" PELICAN_DATA_DIR="$work/data" PELICAN_CONFIG_DIR="$work/etc"
# Keep the daemon off the real /sys/fs/cgroup/pelican: give it a test-owned root.
cg="/sys/fs/cgroup/pelican-test-c4-$$"
[[ -e "$cg" ]] && { echo "Bail out! $cg already exists"; exit 1; }
seg="$work/data/journal/seg-0000000000000001.log"
commit="$work/data/journal/COMMIT"

start() {
  "$PELICAN" daemon --cgroup-root "$cg" >"$work/start.out" 2>&1 || { cat "$work/start.out"; fail "daemon start"; }
  pid="$(cat "$PELICAN_RUN_DIR/pelican.pid")"
}
crash() {
  kill -9 "$pid"
  for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.05; done
  kill -0 "$pid" 2>/dev/null && fail "daemon survived SIGKILL"
  pid=""
}
u64at() { od -A n -t u8 -j "$2" -N 8 "$1" | tr -d ' '; }
# Boundary offset of the newest valid-looking slot (by counter).
boundary() {
  local c0 c1
  c0="$(u64at "$commit" 4)"; c1="$(u64at "$commit" 4100)"
  if (( c0 > c1 )); then u64at "$commit" 20; else u64at "$commit" 4116; fi
}
newest_slot_off() {
  local c0 c1
  c0="$(u64at "$commit" 4)"; c1="$(u64at "$commit" 4100)"
  if (( c0 > c1 )); then echo 0; else echo 4096; fi
}
flip_byte() { # file offset
  local b
  b="$(od -A n -t u1 -j "$2" -N 1 "$1" | tr -d ' ')"
  printf "$(printf '\\%03o' $(( b ^ 0x10 )))" | dd of="$1" bs=1 seek="$2" conv=notrunc status=none
}
# A corrupt journal makes the daemon refuse to start (fail closed) and name it.
start_refused_corrupt() {
  if "$PELICAN" daemon --cgroup-root "$cg" >"$work/start.out" 2>&1; then
    pid="$(cat "$PELICAN_RUN_DIR/pelican.pid")"; fail "$1: daemon started on a corrupt journal"
  fi
  cat "$work/start.out" "$PELICAN_RUN_DIR/pelican.log" 2>/dev/null | grep -q 'Corrupt' || fail "$1: refusal does not name the corruption: $(cat "$work/start.out")"
  pid=""
}
emit_seq() { "$PELICAN" emit c4.e2e "$1" | sed -n 's/.*seq=\([0-9]*\).*/\1/p'; }
# The next emit's seq must be above the previous one (never reused).
above() { # seq what
  [[ -n "$1" ]] && (( $1 > last )) || fail "$2: seq '$1' not above $last"
  last=$1
}
store_degraded() { "$PELICAN" status 2>&1 | grep -E 'store: journal' || true; }

# ---- 1 + 2: acknowledged records survive SIGKILL, boundary covers them
start
for i in 1 2 3; do
  s="$(emit_seq "{\"i\":$i}")"
  [[ "$s" == "$i" ]] || fail "emit $i got seq '$s'"
done
last=3
crash
size="$(stat -c %s "$seg")"
[[ "$(head -c 4 "$commit")" == "PJC2" ]] || fail "COMMIT format"
[[ "$(dd if="$commit" bs=1 skip=4096 count=4 status=none)" == "PJC2" ]] || fail "COMMIT slot 1 not in its own 4 KiB block"
b="$(boundary)"
[[ "$b" == "$size" ]] || fail "COMMIT boundary $b != durable segment length $size after SIGKILL"
start
[[ -z "$(store_degraded)" ]] || fail "journal degraded after clean crash: $(store_degraded)"
s="$(emit_seq '{"i":4}')"
above "$s" "seq after restart"
crash
size="$(stat -c %s "$seg")"
[[ "$(boundary)" == "$size" ]] || fail "boundary after restart"

# ---- 3: bit flip in the last acknowledged frame: corrupt, not truncated
flip_byte "$seg" $(( size - 1 ))
start_refused_corrupt "bit flip in an acknowledged frame"
[[ "$(stat -c %s "$seg")" == "$size" ]] || fail "damaged acknowledged frame was truncated"
flip_byte "$seg" $(( size - 1 )) # repair

# ---- 4a: torn newest COMMIT slot -> older slot, records kept
slot="$(newest_slot_off)"
printf '\xde\xad\xbe\xef' | dd of="$commit" bs=1 seek=$(( slot + 28 )) conv=notrunc status=none
start
[[ -z "$(store_degraded)" ]] || fail "torn COMMIT slot not tolerated: $(store_degraded)"
s="$(emit_seq '{"i":5}')"
above "$s" "seq after torn slot"
crash
size="$(stat -c %s "$seg")"

# ---- 4c: newest slot damaged (only the older, lagging slot valid) + bad
# last frame: fail closed, the acknowledged frame is not cut
slot="$(newest_slot_off)"
printf '\xde\xad\xbe\xef' | dd of="$commit" bs=1 seek=$(( slot + 28 )) conv=notrunc status=none
flip_byte "$seg" $(( size - 1 ))
start_refused_corrupt "damaged newest COMMIT slot + bad tail"
cat "$work/start.out" "$PELICAN_RUN_DIR/pelican.log" 2>/dev/null | grep -q 'ambiguous COMMIT' || fail "refusal does not name the ambiguous boundary: $(cat "$work/start.out")"
[[ "$(stat -c %s "$seg")" == "$size" ]] || fail "acknowledged frame cut on an older COMMIT slot"
flip_byte "$seg" $(( size - 1 )) # repair; the damaged slot alone is tolerated
start
s="$(emit_seq '{"i":6}')"
above "$s" "seq after damaged slot"
crash
size="$(stat -c %s "$seg")"

# ---- 4b: no valid slot + bad tail: fail closed, file untouched
head -c 32 /dev/zero | tr '\0' '\356' | dd of="$commit" bs=1 conv=notrunc status=none
head -c 32 /dev/zero | tr '\0' '\356' | dd of="$commit" bs=1 seek=4096 conv=notrunc status=none
flip_byte "$seg" $(( size - 1 ))
start_refused_corrupt "bad tail without a COMMIT boundary"
[[ "$(stat -c %s "$seg")" == "$size" ]] || fail "tail cut without a boundary"
# A clean journal with an unreadable COMMIT opens and rewrites it.
flip_byte "$seg" $(( size - 1 ))
start
[[ -z "$(store_degraded)" ]] || fail "clean journal refused: $(store_degraded)"
s="$(emit_seq '{"i":7}')"
above "$s" "seq after COMMIT rewrite"
crash
[[ "$(boundary)" == "$(stat -c %s "$seg")" ]] || fail "COMMIT not rewritten"

echo "ok: c4 store crash/fault e2e"
