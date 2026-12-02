#!/usr/bin/env bash
# p6-store: the StorageBackend plug ([storage]), end to end, as root.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_p6_store.sh
#
# Phase 1, backend = "local" (<data_dir>/store): checkpoint export (the
# object is a valid .tar.zst: zstd -t, tar --zstd -t), rm + import gives
# the same files back, import of an existing / missing checkpoint is
# refused; offload_after: a hibernated instance's workspace is archived,
# the local copy freed, checkpoint refused while offloaded, resume brings
# it back byte for byte and deletes the remote object.
# Phase 2, backend = "s3" against tests/mock/s3_mock.py (stdlib Python,
# plain HTTP on 127.0.0.1, verifies every SigV4 signature): export with a
# multipart upload (part_size 5MiB), import, offload + resume; the mock
# refuses an unsigned request; a daemon with a wrong secret key gets a
# clear SignatureDoesNotMatch error.
# Creates: a mktemp dir, cgroups /sys/fs/cgroup/pelican-test-p6store-<pid>
# (daemon) and ...-mock-<pid> (the mock, 256M); removes exactly those.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_p6_store: no binary at $PELICAN" >&2; exit 2; }
[[ $(id -u) -eq 0 ]] || { echo "1..0 # SKIP needs root"; exit 0; }
for b in python3 zstd tar sha256sum curl; do command -v $b >/dev/null || { echo "1..0 # SKIP needs $b"; exit 0; }; done

work="$(mktemp -d /tmp/pelican-p6store-XXXX)"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
cg="/sys/fs/cgroup/pelican-test-p6store-$$"; mcg="/sys/fs/cgroup/pelican-test-p6store-mock-$$"
daemon_pid="" mock_on=0
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
stop_daemon() {
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  daemon_pid=""
}
cleanup() {
  stop_daemon
  [[ $mock_on -eq 1 ]] && kill_cgroup_tree "$mcg"
  kill_cgroup_tree "$cg"
  local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 120 "$PELICAN" "$@"; }
D="$PELICAN_DATA_DIR/instances"

base_cfg() {
  cat <<EOF
[instance]
memory_min = "32MiB"
memory_default = "64MiB"
storage_max = "256MiB"

[security]
network = "deny"
EOF
}

start_daemon() {
  local logf="$work/daemon-$1.log"
  ("$PELICAN" daemon --foreground --cgroup-root "$cg") >"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  local up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
  if [[ $up -eq 1 ]]; then ok "daemon up ($1)"; else notok "daemon up ($1)"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
}

# Files in the instance's workspace: small text, a nested dir, a symlink and
# a 7 MiB random file (bigger than one 5 MiB multipart part).
fill() {
  # Written straight into the instance's tree (an exec needs a sandbox user
  # this test does not create); owner 12345 checks ownership survives.
  (cd "$D/$1/workspace" && mkdir -p sub/deep && echo hello >a.txt && echo nested >sub/deep/n.txt && ln -s a.txt link \
    && head -c 7340032 /dev/urandom >big.bin && chmod 640 a.txt && chmod 750 sub && chown -hR 12345:12345 .)
}
sums() { (cd "$1" && find . \( -type f -o -type l -o -type d \) -printf '%p %m %U:%G %l\n' | sort && find . -type f -print0 | sort -z | xargs -0 sha256sum); }
state_of() { P status "$1" 2>/dev/null | awk -F': *' '/^ *state/{print $2; exit}'; }
wait_marker() { for _ in $(seq 120); do [[ -f $D/$1/offloaded.json ]] && return 0; sleep 0.25; done; return 1; }

# --- phase 1: local backend ------------------------------------------------------
{ base_cfg; cat <<EOF

[storage]
backend = "local"
offload_after = "1s"
EOF
} >"$PELICAN_CONFIG_DIR/pelican.toml"
start_daemon local
out="$(P spawn w1 2>&1)" && ok "spawn w1" || { notok "spawn w1"; diag "$out"; }
fill w1
check "w1 workspace filled" test -s "$D/w1/workspace/big.bin"
sums "$D/w1/workspace" >"$work/w1.sums"
out="$(P checkpoint w1 c1 2>&1)"; check "checkpoint w1 c1" test $? -eq 0 || diag "$out"
sums "$D/w1/checkpoints/c1" >"$work/c1-before.sums"
out="$(P checkpoint export w1 c1 2>&1)"; rc=$?
check "checkpoint export w1 c1 (local)" test $rc -eq 0 || diag "$out"
obj="$PELICAN_DATA_DIR/store/instances/w1/checkpoints/c1.tar.zst"
check "the object is at <data_dir>/store/instances/w1/checkpoints/c1.tar.zst" test -s "$obj"
check "the object is valid zstd (zstd -t)" zstd -qt "$obj"
list="$(tar --zstd -tf "$obj" 2>&1)"
check "the object is a tar holding manifest.json and workspace/big.bin" bash -c "grep -qx manifest.json <<<'$list' && grep -qx workspace/big.bin <<<'$list'"
P checkpoint rm w1 c1 >/dev/null 2>&1
out="$(P checkpoint import w1 c1 2>&1)"; rc=$?
check "checkpoint import w1 c1 (local)" test $rc -eq 0 || diag "$out"
check "the imported checkpoint is listed" bash -c "P() { timeout 60 '$PELICAN' \"\$@\"; }; P checkpoint list w1 | grep -q '^c1 '"
sums "$D/w1/checkpoints/c1" >"$work/c1.sums"
check "imported checkpoint = the exported one, whole (paths, modes, owners, links, sha256)" cmp -s "$work/c1-before.sums" "$work/c1.sums" || diag "$(diff "$work/c1-before.sums" "$work/c1.sums" | head)"
out="$(P checkpoint import w1 c1 2>&1)"; rc=$?
check "import over an existing checkpoint is refused" bash -c "[[ $rc -ne 0 ]] && grep -q 'already has a checkpoint' <<<'$out'" || diag "$out"
out="$(P checkpoint import w1 nope 2>&1)"; rc=$?
check "import of a missing object: not found" bash -c "[[ $rc -ne 0 ]] && grep -q 'has no instances/w1/checkpoints/nope.tar.zst' <<<'$out'" || diag "$out"

# offload_after
out="$(P hibernate w1 2>&1)"; check "hibernate w1" test $? -eq 0 || diag "$out"
if wait_marker w1; then ok "w1 offloaded within the pass (marker written)"; else notok "w1 offloaded"; diag "$(tail -5 "$work/daemon-local.log")"; fi
check "local workspace freed" test -z "$(ls -A "$D/w1/workspace" 2>/dev/null)"
check "archive stored at instances/w1/workspace.tar.zst" test -s "$PELICAN_DATA_DIR/store/instances/w1/workspace.tar.zst"
out="$(P checkpoint w1 c2 2>&1)"; rc=$?
check "checkpoint of an offloaded instance is refused (resume first)" bash -c "[[ $rc -ne 0 ]] && grep -q offloaded <<<'$out'" || diag "$out"
out="$(P resume w1 2>&1)"; check "resume w1" test $? -eq 0 || diag "$out"
sums "$D/w1/workspace" >"$work/w1b.sums"
check "resumed workspace = original" cmp -s "$work/w1.sums" "$work/w1b.sums" || diag "$(diff "$work/w1.sums" "$work/w1b.sums" | head)"
check "marker removed" test ! -e "$D/w1/offloaded.json"
check "remote workspace object deleted after the restore" test ! -e "$PELICAN_DATA_DIR/store/instances/w1/workspace.tar.zst"
grep -q "storage: offloaded w1" "$work/daemon-local.log" && ok "daemon logged the offload" || notok "daemon logged the offload"
stop_daemon

# --- phase 2: s3 backend against the mock ---------------------------------------------
mkdir "$mcg" && mock_on=1 && echo 256M >"$mcg/memory.max"
mdir="$work/s3"; mkdir -p "$mdir"; mlog="$work/s3.log"; : >"$mlog"
# shellcheck disable=SC2016
bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$mcg" \
  python3 -I "$repo/tests/mock/s3_mock.py" --dir "$mdir" --port-file "$work/s3.port" --log "$mlog" \
  --access-key AKIAPELICANTEST --secret-key 'pelican/test+secret/key' >"$work/s3mock.out" 2>&1 </dev/null &
disown
for _ in $(seq 100); do [[ -s $work/s3.port ]] && break; sleep 0.1; done
mport="$(cat "$work/s3.port" 2>/dev/null)"
check "mock S3 listening (in its test cgroup)" test -n "$mport" || { diag "$(cat "$work/s3mock.out")"; echo "1..$n"; exit 1; }
code="$(curl -s -o /dev/null -w '%{http_code}' -X PUT --data x "http://127.0.0.1:$mport/pelican-test/x")"
check "the mock refuses an unsigned request (403)" test "$code" = 403

s3cfg() {
  printf 'AKIAPELICANTEST:%s\n' "$1" >"$work/etc/s3.keys"; chmod 600 "$work/etc/s3.keys"
  { base_cfg; cat <<EOF

[storage]
backend = "s3"
offload_after = "1s"

[storage.s3]
endpoint = "http://127.0.0.1:$mport"
bucket = "pelican-test"
region = "us-east-1"
prefix = "host-a/"
credentials = "s3-test"
path_style = true
part_size = "5MiB"

[secrets.s3-test]
kind = "aws-keys"
file = "$work/etc/s3.keys"
EOF
  } >"$PELICAN_CONFIG_DIR/pelican.toml"
}
s3cfg 'pelican/test+secret/key'
start_daemon s3
out="$(P checkpoint w1 c2 2>&1)"; check "checkpoint w1 c2" test $? -eq 0 || diag "$out"
sums "$D/w1/checkpoints/c2" >"$work/c2-before.sums"
out="$(P checkpoint export w1 c2 2>&1)"; rc=$?
check "checkpoint export w1 c2 (s3)" test $rc -eq 0 || { diag "$out"; diag "$(tail -5 "$mlog")"; }
sobj="$mdir/buckets/pelican-test/host-a/instances/w1/checkpoints/c2.tar.zst"
check "object stored under the prefix in the bucket" test -s "$sobj"
check "S3 object is valid zstd + tar" bash -c "zstd -qt '$sobj' && tar --zstd -tf '$sobj' | grep -qx workspace/big.bin"
nparts="$(grep -c '"method": "PUT".*partNumber=' "$mlog")"
check "export went up as a multipart upload ($nparts parts of 5MiB)" bash -c "grep -q '\"query\": \"uploads=\"' '$mlog' && [[ $nparts -ge 2 ]] && grep -q '\"method\": \"POST\".*uploadId=.*\"status\": 200' '$mlog'"
check "every request to the mock was signed correctly (no 403)" bash -c "! grep -q '\"status\": 403' <(grep -v '\"path\": \"/pelican-test/x\"' '$mlog')"
P checkpoint rm w1 c2 >/dev/null 2>&1
out="$(P checkpoint import w1 c2 2>&1)"; rc=$?
check "checkpoint import w1 c2 (s3)" test $rc -eq 0 || diag "$out"
sums "$D/w1/checkpoints/c2" >"$work/c2.sums"
check "imported (s3) checkpoint = the exported one, whole" cmp -s "$work/c2-before.sums" "$work/c2.sums" || diag "$(diff "$work/c2-before.sums" "$work/c2.sums" | head)"
out="$(P hibernate w1 2>&1)"; check "hibernate w1 (s3)" test $? -eq 0 || diag "$out"
if wait_marker w1; then ok "w1 offloaded to s3"; else notok "w1 offloaded to s3"; diag "$(tail -5 "$work/daemon-s3.log")"; fi
check "workspace object in the bucket" test -s "$mdir/buckets/pelican-test/host-a/instances/w1/workspace.tar.zst"
check "local workspace freed (s3)" test -z "$(ls -A "$D/w1/workspace" 2>/dev/null)"
out="$(P resume w1 2>&1)"; check "resume w1 (s3)" test $? -eq 0 || diag "$out"
sums "$D/w1/workspace" >"$work/w1c.sums"
check "resumed workspace (s3) = original" cmp -s "$work/w1.sums" "$work/w1c.sums"
check "bucket workspace object deleted after the restore" test ! -e "$mdir/buckets/pelican-test/host-a/instances/w1/workspace.tar.zst"
stop_daemon

# Wrong secret key: the mock refuses; the error says why.
s3cfg 'wrong-secret'
start_daemon s3bad
out="$(P checkpoint export w1 c2 2>&1)"; rc=$?
check "a wrong secret key: export fails with SignatureDoesNotMatch" bash -c "[[ $rc -ne 0 ]] && grep -q 'SignatureDoesNotMatch' <<<'$out'" || diag "$out"
P destroy w1 >/dev/null 2>&1
stop_daemon

kill_cgroup_tree "$mcg"; mock_on=0
left="$(pgrep -f "s3_mock.py --dir $mdir" || true)"
check "no helper process left" test -z "$left"
echo "1..$n"
[[ $failed -eq 0 ]]
