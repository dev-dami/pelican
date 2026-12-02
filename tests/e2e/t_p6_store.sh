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
iid_of() { P status "$1" --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("instance_id",""))'; }
noown() { awk '{ $3=""; print }' "$1"; }
# The marker is written first, then the trees are freed: wait for both.
wait_marker() { for _ in $(seq 160); do [[ -f $D/$1/offloaded.json && -z $(ls -A "$D/$1/workspace" 2>/dev/null) ]] && return 0; sleep 0.25; done; return 1; }
# A restarted daemon may start offloading an evicted instance at once: get
# it live (resume retries while a transfer runs, and restores an offload).
resume_ready() { local o; for _ in $(seq 80); do o="$(P resume "$1" 2>&1)" && return 0; grep -q busy <<<"$o" || { diag "$o"; return 1; }; sleep 0.25; done; return 1; }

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
iid1="$(iid_of w1)"
check "w1 has a store identity (16 hex)" bash -c "[[ '$iid1' =~ ^[0-9a-f]{16}\$ ]]"
obj="$PELICAN_DATA_DIR/store/instances/$iid1/checkpoints/c1.tar.zst"
check "the object is keyed by the store identity: store/instances/<iid>/checkpoints/c1.tar.zst" test -s "$obj"
check "no object is keyed by the reusable name" test ! -e "$PELICAN_DATA_DIR/store/instances/w1"
osha="$(sha256sum "$obj" | cut -c1-64)"
check "an integrity record (owner, size, sha256) sits beside the object and in the instance dir" bash -c "grep -q '\"sha256\":\"$osha\"' '$PELICAN_DATA_DIR/store/instances/$iid1/checkpoints/c1.json' && grep -q '\"owner_uid\":0' '$D/w1/exports/c1.json'"
check "the object is valid zstd (zstd -t)" zstd -qt "$obj"
list="$(tar --zstd -tf "$obj" 2>&1)"
check "the object is a tar holding manifest.json and workspace/big.bin" bash -c "grep -qx manifest.json <<<'$list' && grep -qx workspace/big.bin <<<'$list'"
P checkpoint rm w1 c1 >/dev/null 2>&1
out="$(P checkpoint import w1 c1 2>&1)"; rc=$?
check "checkpoint import w1 c1 (local)" test $rc -eq 0 || diag "$out"
check "the imported checkpoint is listed" bash -c "P() { timeout 60 '$PELICAN' \"\$@\"; }; P checkpoint list w1 | grep -q '^c1 '"
sums "$D/w1/checkpoints/c1" >"$work/c1.sums"
check "imported checkpoint = the exported one (paths, modes, links, sha256)" cmp -s <(noown "$work/c1-before.sums") <(noown "$work/c1.sums") || diag "$(diff "$work/c1-before.sums" "$work/c1.sums" | head)"
check "imported entries belong to the instance, not to the archive's uid 12345" bash -c "! find '$D/w1/checkpoints/c1' -uid 12345 | grep -q ."
out="$(P checkpoint import w1 c1 2>&1)"; rc=$?
check "import over an existing checkpoint is refused" bash -c "[[ $rc -ne 0 ]] && grep -q 'already has a checkpoint' <<<'$out'" || diag "$out"
out="$(P checkpoint import w1 nope 2>&1)"; rc=$?
check "import of a missing object: not found" bash -c "[[ $rc -ne 0 ]] && grep -q 'has no instances/$iid1/checkpoints/nope.tar.zst' <<<'$out'" || diag "$out"

# offload_after
out="$(P hibernate w1 2>&1)"; check "hibernate w1" test $? -eq 0 || diag "$out"
if wait_marker w1; then ok "w1 offloaded within the pass (marker written)"; else notok "w1 offloaded"; diag "$(tail -5 "$work/daemon-local.log")"; fi
check "local workspace freed" test -z "$(ls -A "$D/w1/workspace" 2>/dev/null)"
wobj="$PELICAN_DATA_DIR/store/instances/$iid1/workspace.tar.zst"
check "archive stored at instances/<iid>/workspace.tar.zst" test -s "$wobj"
wsha="$(sha256sum "$wobj" | cut -c1-64)"
check "the marker records the archive's sha256" grep -q "\"sha256\":\"$wsha\"" "$D/w1/offloaded.json"
out="$(P list 2>&1)"; check "list shows w1 as offloaded" bash -c "grep -Eq '^w1 +offloaded' <<<'$out'" || diag "$out"
out="$(P status w1 2>&1)"; check "status says offloaded and how to bring it back" bash -c "grep -q 'offload: offloaded to the local backend' <<<'$out'" || diag "$out"
out="$(P exec w1 -- true 2>&1)"; rc=$?
check "exec into an offloaded instance is refused (resume first)" bash -c "[[ $rc -ne 0 ]] && grep -q 'offloaded' <<<'$out'" || diag "$out"
# r211 #3: a write into the emptied tree would be wiped by the resume.
out="$(printf 'lost?' | P write w1 new.txt 2>&1)"; rc=$?
check "write into an offloaded instance is refused (resume first; r211)" bash -c "[[ $rc -ne 0 ]] && grep -q 'offloaded' <<<'$out'" || diag "$out"
check "nothing was written into the emptied tree" test ! -e "$D/w1/workspace/new.txt"
out="$(P read w1 a.txt 2>&1)"; rc=$?
check "read of an offloaded instance says offloaded (resume first), not 'no such file'" bash -c "[[ $rc -ne 0 ]] && grep -q 'offloaded' <<<'$out'" || diag "$out"
# r205 #2: a replaced archive is refused before anything local changes.
cp -p "$wobj" "$work/wobj.keep"
head -c 4096 /dev/zero | zstd -q -c >"$wobj"
out="$(P resume w1 2>&1)"; rc=$?
check "resume with a replaced (smaller) archive is refused" bash -c "[[ $rc -ne 0 ]] && grep -q 'does not match' <<<'$out'" || diag "$out"
cp -p "$work/wobj.keep" "$wobj"; printf 'X' | dd of="$wobj" bs=1 seek=600 conv=notrunc status=none
out="$(P resume w1 2>&1)"; rc=$?
check "resume with a same-size tampered archive is refused (sha256)" bash -c "[[ $rc -ne 0 ]] && grep -q 'sha256 differs' <<<'$out'" || diag "$out"
check "marker kept, local trees untouched, remote kept after the refusals" bash -c "test -f '$D/w1/offloaded.json' && test -z \"\$(ls -A '$D/w1/workspace')\" && test -s '$wobj'"
cp -p "$work/wobj.keep" "$wobj"
out="$(P checkpoint w1 c2 2>&1)"; rc=$?
check "checkpoint of an offloaded instance is refused (resume first)" bash -c "[[ $rc -ne 0 ]] && grep -q offloaded <<<'$out'" || diag "$out"
out="$(P resume w1 2>&1)"; check "resume w1" test $? -eq 0 || diag "$out"
sums "$D/w1/workspace" >"$work/w1b.sums"
check "resumed workspace = original" cmp -s "$work/w1.sums" "$work/w1b.sums" || diag "$(diff "$work/w1.sums" "$work/w1b.sums" | head)"
check "marker removed" test ! -e "$D/w1/offloaded.json"
check "remote workspace object deleted after the restore" test ! -e "$wobj"
# r205 #2: a tampered checkpoint export is refused on import.
cp -p "$obj" "$work/obj.keep"; P checkpoint rm w1 c1 >/dev/null 2>&1
printf 'X' | dd of="$obj" bs=1 seek=700 conv=notrunc status=none
out="$(P checkpoint import w1 c1 2>&1)"; rc=$?
check "import of a tampered export is refused (sha256), nothing written" bash -c "[[ $rc -ne 0 ]] && grep -q 'does not match its integrity record' <<<'$out' && test ! -e '$D/w1/checkpoints/c1'" || diag "$out"
cp -p "$work/obj.keep" "$obj"
# r205 #3/#6: hostile archives (setuid root file, device node, lying manifest).
mkhostile() { # $1 = out .tar.zst, $2 = with a device node (1/0)
  python3 -I "$repo/tests/mock/hostile_ckpt.py" "$1.tar" "$2" && zstd -q -f "$1.tar" -o "$1" && rm -f "$1.tar"
}
plant() { # $1 = archive, $2 = checkpoint name: as if this host had exported it
  local key="$PELICAN_DATA_DIR/store/instances/$iid1/checkpoints/$2"
  cp "$1" "$key.tar.zst"
  printf '{"pelican_export":1,"iid":"%s","instance":"w1","checkpoint":"%s","owner_uid":0,"size":%d,"sha256":"%s","at_ms":1}' \
    "$iid1" "$2" "$(stat -c %s "$1")" "$(sha256sum "$1" | cut -c1-64)" >"$key.json"
  cp "$key.json" "$D/w1/exports/$2.json"
}
mkhostile "$work/hd.tar.zst" 1; plant "$work/hd.tar.zst" hd
out="$(P checkpoint import w1 hd 2>&1)"; rc=$?
check "import of an archive with a device node is refused" bash -c "[[ $rc -ne 0 ]] && grep -q 'Refused' <<<'$out' && test ! -e '$D/w1/checkpoints/hd'" || diag "$out"
mkhostile "$work/h1.tar.zst" 0; plant "$work/h1.tar.zst" h1
out="$(P checkpoint import w1 h1 2>&1)"; rc=$?
check "import of the setuid archive succeeds" test $rc -eq 0 || diag "$out"
hf="$D/w1/checkpoints/h1/workspace/suid"
check "setuid stripped and the file owned by the instance (its launch ids), not the archive's uid 4242" bash -c "[[ \$(stat -c %a '$hf') == 755 && \$(stat -c %u '$hf') != 4242 ]]" || diag "$(stat -c '%a %u' "$hf" 2>&1)"
check "no security.* xattr came in" bash -c "! getfattr -n security.capability '$hf' >/dev/null 2>&1"
check "accounting recomputed from the extracted bytes (the manifest said 0)" python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["bytes"] >= 200000 else 1)' "$D/w1/checkpoints/h1/manifest.json"
P checkpoint rm w1 h1 >/dev/null 2>&1
# r205 #1: a destroyed name spawned again never reaches the old exports.
out="$(P destroy w1 2>&1)"; check "destroy w1" test $? -eq 0 || diag "$out"
out="$(P spawn w1 2>&1)"; check "spawn w1 again (same name, new owner)" test $? -eq 0 || diag "$out"
iid1b="$(iid_of w1)"
check "the reused name gets a new store identity" bash -c "[[ -n '$iid1b' && '$iid1b' != '$iid1' ]]"
out="$(P checkpoint import w1 c1 2>&1)"; rc=$?
check "the new w1 cannot import the old w1's export" bash -c "[[ $rc -ne 0 ]] && grep -q 'has no instances/$iid1b/' <<<'$out' && test ! -e '$D/w1/checkpoints/c1'" || diag "$out"
fill w1; sums "$D/w1/workspace" >"$work/w1.sums"
iid1="$iid1b"
grep -q "storage: offloaded w1" "$work/daemon-local.log" && ok "daemon logged the offload" || notok "daemon logged the offload"
stop_daemon
# r211 #6: a crash between the upload and the marker: the intent record
# names the object; the next start deletes it (the local trees are there).
orphan="$PELICAN_DATA_DIR/store/instances/$iid1/workspace.tar.zst"
mkdir -p "$(dirname "$orphan")"; head -c 1000 /dev/urandom >"$orphan"
printf '{"key":"instances/%s/workspace.tar.zst"}' "$iid1" >"$D/w1/offload-intent.json"
# w1 is evicted: with offload_after = 1s this daemon would offload it again
# right after the sweep (a new intent, an emptied workspace). Only the sweep
# is under test here.
sed -i 's/^offload_after = "1s"$/offload_after = "1h"/' "$PELICAN_CONFIG_DIR/pelican.toml"
start_daemon local-intent
for _ in $(seq 40); do [[ ! -e $orphan && ! -e $D/w1/offload-intent.json ]] && break; sleep 0.25; done
check "an offload intent without a marker: the orphan object is deleted at start and the intent dropped (r211)" bash -c "test ! -e '$orphan' && test ! -e '$D/w1/offload-intent.json'" || diag "$(grep storage: "$work/daemon-local-intent.log" | tail -3)"
sums "$D/w1/workspace" >"$work/w1i.sums"
check "the local workspace is untouched by the sweep" cmp -s "$work/w1.sums" "$work/w1i.sums"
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
check "w1 live again under the s3 daemon" resume_ready w1
out="$(P checkpoint w1 c2 2>&1)"; check "checkpoint w1 c2" test $? -eq 0 || diag "$out"
sums "$D/w1/checkpoints/c2" >"$work/c2-before.sums"
out="$(P checkpoint export w1 c2 2>&1)"; rc=$?
check "checkpoint export w1 c2 (s3)" test $rc -eq 0 || { diag "$out"; diag "$(tail -5 "$mlog")"; }
sobj="$mdir/buckets/pelican-test/host-a/instances/$iid1/checkpoints/c2.tar.zst"
check "object stored under the prefix in the bucket" test -s "$sobj"
check "S3 object is valid zstd + tar" bash -c "zstd -qt '$sobj' && tar --zstd -tf '$sobj' | grep -qx workspace/big.bin"
nparts="$(grep -c '"method": "PUT".*partNumber=' "$mlog")"
check "export went up as a multipart upload ($nparts parts of 5MiB)" bash -c "grep -q '\"query\": \"uploads=\"' '$mlog' && [[ $nparts -ge 2 ]] && grep -q '\"method\": \"POST\".*uploadId=.*\"status\": 200' '$mlog'"
check "every request to the mock was signed correctly (no 403)" bash -c "! grep -q '\"status\": 403' <(grep -v '\"path\": \"/pelican-test/x\"' '$mlog')"
P checkpoint rm w1 c2 >/dev/null 2>&1
out="$(P checkpoint import w1 c2 2>&1)"; rc=$?
check "checkpoint import w1 c2 (s3)" test $rc -eq 0 || diag "$out"
sums "$D/w1/checkpoints/c2" >"$work/c2.sums"
check "imported (s3) checkpoint = the exported one (owners mapped to the instance)" cmp -s <(noown "$work/c2-before.sums") <(noown "$work/c2.sums") || diag "$(diff "$work/c2-before.sums" "$work/c2.sums" | head)"
out="$(P hibernate w1 2>&1)"; check "hibernate w1 (s3)" test $? -eq 0 || diag "$out"
if wait_marker w1; then ok "w1 offloaded to s3"; else notok "w1 offloaded to s3"; diag "$(tail -5 "$work/daemon-s3.log")"; fi
swobj="$mdir/buckets/pelican-test/host-a/instances/$iid1/workspace.tar.zst"
check "workspace object in the bucket" test -s "$swobj"
check "r215 #3: the marker records the logical bytes (data + metadata) the extraction will charge" bash -c "v=\$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(\"logical\",0))' '$D/w1/offloaded.json'); [[ \$v -ge 7340032 ]]"
cp -p "$swobj" "$work/swobj.keep"; head -c 9000000 /dev/urandom >"$swobj"
out="$(P resume w1 2>&1)"; rc=$?
check "resume with a replaced, larger S3 object is refused before download (size)" bash -c "[[ $rc -ne 0 ]] && grep -q 'does not match' <<<'$out' && test -f '$D/w1/offloaded.json'" || diag "$out"
check "no GET of the replaced object was made" bash -c "! grep '\"method\": \"GET\"' '$mlog' | grep -q workspace.tar.zst"
cp -p "$work/swobj.keep" "$swobj"
check "local workspace freed (s3)" test -z "$(ls -A "$D/w1/workspace" 2>/dev/null)"
# r211 (a): the resume download runs on a worker; the daemon thread serves
# on (the mock waits 2 s per request: stat + get = 4 s or more).
echo 2 >"$mdir/slow"
t0=$(date +%s%N)
P resume w1 >"$work/resume.out" 2>&1 & rpid=$!
sleep 0.5
t1=$(date +%s%N); out="$(P list 2>&1)"; rc=$?; t2=$(date +%s%N)
check "list answers at once while the resume download runs (deferred reply, $(( (t2 - t1) / 1000000 )) ms)" bash -c "[[ $rc -eq 0 && $(( (t2 - t1) / 1000000 )) -lt 1500 ]] && grep -Eq '^w1 +transferring' <<<'$out'" || diag "$out"
out="$(printf x | P write w1 y.txt 2>&1)"; rc=$?
check "write during the transfer is refused (busy)" bash -c "[[ $rc -ne 0 ]] && grep -q 'transferring' <<<'$out'" || diag "$out"
wait $rpid; rc=$?; t3=$(date +%s%N); rm -f "$mdir/slow"
check "resume w1 (s3) waited for the download and succeeded ($(( (t3 - t0) / 1000000 )) ms)" bash -c "[[ $rc -eq 0 && $(( (t3 - t0) / 1000000 )) -ge 3000 ]]" || diag "$(cat "$work/resume.out")"
sums "$D/w1/workspace" >"$work/w1c.sums"
check "resumed workspace (s3) = original" cmp -s "$work/w1.sums" "$work/w1c.sums"
check "bucket workspace object deleted after the restore" test ! -e "$swobj"
# r211 (a): export runs on a worker too.
echo 1 >"$mdir/slow"
P checkpoint export w1 c2 >"$work/export.out" 2>&1 & epid=$!
sleep 0.5
t1=$(date +%s%N); P status >/dev/null 2>&1; rc=$?; t2=$(date +%s%N)
check "status answers at once while an export uploads ($(( (t2 - t1) / 1000000 )) ms)" bash -c "[[ $rc -eq 0 && $(( (t2 - t1) / 1000000 )) -lt 1000 ]]"
wait $epid; rc=$?; rm -f "$mdir/slow"
check "the deferred export succeeded" test $rc -eq 0 || diag "$(cat "$work/export.out")"
# r211 #5: a daemon stop during an offload upload cancels it between parts
# (multipart aborted), returns within bounds and keeps the local trees.
echo 1 >"$mdir/slow"
out="$(P hibernate w1 2>&1)"; check "hibernate w1 (s3, slow backend)" test $? -eq 0 || diag "$out"
for _ in $(seq 40); do [[ -f $D/w1/offload-intent.json ]] && break; sleep 0.25; done
check "the offload started (intent record written before the upload)" test -f "$D/w1/offload-intent.json"
t1=$(date +%s%N); kill -TERM "$daemon_pid"
for _ in $(seq 150); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
t2=$(date +%s%N)
check "daemon stop during an upload is bounded ($(( (t2 - t1) / 1000000 )) ms)" bash -c "! kill -0 $daemon_pid 2>/dev/null && [[ $(( (t2 - t1) / 1000000 )) -lt 12000 ]]"
daemon_pid=""; rm -f "$mdir/slow"
sums "$D/w1/workspace" >"$work/w1d.sums"
check "canceled offload: no marker, local workspace untouched" bash -c "test ! -e '$D/w1/offloaded.json' && cmp -s '$work/w1.sums' '$work/w1d.sums'"
check "canceled multipart upload was aborted (DELETE uploadId), no object left" bash -c "grep -q '\"method\": \"DELETE\".*uploadId=' '$mlog' && test ! -e '$swobj'" || diag "$(tail -4 "$mlog")"
start_daemon s3-after-cancel
check "w1 live again after the canceled offload" resume_ready w1
check "the intent of the canceled offload is gone after the restart" test ! -e "$D/w1/offload-intent.json"
stop_daemon

# r215 #1: one storage transfer at a time (max_transfers = 1): a second is
# refused (busy) before any work; r215 #3: an archive whose data + metadata
# exceed the instance cap is never uploaded (a sparse file: tiny on disk,
# big in the archive), the local trees kept.
s3cfg 'pelican/test+secret/key'
sed -i 's/^offload_after = "1s"$/offload_after = "1s"\nmax_transfers = 1/' "$PELICAN_CONFIG_DIR/pelican.toml"
start_daemon s3-cap
check "w1 live (cap daemon)" resume_ready w1
out="$(P spawn w2 2>&1)"; check "spawn w2" test $? -eq 0 || diag "$out"
P checkpoint w1 c3 >/dev/null 2>&1; P checkpoint w2 c1 >/dev/null 2>&1
iid2="$(iid_of w2)"
echo 2 >"$mdir/slow"
P checkpoint export w1 c3 >"$work/capx.out" 2>&1 & xpid=$!
sleep 0.7
out="$(P checkpoint export w2 c1 2>&1)"; rc=$?
check "a second transfer over max_transfers is refused (busy, 1/1)" bash -c "[[ $rc -ne 0 ]] && grep -q 'too many storage transfers in progress (1/1)' <<<'$out'" || diag "$out"
check "the refused transfer did no work (nothing for w2 reached the mock)" bash -c "! grep -q '$iid2' '$mlog'"
wait $xpid; rc=$?; rm -f "$mdir/slow"
check "the first transfer was not disturbed" test $rc -eq 0 || diag "$(cat "$work/capx.out")"
out="$(P checkpoint export w2 c1 2>&1)"; check "with the slot free again the export goes through" test $? -eq 0 || diag "$out"
out="$(P spawn w3 2>&1)"; check "spawn w3" test $? -eq 0 || diag "$out"
echo x >"$D/w3/workspace/a.txt"; truncate -s 300M "$D/w3/workspace/sparse"
P hibernate w3 >/dev/null 2>&1
iid3="$(iid_of w3)"
for _ in $(seq 80); do grep -q 'offload of w3 failed' "$work/daemon-s3-cap.log" && break; sleep 0.25; done
check "offload refused up front: logical bytes exceed storage_max (log says so)" grep -q 'offload of w3 failed: offload refused: the workspace holds .* more than the instance.s storage_max' "$work/daemon-s3-cap.log" || diag "$(tail -5 "$work/daemon-s3-cap.log")"
check "refused offload: no marker, local trees kept, nothing uploaded" bash -c "test ! -e '$D/w3/offloaded.json' && test -e '$D/w3/workspace/sparse' && ! grep -q '$iid3' '$mlog'"
P destroy w2 >/dev/null 2>&1; P destroy w3 >/dev/null 2>&1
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
