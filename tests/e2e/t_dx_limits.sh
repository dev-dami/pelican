#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# dx-limits: configurable protocol limits within operator ceilings (ADR 0002
# §7), against a real daemon and the local mock LLM with real claude/codex.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_limits.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_dx_limits.sh --rootless  # root re-runs it as temp user ptdxl<pid>: light rung
#
# Checks: hello.limits asks are clamped to [limits] ceilings (raised and
# lowered, live after config reload) and the exec cap follows the ask; a
# v0.2 exec is unchanged; an inline prompt over limits.max_prompt is refused
# with the upload hint; `pelican turn --prompt-file` with a 1 MiB prompt
# (upload, then stdin) succeeds on claude and codex; `pelican upload` of a
# file; a 64 MiB streamed upload interrupted mid-chunk resumes with
# `pelican upload --resume` at the daemon's offset and commits
# byte-identical, no temp left; an upload past the instance's storage limit
# stops mid-stream; `exec --wake` resumes a hibernated instance; `exec
# --detach --name` survives its client and `pelican attach` replays it (from
# 0 and from --since).
# The python client (dx_limits_client.py) is used only where the CLI has no
# equivalent: hello.limits asks, many execs on one connection, and an upload
# cut off mid-chunk on purpose.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-dxlimits-<pid>
# (root) or -rl-<pid> (--rootless), users ptsb<pid> (sandbox, root) /
# ptdxl<pid> (--rootless); removes exactly those. No real API is called.
# SKIP (exit 0) when node, claude or python3 is missing; codex is optional.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_dx_limits: no binary at $PELICAN" >&2; exit 2; }
MOCK="${DXL_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"
CLIENT="${DXL_CLIENT:-$repo/tests/e2e/dx_limits_client.py}"
command -v node >/dev/null && command -v python3 >/dev/null || { echo "1..0 # SKIP needs node, python3"; exit 0; }
CL="${DXL_CLAUDE:-}"; CX="${DXL_CODEX:-}"
if [[ -z $CL ]]; then command -v claude >/dev/null || { echo "1..0 # SKIP needs claude"; exit 0; }; CL="$(readlink -f "$(command -v claude)")"; fi
if [[ -z $CX && -z ${DXL_ROOTLESS_CHILD:-} ]] && command -v codex >/dev/null; then
  js="$(readlink -f "$(command -v codex)")"
  CX="$(dirname "$js")/../node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
  [[ -x $CX ]] || CX="$js"
  CX="$(readlink -f "$CX")"
fi

# --rootless (as root): hard-link the CLIs where a temp user can read them,
# then re-run this script as that user inside a test cgroup.
if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_dx_limits: --rootless is run as root" >&2; exit 2; }
  command -v setpriv >/dev/null || { echo "1..0 # SKIP no setpriv"; exit 0; }
  rl_user="ptdxl$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-dxlimits-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-dxlimits-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_dx_limits: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then kill_uid "$rl_user"; sleep 0.2; userdel "$rl_user" 2>/dev/null; fi
    rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  mkdir -p "$rl_work/bin" "$rl_work/home"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"
  cp "$MOCK" "$rl_work/bin/mock.js"; cp "$CLIENT" "$rl_work/bin/client.py"
  # Same filesystem: a hard link costs nothing (claude is ~400 MB).
  ln "$CL" "$rl_work/bin/claude" 2>/dev/null || cp "$CL" "$rl_work/bin/claude"
  rl_cx=""
  if [[ -n $CX ]]; then
    cxpkg="$(dirname "$(dirname "$CX")")"
    if [[ -f $cxpkg/codex-package.json ]]; then
      cp -al "$cxpkg" "$rl_work/codexpkg" 2>/dev/null || cp -a "$cxpkg" "$rl_work/codexpkg"
      rl_cx="$rl_work/codexpkg/bin/codex"
    else
      ln "$CX" "$rl_work/bin/codex" 2>/dev/null || cp "$CX" "$rl_work/bin/codex"; rl_cx="$rl_work/bin/codex"
    fi
  fi
  chmod 755 "$rl_work" "$rl_work/bin"; chmod 644 "$rl_work/bin/mock.js" "$rl_work/bin/client.py"
  chown "$rl_user:" "$rl_work/home"
  mkdir "$rl_cg" && rl_cg_created=1 && echo 768M >"$rl_cg/memory.max"
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$rl_cg" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" DXL_WORK_PARENT="$rl_work/home" DXL_ROOTLESS_CHILD=1 \
    DXL_CLAUDE="$rl_work/bin/claude" DXL_CODEX="$rl_cx" DXL_MOCK="$rl_work/bin/mock.js" DXL_CLIENT="$rl_work/bin/client.py" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${DXL_WORK_PARENT:-/tmp}/pelican-dxlimits-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$PELICAN_RUN_DIR"
SOCK="$PELICAN_RUN_DIR/pelican.sock"
logf="$work/daemon-dxlimits.log"; reqlog="$work/requests.jsonl"; : >"$reqlog"
cg="" cg_ours=0 sb="" sb_created=0 daemon_pid="" mock_pid=""
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-dxlimits-$$"; [[ -e $cg ]] || cg_ours=1
  sb="ptsb$$"; sb="${sb:0:31}"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
  sb_created=1
fi
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
cleanup() {
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then kill_uid "$sb"; sleep 0.2; userdel "$sb" 2>/dev/null; fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
skip()  { n=$((n + 1)); echo "ok $n # SKIP $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
has_all() { local s="$1"; shift; local p; for p in "$@"; do grep -Eq -- "$p" <<<"$s" || return 1; done; }
P()     { timeout 120 "$PELICAN" "$@"; }
D()     { timeout 180 python3 -I "$CLIENT" "$SOCK" "$@"; }
J()     { python3 -I -c 'import json,sys; d=json.loads(sys.argv[1]); print(eval(sys.argv[2], {"d": d}))' "$1" "$2" 2>/dev/null; }
echo "# t_dx_limits: uid=$(id -u) work=$work claude=$CL codex=${CX:-none}"

PORT=$((22000 + $$ % 20000))
REQLOG="$reqlog" PORT=$PORT STREAM_SECS=1 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done
printf 'sk-ant-fake-%s-dxlimits\n' "$$" >"$work/etc/claude.key"; printf 'sk-fake-%s-dxlimits\n' "$$" >"$work/etc/openai.key"
chmod 600 "$work/etc/claude.key" "$work/etc/openai.key"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "256MiB"
memory_max = "256MiB"
storage_max = "100MiB"

[security]
network = "host"
$([[ $is_root -eq 1 ]] && echo "sandbox_user = \"$sb\"")

[agents]
claude = "$CL"
claude_base_url = "http://127.0.0.1:$PORT"
$([[ -n $CX ]] && echo "codex = \"$CX\"")
$([[ -n $CX ]] && echo "codex_base_url = \"http://127.0.0.1:$PORT/v1\"")
turn_timeout = "120s"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"
openai_api_key_file = "$work/etc/openai.key"

[agents.gateway]
allow_http_loopback = true

[limits]
max_execs_per_connection = 24
max_upload = "128MiB"
proc_ring = "64KiB"
EOF
if [[ $is_root -eq 1 ]]; then out="$(P image create host 2>&1)" || { echo "Bail out! image create host: $out"; exit 1; }; fi
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
(umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
diag "rung: $(P status 2>/dev/null | awk -F': *' '/rung/{print $2; exit}')"

# --- 1. negotiation: defaults, raised, clamped (python: the CLI asks nothing) --
h="$(D hello '{}')"
check "hello: features listed; no ask = v0.2 values (max_execs 16, max_prompt 126976, turn_timeout 120s alias)" \
  test "$(J "$h" 'sorted(d["result"]["features"])==["durable","gc","limits","ports","proc","pty","sessions","uploads","wake"] and d["result"]["limits"]["max_execs"]==16 and d["result"]["limits"]["max_prompt"]==126976 and d["result"]["limits"]["turn_timeout_ms"]==120000')" = True || diag "$h"
h="$(D hello '{"max_execs":20}')"
check "hello: an ask under the ceiling is granted (20 of 24)" test "$(J "$h" 'd["result"]["limits"]["max_execs"]')" = 20 || diag "$h"
h="$(D hello '{"max_execs":1000,"turn_timeout_ms":99999999999}')"
check "hello: asks over the ceiling are clamped (max_execs 24, turn_timeout 6h)" test "$(J "$h" '(d["result"]["limits"]["max_execs"], d["result"]["limits"]["turn_timeout_ms"])')" = "(24, 21600000)" || diag "$h"
st="$(P status --json 2>&1)"
check "status --json shows the ceilings and features" has_all "$st" '"max_execs_per_connection":24' '"max_upload":134217728' '"features":\[' || diag "${st:0:600}"

P spawn p1 -- sleep infinity >/dev/null 2>&1
out="$(P exec p1 -- echo v02-exec 2>&1)"
check "a v0.2 exec (no hello limits) is unchanged" test "$out" = v02-exec || diag "$out"
r="$(D execs p1 20 '{"max_execs":20}')"
check "20 concurrent execs run on a connection that asked for 20 (v0.2 cap was 16)" test "$(J "$r" '(d["started"], d["refused"])')" = "(20, 0)" || diag "$r"
r="$(D execs p1 22 '{"max_execs":20}')"
check "the 21st and 22nd are refused, naming the cap and the ceiling" has_all "$(J "$r" 'd["refused"]') $(J "$r" 'd["msg"]')" '^2 ' 'max 20' 'max_execs_per_connection = 24' || diag "$r"
out="$(P config set limits.max_execs_per_connection=8 2>&1)"
h="$(D hello '{"max_execs":1000}')"
check "config set lowers the ceiling live: an ask of 1000 now gets 8" test "$(J "$h" 'd["result"]["limits"]["max_execs"]')" = 8 || diag "$out $h"

# --- 2. prompts beyond 124 KiB (CLI: turn --prompt-file) -----------------------
P spawn c1 --agent claude >/dev/null 2>&1
head -c 130000 /dev/zero | tr '\0' 'a' >"$work/big-inline.txt"
out="$(P turn c1 "$(cat "$work/big-inline.txt")" 2>&1)"
check "an inline prompt over limits.max_prompt is refused with the upload hint" has_all "$out" 'limits.max_prompt' 'upload' || diag "${out:0:400}"
{ head -c $((1024 * 1024 - 64)) /dev/zero | tr '\0' 'p'; printf '\nMARKER-END-%s\n' "$$"; } >"$work/prompt.txt"
out="$(P turn c1 --prompt-file "$work/prompt.txt" 2>&1)"; rc=$?
check "claude: turn --prompt-file with a 1 MiB prompt (upload, stdin) succeeds" test $rc -eq 0 || diag "rc=$rc ${out:0:800}"
check "claude: its last line reached the model" grep -q "MARKER-END-$$" "$reqlog" || diag "$(tail -c 300 "$reqlog")"
printf 'small prompt file %s\n' "$$" >"$work/small.txt"
out="$(P turn c1 --prompt-file "$work/small.txt" 2>&1)"; rc=$?
check "claude: turn --prompt-file with a small prompt goes inline and succeeds" test $rc -eq 0 || diag "rc=$rc ${out:0:400}"
if [[ -n $CX ]]; then
  P spawn x1 --agent codex >/dev/null 2>&1
  { head -c $((512 * 1024)) /dev/zero | tr '\0' 'q'; printf '\nCODEX-END-%s\n' "$$"; } >"$work/prompt-cx.txt"
  out="$(P turn x1 --prompt-file "$work/prompt-cx.txt" 2>&1)"; rc=$?
  check "codex: turn --prompt-file with a 512 KiB prompt (codex exec -, stdin) succeeds" test $rc -eq 0 || diag "rc=$rc ${out:0:800}"
  check "codex: its last line reached the model" grep -q "CODEX-END-$$" "$reqlog" || diag "$(tail -c 300 "$reqlog")"
else
  skip "codex not installed: codex stdin prompt"
fi

# --- 3. streamed upload, resume, quota ------------------------------------------
ws="$PELICAN_DATA_DIR/instances/p1/workspace"
head -c $((8 * 1024 * 1024 + 123)) /dev/urandom >"$work/mid.bin"
out="$(P upload p1 "$work/mid.bin" data/mid.bin 2>&1)"; rc=$?
check "pelican upload: an 8 MiB file lands byte-identical" \
  bash -c '[[ $0 -eq 0 ]] && cmp -s "$1" "$2"' "$rc" "$work/mid.bin" "$ws/data/mid.bin" || diag "rc=$rc $out"
rm -f "$ws/data/mid.bin"
head -c $((64 * 1024 * 1024)) /dev/urandom >"$work/big.bin"
r="$(D upload p1 data/big.bin "$work/big.bin" $((4 * 1024 * 1024)) 5)"
upid="$(J "$r" 'd["upload"]')"
check "a 64 MiB upload: the client vanishes mid-chunk after 20 MiB" test -n "$upid" || diag "$r"
out="$(P upload p1 "$work/big.bin" data/big.bin --resume "$upid" 2>&1)"; rc=$?
check "pelican upload --resume continues at the daemon's offset (20 MiB) and commits" \
  has_all "rc=$rc $out" '^rc=0 ' "resuming $upid at byte 20971520 of 67108864" '67108864 bytes to p1:data/big.bin' || diag "rc=$rc $out"
check "the committed file is byte-identical" cmp -s "$ws/data/big.bin" "$work/big.bin"
check "no upload temp file is left" test -z "$(find "$ws" -name '.pelican-upload-*')"
out="$(P upload p1 "$work/big.bin" data/big2.bin 2>&1)"; rc=$?
check "a second 64 MiB upload stops mid-stream at the storage limit (limit_reached), temp removed" \
  has_all "rc=$rc $out $(find "$ws" -name '.pelican-upload-*' | wc -l)" '^rc=1 ' 'limit_reached' 'stopped and removed' ' 0$' || diag "rc=$rc $out"
rm -f "$ws/data/big.bin"
out="$(P upload p1 "$work/nope.bin" data/x 2>&1)"; rc=$?
check "pelican upload of a missing local file: exit 1, says so" has_all "rc=$rc $out" '^rc=1 ' 'cannot open' || diag "$out"

# --- 4. auto-wake ------------------------------------------------------------------
P spawn w1 -- sleep infinity >/dev/null 2>&1
out="$(P hibernate w1 2>&1)"
st="$(P status w1 --json 2>/dev/null)"; if [[ $st == *'"evicted"'* || $st == *'"hibernated"'* ]]; then
  out="$(P exec w1 -- echo woke 2>&1)"; rc=$?
  check "exec on a hibernated instance without --wake: refused as in v0.2" has_all "rc=$rc $out" '^rc=1 ' 'hibernated' || diag "$out"
  out="$(P exec w1 --wake -- echo woke 2>&1)"
  check "exec --wake resumes it and runs" test "$out" = woke || diag "$out"
else
  skip "hibernate is not available here ($out)"; skip "exec --wake"
fi

# --- 5. durable exec handles (CLI: exec --detach --name, attach) -------------------
out="$(P exec p1 --detach --name job1 -- sh -c 'for i in 1 2 3 4 5 6; do echo line$i; sleep 0.4; done' 2>/dev/null)"
check "exec --detach --name answers at once with the process name" test "$out" = job1 || diag "$out"
sleep 1
out="$(P attach p1 job1 2>&1)"; rc=$?
check "the process survived its client; attach replays from 0, streams the rest, exits 0" \
  test "rc=$rc $(tr '\n' ' ' <<<"$out")" = "rc=0 line1 line2 line3 line4 line5 line6 " || diag "rc=$rc $out"
P exec p1 --detach --name job2 -- sh -c 'echo a; sleep 1; echo b; exit 3' >/dev/null 2>&1
sleep 2
out="$(P attach p1 job2 --since 2 2>&1)"; rc=$?
check "attach --since 2 after it ended: only the rest, then its exit status (3)" test "rc=$rc $out" = "rc=3 b" || diag "rc=$rc $out"
out="$(P attach p1 job2 2>&1)"; rc=$?
check "an ended process attached once is gone (not_found)" has_all "rc=$rc $out" '^rc=1 ' 'not_found' || diag "$out"
out="$(P exec p1 --detach -- true 2>/dev/null)"
check "exec --detach without --name gets a p<n> name" grep -Eq '^p[0-9]+$' <<<"$out" || diag "$out"

kill -TERM "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
check "daemon stopped cleanly" bash -c "! kill -0 $daemon_pid 2>/dev/null"
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av '^ ' "$logf" | tail -30)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
