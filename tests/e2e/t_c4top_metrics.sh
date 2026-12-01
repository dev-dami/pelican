#!/usr/bin/env bash
# c4-top: `pelican top` and the metrics endpoint against a real daemon and
# the local mock LLM (claude through the credential gateway).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_c4top_metrics.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_c4top_metrics.sh --rootless  # root re-runs it as temp user ptc4r<pid>
#
# Checks: `top --once` and `top --json` show the spawned instances and,
# while a turn streams from the mock, that instance in state `turn`; `top`
# without a TTY degrades to one plain snapshot; the [metrics] listen
# endpoint (127.0.0.1) serves Prometheus text whose turn counter, wait
# histogram, gateway tokens and per-instance series change after the turn;
# `pelican metrics` prints the same families; bad HTTP gets 404/405.
# The endpoint needs the bearer token from [metrics] token_file (401
# without; strict request line). A scrape storm gets 200/429 only.
# Root leg only: a non-owner (socket_group member) sees only their own
# instance in `top --json` / `top --once` / `metrics --per-instance`.
# Creates: mktemp dirs, cgroup /sys/fs/cgroup/pelican-test-c4top-<pid>
# (root), users ptsb<pid> (sandbox), ptc4o<pid> + group ptc4g<pid>
# (non-owner, root), ptc4r<pid> (--rootless); removes exactly those.
# SKIP (exit 0) when node, curl or claude is missing.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_c4top: no binary at $PELICAN" >&2; exit 2; }
MOCK="${C4T_MOCK:-$repo/tests/e2e/a2_agent_mock.js}"

find_bins() {
  command -v node >/dev/null && command -v curl >/dev/null || return 1
  CL="${C4T_CLAUDE:-}"
  if [[ -z $CL ]]; then command -v claude >/dev/null || return 1; CL="$(readlink -f "$(command -v claude)")"; fi
}

# --- --rootless (as root): re-run as a temp user inside a test cgroup -------
if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_c4top: --rootless is run as root" >&2; exit 2; }
  find_bins || { echo "SKIP: needs node, curl, claude"; exit 0; }
  command -v setpriv >/dev/null || { echo "SKIP: no setpriv"; exit 0; }
  rl_user="ptc4r$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_cg="/sys/fs/cgroup/pelican-test-c4top-rl-$$" rl_cg_created=0
  rl_work="$(mktemp -d /tmp/pelican-c4top-rl-XXXX)"
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d $rl_cg ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null
      for _ in $(seq 50); do [[ -s $rl_cg/cgroup.procs ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_c4top: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then pkill -KILL -u "$rl_user" 2>/dev/null; sleep 0.2; userdel "$rl_user" 2>/dev/null; fi
    rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd"; exit 1; }
  rl_created=1
  mkdir -p "$rl_work/bin" "$rl_work/home"
  cp "$PELICAN" "$rl_work/bin/pelican"; cp "${BASH_SOURCE[0]}" "$rl_work/bin/t.sh"; cp "$MOCK" "$rl_work/bin/mock.js"
  ln "$CL" "$rl_work/bin/claude" 2>/dev/null || cp "$CL" "$rl_work/bin/claude"
  chmod 755 "$rl_work" "$rl_work/bin"; chmod 644 "$rl_work/bin/mock.js"
  chown "$rl_user:" "$rl_work/home"
  mkdir "$rl_cg" && rl_cg_created=1 && echo 256M >"$rl_cg/memory.max"
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ "$rl_cg" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" C4T_WORK_PARENT="$rl_work/home" \
    C4T_CLAUDE="$rl_work/bin/claude" C4T_MOCK="$rl_work/bin/mock.js" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t.sh"
  exit $?
fi

find_bins || { echo "SKIP: needs node, curl, claude"; exit 0; }
is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d "${C4T_WORK_PARENT:-/tmp}/pelican-c4top-XXXX")"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
logf="$work/daemon-c4top.log"
cg="" cg_ours=0 sb="" sb_created=0 ou="" og="" ou_created=0 og_created=0 daemon_pid="" mock_pid=""
if [[ $is_root -eq 1 ]]; then
  chmod 755 "$PELICAN_RUN_DIR"
  cg="/sys/fs/cgroup/pelican-test-c4top-$$"; [[ -e $cg ]] || cg_ours=1
  sb="ptsb$$"; sb="${sb:0:31}"
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb"; exit 1; }
  sb_created=1
  og="ptc4g$$"; ou="ptc4o$$"
  groupadd --system "$og" && og_created=1 || { echo "Bail out! groupadd $og"; exit 1; }
  useradd --system --no-create-home --shell /usr/sbin/nologin -g "$og" "$ou" && ou_created=1 || { echo "Bail out! useradd $ou"; exit 1; }
else
  chmod 700 "$PELICAN_RUN_DIR"
fi
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
cleanup() {
  [[ -n ${turn_pid:-} ]] && kill "$turn_pid" 2>/dev/null
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  [[ -n $mock_pid ]] && kill "$mock_pid" 2>/dev/null
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then pkill -KILL -u "$sb" 2>/dev/null; sleep 0.2; userdel "$sb" 2>/dev/null; fi
  if [[ $ou_created -eq 1 ]]; then pkill -KILL -u "$ou" 2>/dev/null; sleep 0.2; userdel "$ou" 2>/dev/null; fi
  [[ $og_created -eq 1 ]] && groupdel "$og" 2>/dev/null
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 60 "$PELICAN" "$@"; }
echo "# t_c4top: uid=$(id -u) work=$work claude=$CL"

PORT=$((21000 + ($$ + 11) % 20000))
MPORT=$((41000 + ($$ + 13) % 20000))
PORT=$PORT STREAM_SECS=4 setsid node "$MOCK" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!
for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/$PORT) 2>/dev/null && break; sleep 0.1; done

printf 'sk-ant-fake-%s\n' "$$" >"$work/etc/claude.key"; chmod 600 "$work/etc/claude.key"
TOK="c4top-scrape-$$-$RANDOM"
printf '%s\n' "$TOK" >"$work/etc/metrics.token"; chmod 600 "$work/etc/metrics.token"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "192MiB"
memory_max = "192MiB"
storage_max = "64MiB"

[security]
network = "deny"
$([[ $is_root -eq 1 ]] && printf 'sandbox_user = "%s"\nsocket_group = "%s"\n' "$sb" "$og")

[agents]
claude = "$CL"
turn_timeout = "120s"

[agents.creds]
claude_api_key_file = "$work/etc/claude.key"

[agents.gateway]
anthropic_upstream = "http://127.0.0.1:$PORT"
allow_http_loopback = true

[metrics]
listen = "127.0.0.1:$MPORT"
per_instance = true
token_file = "$work/etc/metrics.token"
EOF

if [[ $is_root -eq 1 ]]; then
  out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
fi
dargs=(daemon --foreground); [[ $is_root -eq 1 ]] && dargs+=(--cgroup-root "$cg")
(umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
check "daemon logs the metrics endpoint" grep -q "metrics: serving Prometheus text on http://127.0.0.1:$MPORT/metrics" "$logf" || diag "$(tail -5 "$logf")"

scrape() { curl -s --max-time 10 -H "Authorization: Bearer $TOK" "http://127.0.0.1:$MPORT${1:-/metrics}"; }
code() { curl -s -o /dev/null --max-time 10 -w "%{http_code}" "$@"; }
# raw request line -> status code (strict parsing)
rawcode() { timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/$1; printf "%b" "$2" >&3; head -c 12 <&3 | cut -c10-12' _ "$MPORT" "$1"; }
# metric value: metric NAME_WITH_LABELS <text
mval() { awk -v k="$1" '$1==k {print $2; f=1} END {if(!f) print "missing"}' <<<"$2"; }
jrows() { node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);for(const r of j.rows)console.log(r[0]+" "+r[3]+" owner="+r[1]);console.log("hidden="+j.hidden)})'; }

P spawn ia --agent claude >/dev/null 2>&1
P spawn ib >/dev/null 2>&1

once="$(P top --once 2>&1)"; rc=$?
check "top --once exits 0" test $rc -eq 0 || diag "$once"
check "top --once: header (memory, PSI, turns, gateway)" bash -c 'grep -q "^Mem: pool" <<<"$1" && grep -q "^PSI some avg10" <<<"$1" && grep -q "^Turns: live 0/" <<<"$1" && grep -q "^Gateway:" <<<"$1"' _ "$once" || diag "$once"
check "top --once: both instances listed" bash -c 'grep -qE "^ia +[0-9]+ +claude " <<<"$1" && grep -qE "^ib +[0-9]+ +- " <<<"$1"' _ "$once" || diag "$once"
check "top --once: no ANSI escapes when not a TTY" bash -c '! grep -q $'"'"'\x1b'"'"' <<<"$1"' _ "$once"
piped="$(P top 2>&1 | cat)"
check "top (stdout not a TTY) degrades to one snapshot and exits" grep -qE "^ia " <<<"$piped" || diag "$piped"
js="$(P top --json 2>&1)"
jr="$(jrows <<<"$js" 2>&1)"
check "top --json: rows for ia and ib" bash -c 'grep -q "^ia " <<<"$1" && grep -q "^ib " <<<"$1"' _ "$jr" || diag "$jr ${js:0:300}"
sorted="$(P top --once --sort mem --filter kind=claude 2>&1)"
check "top --once --filter kind=claude shows only ia" bash -c 'grep -qE "^ia " <<<"$1" && ! grep -qE "^ib " <<<"$1"' _ "$sorted" || diag "$sorted"
out="$(P top --sort nope 2>&1)"; rc=$?
check "top --sort nope is a usage error (64)" test $rc -eq 64 || diag "rc=$rc $out"

m0="$(scrape)"
check "endpoint: Prometheus text with TYPE lines" grep -q '^# TYPE pelican_turns_total counter' <<<"$m0" || diag "${m0:0:400}"
ok0="$(mval 'pelican_turns_total{kind="claude",result="ok"}' "$m0")"
wc0="$(mval 'pelican_turn_queue_wait_seconds_count' "$m0")"
check "endpoint: claude ok turns start at 0" test "$ok0" = 0 || diag "ok0=$ok0"
check "endpoint: per-instance series for ia (per_instance = true)" grep -q '^pelican_instance_memory_bytes{instance="ia",owner="[0-9]*"} ' <<<"$m0" || diag "$(grep instance_memory <<<"$m0")"
check "endpoint: daemon restarts counter present" grep -q '^pelican_daemon_restarts_total 0$' <<<"$m0" || diag "$(grep restarts <<<"$m0")"
# r1: token_file is set, so a scraper without the token (any non-owner who
# can reach the port) gets 401 and no instance names.
noauth="$(curl -s -i --max-time 10 "http://127.0.0.1:$MPORT/metrics")"
check "endpoint: no bearer token -> 401, WWW-Authenticate, no instance names" bash -c 'grep -q "^HTTP/1.0 401" <<<"$1" && grep -qi "^WWW-Authenticate: Bearer" <<<"$1" && ! grep -q "instance=" <<<"$1"' _ "$noauth" || diag "${noauth:0:300}"
check "endpoint: wrong bearer token -> 401" test "$(code -H "Authorization: Bearer ${TOK}x" "http://127.0.0.1:$MPORT/metrics")" = 401
r_dbl="$(rawcode "GET  /metrics HTTP/1.1\\r\\n\\r\\n")"; r_v12="$(rawcode "GET /metrics HTTP/1.2\\r\\n\\r\\n")"
check "endpoint: strict request line (double space, HTTP/1.2) -> 400" test "$r_dbl $r_v12" = "400 400" || diag "dbl=$r_dbl v12=$r_v12"

# --- a turn streams from the mock (STREAM_SECS=4): top shows it live --------
P turn ia "c4top-$$" >"$work/turn.out" 2>&1 &
turn_pid=$!
seen_turn=0
for _ in $(seq 100); do
  if P top --json 2>/dev/null | jrows | grep -q '^ia turn '; then seen_turn=1; break; fi
  sleep 0.1
done
check "top --json shows ia in state turn while the turn runs" test $seen_turn -eq 1
live="$(P top --once 2>&1)"
check "top --once shows the live turn (Turns: live 1/K, ia turn)" bash -c 'grep -q "^Turns: live 1/" <<<"$1" && grep -qE "^ia +[0-9]+ +claude +turn " <<<"$1"' _ "$live" || diag "$live"
mlive="$(scrape)"
check "endpoint: pelican_turns_live 1 and pelican_instances{state=\"turn\"} 1 during the turn" bash -c 'grep -q "^pelican_turns_live 1$" <<<"$1" && grep -q "^pelican_instances{state=\"turn\"} 1$" <<<"$1"' _ "$mlive" || diag "$(grep -E 'turns_live|state="turn"' <<<"$mlive")"
wait "$turn_pid"; rc=$?; turn_pid=""
check "the turn against the mock exits 0" test $rc -eq 0 || { diag "$(tail -c 1500 "$work/turn.out")"; diag "$(tail -20 "$logf")"; }

m1="$(scrape)"
ok1="$(mval 'pelican_turns_total{kind="claude",result="ok"}' "$m1")"
wc1="$(mval 'pelican_turn_queue_wait_seconds_count' "$m1")"
tok1="$(mval 'pelican_gateway_tokens_total{kind="claude"}' "$m1")"
check "endpoint: claude ok turns went 0 -> 1 after the turn" test "$ok1" = 1 || diag "ok1=$ok1 $(grep turns_total <<<"$m1")"
check "endpoint: the queue-wait histogram counted the turn" test "$wc1" = $((wc0 + 1)) || diag "wc0=$wc0 wc1=$wc1"
check "endpoint: gateway tokens for claude grew above 0" test "${tok1:-0}" != missing -a "${tok1:-0}" -gt 0 || diag "$(grep gateway <<<"$m1")"
check "endpoint: ia's per-instance tokens > 0" bash -c 'awk '"'"'$1 ~ /^pelican_instance_tokens_total\{instance="ia"/ && $2 > 0 {f=1} END {exit !f}'"'"' <<<"$1"' _ "$m1" || diag "$(grep instance_tokens <<<"$m1")"
check "endpoint: back to 0 live turns" grep -q '^pelican_turns_live 0$' <<<"$m1"
after="$(P top --once --sort last 2>&1)"
check "top --once after the turn: ia sorted first by last turn, tokens shown" bash -c 'grep -A1 "^INSTANCE" <<<"$1" | tail -1 | grep -qE "^ia .* [0-9]+s$"' _ "$after" || diag "$after"
cli="$(P metrics 2>&1)"
check "pelican metrics prints the same counter" grep -qx 'pelican_turns_total{kind="claude",result="ok"} 1' <<<"$cli" || diag "${cli:0:600}"
check "endpoint: unknown path 404, POST 405" bash -c 'test "$(curl -s -o /dev/null -w "%{http_code}" "http://127.0.0.1:$1/nope")" = 404 && test "$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:$1/metrics")" = 405' _ "$MPORT"
# r1: a scrape storm is served from the 1 s cache and rate limited (429),
# and the daemon keeps answering socket requests meanwhile.
storm_codes="$work/storm.codes"
spids=()
for _ in $(seq 8); do (for _ in $(seq 40); do curl -s -o /dev/null --max-time 10 -w "%{http_code}\n" -H "Authorization: Bearer $TOK" "http://127.0.0.1:$MPORT/metrics"; done >>"$storm_codes") & spids+=($!); done
t0=$(date +%s%N); P status >/dev/null 2>&1; st_rc=$?; t1=$(date +%s%N)
wait "${spids[@]}"   # not a bare wait: the daemon and the mock are children too
n200=$(grep -c '^200$' "$storm_codes"); n429=$(grep -c '^429$' "$storm_codes"); n503=$(grep -c '^503$' "$storm_codes")
diag "storm: 320 scrapes -> 200: $n200, 429: $n429, 503 (8 slots busy): $n503; pelican status during it: $(( (t1 - t0) / 1000000 )) ms"
check "endpoint: storm answered (200, 429 or 503 only), some rate limited, status answered meanwhile" bash -c 'test $(( $1 + $2 + $4 )) -eq 320 && test "$2" -gt 0 && test "$3" -eq 0' _ "$n200" "$n429" "$st_rc" "$n503" || diag "$(sort "$storm_codes" | uniq -c)"

# --- a non-owner sees only their own (root: socket_group member) ------------
if [[ $is_root -eq 1 ]]; then
  ohome="$(mktemp -d "$work/ohome-XXXX")"; chown "$ou:" "$ohome"
  # The binary may sit under a 0700 home: give the non-owner its own copy.
  cp "$PELICAN" "$work/pelican-other"; chmod 755 "$work/pelican-other"
  OP() { timeout 60 setpriv --reuid "$ou" --regid "$og" --clear-groups env -i PATH=/usr/bin:/bin HOME="$ohome" PELICAN_RUN_DIR="$PELICAN_RUN_DIR" "$work/pelican-other" "$@"; }
  out="$(OP spawn mine 2>&1)"; check "non-owner can spawn its own instance" test $? -eq 0 || diag "$out"
  ojs="$(OP top --json 2>&1)"
  rows="$(jrows <<<"$ojs" 2>&1)"
  check "non-owner top --json: only 'mine', the other 2 hidden" bash -c 'grep -q "^mine " <<<"$1" && ! grep -qE "^(ia|ib) " <<<"$1" && grep -q "^hidden=2$" <<<"$1"' _ "$rows" || diag "$rows ${ojs:0:300}"
  oonce="$(OP top --once 2>&1)"
  check "non-owner top --once: no other owner's rows, says they are hidden" bash -c 'grep -qE "^mine " <<<"$1" && ! grep -qE "^(ia|ib) " <<<"$1" && grep -q "2 not yours, hidden" <<<"$1"' _ "$oonce" || diag "$oonce"
  om="$(OP metrics --per-instance 2>&1)"
  check "non-owner metrics --per-instance: only its own instance label" bash -c 'grep -q "instance=\"mine\"" <<<"$1" && ! grep -qE "instance=\"(ia|ib)\"" <<<"$1"' _ "$om" || diag "$(grep instance= <<<"$om" | head)"
  rjs="$(P top --json 2>&1 | jrows)"
  check "root top --json sees all three" bash -c 'grep -q "^mine " <<<"$1" && grep -q "^ia " <<<"$1" && grep -q "^ib " <<<"$1"' _ "$rjs" || diag "$rjs"
  OP destroy mine >/dev/null 2>&1
fi

for i in ia ib; do P destroy "$i" >/dev/null 2>&1; done
if [[ $failed -gt 0 ]]; then diag "daemon log tail:"; diag "$(grep -av "^ " "$logf" | tail -30)"; fi
echo "1..$n"
[[ $failed -eq 0 ]]
