#!/usr/bin/env bash
# p6-api: the Orchestration API (`[api] listen`, ADR 0002 section 9) against a
# real daemon, driven with curl.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_p6_api.sh
#
# Checks: GET /v1/health needs no token and returns the version only; 401 for
# no / unknown / malformed tokens; 404 unknown method, 405 wrong verb; as a uid
# token spawn, list, exec (ndjson: chunk lines then a result line), await
# (ndjson event stream) and destroy work; a second uid's token is refused (403)
# on the first one's instance and sees none of it in list; an admin token sees
# and reaches everything; oversized body 413; bad JSON 400; a body that nests
# too deep 400; max_connections (503); a slow sender gets 408; a world-readable
# tokens file fails closed on SIGHUP (all tokens 401 until a good reload) and a
# removed token is 401 after it; one token holds at most max_connections/4
# connections (429); an admin's config.reload revoking its own token still gets
# its 200; a stale unix socket file is replaced, a live one is not unlinked; a non-loopback listen is refused at config load; a unix: listen works
# and the socket is mode 0600.
# Creates: mktemp dir, cgroup /sys/fs/cgroup/pelican-test-p6api-<pid> (root),
# users ptp6a<pid>, ptp6b<pid>, ptp6sb<pid> (root); removes exactly those.
# SKIP (exit 0) when curl is missing. Needs root (the uid tokens are real uids).
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_p6_api: no binary at $PELICAN" >&2; exit 2; }
command -v curl >/dev/null || { echo "SKIP: needs curl"; exit 0; }
[[ $(id -u) -eq 0 ]] || { echo "SKIP: needs root (uid tokens for two real users)"; exit 0; }

work="$(mktemp -d /tmp/pelican-p6api-XXXX)"; chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 755 "$PELICAN_RUN_DIR"
logf="$work/daemon-p6api.log"
cg="/sys/fs/cgroup/pelican-test-p6api-$$"; cg_ours=0; [[ -e $cg ]] || cg_ours=1
ua="ptp6a$$"; ub="ptp6b$$"; sb="ptp6sb$$"; ua="${ua:0:31}"; ub="${ub:0:31}"; sb="${sb:0:31}"
created=()
for u in "$ua" "$ub" "$sb"; do
  useradd --system --no-create-home --shell /usr/sbin/nologin "$u" || { echo "Bail out! useradd $u"; exit 1; }
  created+=("$u")
done
uida="$(id -u "$ua")"; uidb="$(id -u "$ub")"
daemon_pid=""
kill_cgroup_tree() {
  local d; [[ -d $1 ]] || return 0
  while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$1" -depth -type d)
  sleep 0.3
  while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$1" -depth -type d)
}
cleanup() {
  exec 5>&- 6>&- 7>&- 8>&- 9>&- 10>&- 11>&- 12>&-
  if [[ -n $daemon_pid ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid"; for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null
  fi
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  local m; while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  for u in "${created[@]}"; do pkill -KILL -u "$u" 2>/dev/null; sleep 0.1; userdel "$u" 2>/dev/null; done
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
check() { local what="$1"; shift; if "$@"; then ok "$what"; else notok "$what"; return 1; fi; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 60 "$PELICAN" "$@"; }
echo "# t_p6_api: uid=$(id -u) work=$work users=$ua($uida) $ub($uidb)"

PORT=$((22000 + ($$ + 17) % 20000))
BASE="http://127.0.0.1:$PORT"
TA="tok-a-$$-$RANDOM-$RANDOM"; TB="tok-b-$$-$RANDOM-$RANDOM"; TR="tok-root-$$-$RANDOM-$RANDOM"
sha() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
tokens="$work/etc/api-tokens"
printf '# test tokens\n%s %s\n%s %s\n%s 0 admin\n' "$(sha "$TA")" "$uida" "$(sha "$TB")" "$uidb" "$(sha "$TR")" >"$tokens"
chmod 600 "$tokens"
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[instance]
memory_min = "32MiB"
memory_default = "128MiB"
memory_max = "128MiB"
storage_max = "64MiB"

[security]
network = "deny"
sandbox_user = "$sb"

[api]
listen = "127.0.0.1:$PORT"
tokens_file = "$tokens"
max_connections = 8
EOF
out="$(P image create host 2>&1)" && ok "image create host" || { notok "image create host"; diag "$out"; }
dargs=(daemon --foreground --cgroup-root "$cg")
(umask 022; exec "$PELICAN" "${dargs[@]}") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
if [[ $up -eq 1 ]]; then ok "daemon up"; else notok "daemon up"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; fi
check "daemon logs the API listener" grep -q "api: serving the v1 protocol over HTTP on 127.0.0.1:$PORT (3 token(s)" "$logf" || diag "$(tail -5 "$logf")"

# call TOKEN METHOD [JSON] -> $code, $body (token "-" = none)
call() {
  local tok="$1" m="$2" data="${3:-}" h=()
  [[ $tok != - ]] && h=(-H "Authorization: Bearer $tok")
  local raw; raw="$(curl -s --max-time 30 "${h[@]}" -d "$data" -w '\n%{http_code}' "$BASE/v1/$m")"
  code="${raw##*$'\n'}"; body="${raw%$'\n'*}"
}
has() { grep -q -- "$1" <<<"$2"; }

# --- health, auth ---
raw="$(curl -s -i --max-time 10 "$BASE/v1/health")"
check "health: 200 without a token" has '^HTTP/1.1 200 OK' "$raw" || diag "$raw"
check "health: version only" bash -c '[[ "$(tail -n1 <<<"$1")" =~ ^\{\"result\":\{\"version\":\"[0-9][^\"]*\"\}\}$ ]]' _ "$raw" || diag "$raw"
call - list; check "no token -> 401 unauthorized" bash -c '[[ $1 == 401 ]] && grep -q "\"code\":\"unauthorized\"" <<<"$2"' _ "$code" "$body" || diag "$code $body"
raw="$(curl -s -i --max-time 10 -d '' "$BASE/v1/list")"
check "401 carries WWW-Authenticate: Bearer" has '^WWW-Authenticate: Bearer' "$raw" || diag "$raw"
call "nope-$TA" list; check "unknown token -> 401" test "$code" = 401 || diag "$code $body"
call "${TA:0:${#TA}-1}" list; check "token with a byte missing -> 401" test "$code" = 401
call "${TA}x" list; check "token with a byte added -> 401" test "$code" = 401
raw="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Authorization: Basic dXNlcjpwdw==" -d '' "$BASE/v1/list")"
check "a Basic credential -> 401" test "$raw" = 401
call "$TA" nope '{}'; check "unknown method -> 404 unknown_method" bash -c '[[ $1 == 404 ]] && grep -q unknown_method <<<"$2"' _ "$code" "$body" || diag "$code $body"
raw="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Authorization: Bearer $TA" "$BASE/v1/list")"
check "GET on a method -> 405" test "$raw" = 405
raw="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Authorization: Bearer $TA" "$BASE/v2/list" -d '')"
check "unknown path -> 404" test "$raw" = 404

# --- spawn / list / exec / destroy as a uid token ---
call "$TA" spawn '{"name":"apia1","argv":["sleep","300"]}'
check "A: spawn apia1 -> 200 result" bash -c '[[ $1 == 200 ]] && grep -q "^{\"result\":" <<<"$2"' _ "$code" "$body" || diag "$code $body"
call "$TA" list '{}'
check "A: list shows apia1" bash -c '[[ $1 == 200 ]] && grep -q apia1 <<<"$2"' _ "$code" "$body" || diag "$code $body"
call "$TB" list '{}'
check "B: list does not show A's instance" bash -c '[[ $1 == 200 ]] && ! grep -q apia1 <<<"$2"' _ "$code" "$body" || diag "$code $body"
raw="$(curl -s -i --max-time 30 -H "Authorization: Bearer $TA" -d '{"name":"apia1","argv":["/bin/sh","-c","echo hi; echo oops >&2; exit 3"]}' "$BASE/v1/exec")"
if has '^HTTP/1.1 200' "$raw"; then ok "A: exec -> 200"; else notok "A: exec -> 200"; diag "$raw"; fi
check "exec answers application/x-ndjson with no Content-Length" bash -c 'grep -qi "^content-type: application/x-ndjson" <<<"$1" && ! grep -qi "^content-length" <<<"$1"' _ "$raw" || diag "$raw"
check "exec stream: stdout chunk line (base64 hi)" has '^{"chunk":{"stream":"stdout","data":"aGkK"}}' "$raw" || diag "$raw"
check "exec stream: stderr chunk line" has '^{"chunk":{"stream":"stderr","data":"b29wcwo="}}' "$raw"
check "exec stream: last line is the result with exit_code 3" bash -c 'tail -n1 <<<"$1" | grep -q "^{\"result\":{\"exit_code\":3"' _ "$raw" || diag "$raw"
call "$TB" exec '{"name":"apia1","argv":["/bin/true"]}'
check "B: exec on A's instance -> 403 permission_denied" bash -c '[[ $1 == 403 ]] && grep -q permission_denied <<<"$2"' _ "$code" "$body" || diag "$code $body"
call "$TB" destroy '{"name":"apia1"}'
check "B: destroy A's instance -> 403" bash -c '[[ $1 == 403 ]] && grep -q permission_denied <<<"$2"' _ "$code" "$body" || diag "$code $body"
call "$TB" spawn '{"name":"apia1","argv":["sleep","300"]}'
check "B: spawn over A's name does not succeed" bash -c '[[ $1 != 200 ]]' _ "$code" || diag "$code $body"

# --- await: an ndjson event stream ---
curl -s -i --max-time 20 -H "Authorization: Bearer $TA" -d '{"topic":"p6api.*","count":1,"timeout_ms":15000}' "$BASE/v1/await" >"$work/await.out" &
await_pid=$!
sleep 1
call "$TA" emit '{"topic":"p6api.go","payload":{"n":7}}'
check "A: emit -> 200" test "$code" = 200 || diag "$code $body"
wait "$await_pid"
check "await: ndjson, an event line then a result line" bash -c 'grep -qi "^content-type: application/x-ndjson" "$1" && grep -q "^{\"event\":{\"topic\":\"p6api.go\"" "$1" && tail -n1 "$1" | grep -q "^{\"result\":{\"events\":1"' _ "$work/await.out" || diag "$(cat "$work/await.out")"

# --- admin token ---
call "$TR" list '{}'
check "admin: list shows A's instance" bash -c '[[ $1 == 200 ]] && grep -q apia1 <<<"$2"' _ "$code" "$body" || diag "$code $body"
call "$TR" exec '{"name":"apia1","argv":["/bin/true"]}'
check "admin: exec on A's instance works" bash -c '[[ $1 == 200 ]] && grep -q "\"exit_code\":0" <<<"$2"' _ "$code" "$body" || diag "$code $body"
call "$TA" status '{}'
check "A (non-admin): status -> 200" test "$code" = 200 || diag "$code $body"
call "$TA" shutdown '{}'
check "A (non-admin): shutdown -> 403" test "$code" = 403 || diag "$code $body"
call "$TA" destroy '{"name":"apia1"}'
check "A: destroy apia1 -> 200" test "$code" = 200 || diag "$code $body"
call "$TB" spawn '{"name":"apib1","argv":["sleep","300"]}'
check "B: spawn apib1" test "$code" = 200 || diag "$code $body"
call "$TR" destroy '{"name":"apib1"}'
check "admin: destroy B's instance" test "$code" = 200 || diag "$code $body"

# --- request bounds ---
head -c 2097152 /dev/zero | tr '\0' a >"$work/big.json"
raw="$(curl -s -i --max-time 30 -H "Authorization: Bearer $TA" --data-binary @"$work/big.json" "$BASE/v1/emit")"
check "2 MiB body -> 413 too_large" bash -c 'grep -q "^HTTP/1.1 413" <<<"$1" && grep -q too_large <<<"$1"' _ "$raw" || diag "${raw:0:300}"
call "$TA" emit '{"topic": '
check "invalid JSON body -> 400" test "$code" = 400 || diag "$code $body"
call "$TA" emit '[1,2]'
check "non-object body -> 400" test "$code" = 400 || diag "$code $body"
deep="$(printf '{"a":%.0s' $(seq 40))1$(printf '}%.0s' $(seq 40))"
call "$TA" emit "$deep"
check "a body nested past the protocol depth -> 400 bad_params" bash -c '[[ $1 == 400 ]] && grep -q bad_params <<<"$2"' _ "$code" "$body" || diag "$code $body"
call "$TA" write '{"name":"x","path":"f","raw_len":5}'
check "raw_len is refused over HTTP (400)" test "$code" = 400 || diag "$code $body"
raw="$(printf 'POST /v1/list HTTP/1.1\r\nAuthorization: Bearer %s\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n' "$TA" | timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/$1; cat >&3; head -c 12 <&3' _ "$PORT")"
check "a chunked request body -> 501" has 'HTTP/1.1 501' "$raw" || diag "$raw"
raw="$(printf 'POST /v1/list?x=1 HTTP/1.1\r\nAuthorization: Bearer %s\r\n\r\n' "$TA" | timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/$1; cat >&3; head -c 12 <&3' _ "$PORT")"
check "a query string -> 400" has 'HTTP/1.1 400' "$raw" || diag "$raw"

# --- bounded connections (max_connections = 8) and slowloris ---
for fd in 5 6 7 8 9 10 11 12; do eval "exec $fd<>/dev/tcp/127.0.0.1/$PORT"; done
for fd in 5 6 7 8 9 10 11 12; do printf 'POST /v1/list HTTP/1.1\r\n' >&$fd; done
sleep 0.3
raw="$(curl -s -i --max-time 10 "$BASE/v1/health")"
check "9th concurrent connection -> 503 busy" has '^HTTP/1.1 503' "$raw" || diag "$raw"
t0=$SECONDS
raw="$(timeout 20 cat <&5)"
t1=$((SECONDS - t0))
check "slow sender: 408 within the 10 s request budget" bash -c 'grep -q "^HTTP/1.1 408" <<<"$1" && [[ $2 -ge 8 && $2 -le 14 ]]' _ "$raw" "$t1" || diag "after ${t1}s: $raw"
exec 5>&- 6>&- 7>&- 8>&- 9>&- 10>&- 11>&- 12>&-
sleep 0.5
raw="$(curl -s -i --max-time 10 "$BASE/v1/health")"
check "connections free again after the slow ones close" has '^HTTP/1.1 200' "$raw" || diag "$raw"

# --- per-token connection cap (max_connections = 8 -> 2 per token) ---
exec 5<>"/dev/tcp/127.0.0.1/$PORT"; exec 6<>"/dev/tcp/127.0.0.1/$PORT"
printf 'POST /v1/list HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Length: 50\r\n\r\n' "$TA" >&5
printf 'POST /v1/list HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Length: 50\r\n\r\n' "$TA" >&6
sleep 0.3
call "$TA" list '{}'; check "a third connection of the same token -> 429" test "$code" = 429 || diag "$code $body"
call "$TB" list '{}'; check "another token is not affected by A's slot" test "$code" = 200 || diag "$code $body"
exec 5>&- 6>&-
sleep 0.5
call "$TA" list '{}'; check "A's slots is free again after it closes" test "$code" = 200 || diag "$code $body"

# --- tokens file: an unsafe reload fails closed; a revoked token is 401 ---
cp "$tokens" "$work/tokens.keep"
chmod 644 "$tokens"
kill -HUP "$daemon_pid"; sleep 0.7
check "SIGHUP with a 0644 tokens file: not reloaded, failing closed, logged" grep -q "failing closed" "$logf" || diag "$(tail -5 "$logf")"
call "$TB" list '{}'; check "fail-closed: B is refused (401)" test "$code" = 401 || diag "$code $body"
call "$TR" list '{}'; check "fail-closed: the admin token is refused too (401)" test "$code" = 401 || diag "$code $body"
grep -v "^$(sha "$TB") " "$work/tokens.keep" >"$tokens"; chmod 600 "$tokens"
kill -HUP "$daemon_pid"; sleep 0.7
check "SIGHUP with a good file reloads the tokens" grep -q "api: 2 token(s) reloaded" "$logf" || diag "$(tail -5 "$logf")"
call "$TB" list '{}'; check "revoked token B -> 401" test "$code" = 401 || diag "$code $body"
call "$TA" list '{}'; check "token A works again" test "$code" = 200 || diag "$code $body"

# --- an admin's HTTP config.reload that revokes its own token still gets its reply ---
grep -v "^$(sha "$TR") " "$tokens" >"$work/tokens.noroot"; cp "$tokens" "$work/tokens.withroot"
cp "$work/tokens.noroot" "$tokens"; chmod 600 "$tokens"
call "$TR" config.reload '{}'; check "self-revoking admin config.reload -> 200 reloaded" bash -c '[[ $1 = 200 ]] && grep -q "\"reloaded\":true" <<<"$2"' _ "$code" "$body" || diag "$code $body"
call "$TR" list '{}'; check "and its token is 401 afterwards" test "$code" = 401 || diag "$code $body"
check "the daemon survived (status works)" P status >/dev/null
cp "$work/tokens.withroot" "$tokens"; chmod 600 "$tokens"
cp "$work/tokens.keep" "$work/tokens.keep.orig"

# --- a non-loopback listen is refused at config load ---
out="$(P config set api.listen=0.0.0.0:7070 --no-reload 2>&1)"; rc=$?
check "config set api.listen=0.0.0.0 is refused (TLS proxy message)" bash -c '[[ $1 -ne 0 ]] && grep -q "TLS-terminating" <<<"$2"' _ "$rc" "$out" || diag "rc=$rc $out"
out="$(P config set api.listen=localhost:7070 --no-reload 2>&1)"; rc=$?
check "config set api.listen=localhost:7070 is refused (numeric only)" test $rc -ne 0 || diag "rc=$rc $out"
check "the refused values were not written" bash -c '! grep -q "0.0.0.0\|localhost" "$1"' _ "$PELICAN_CONFIG_DIR/pelican.toml"

# --- unix: listen ---
kill -TERM "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
sed -i "s|^listen = .*|listen = \"unix:$work/api.sock\"|" "$PELICAN_CONFIG_DIR/pelican.toml"
cp "$work/tokens.keep" "$tokens"; chmod 600 "$tokens"
if command -v python3 >/dev/null; then
  # A stale socket file (bound, nobody listening) is replaced at start.
  python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])' "$work/api.sock"
fi
(umask 022; exec "$PELICAN" "${dargs[@]}") >>"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
check "daemon restarted with a unix: listen (a stale socket file was replaced)" test $up -eq 1 || diag "$(tail -20 "$logf")"
check "the API socket is mode 0600" test "$(stat -c %a "$work/api.sock")" = 600 || diag "$(stat -c %a "$work/api.sock" 2>&1)"
raw="$(curl -s --max-time 10 --unix-socket "$work/api.sock" http://x/v1/health)"
check "unix: health" has '^{"result":{"version"' "$raw" || diag "$raw"
raw="$(curl -s --max-time 10 --unix-socket "$work/api.sock" -H "Authorization: Bearer $TA" -d '' -w '\n%{http_code}' http://x/v1/list)"
check "unix: list with a token -> 200" bash -c '[[ "$(tail -n1 <<<"$1")" == 200 ]]' _ "$raw" || diag "$raw"
raw="$(curl -s --max-time 10 --unix-socket "$work/api.sock" -d '' -w '\n%{http_code}' http://x/v1/list)"
check "unix: no token -> 401" bash -c '[[ "$(tail -n1 <<<"$1")" == 401 ]]' _ "$raw" || diag "$raw"
kill -TERM "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
check "the unix API socket is removed on exit" test ! -e "$work/api.sock"

# --- a live socket at the API path is never unlinked: the API stays off ---
if command -v python3 >/dev/null; then
  chmod 600 "$tokens"
  python3 -c 'import socket,sys,time; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); time.sleep(25)' "$work/api.sock" &
  lpid=$!
  sleep 0.5
  (umask 022; exec "$PELICAN" "${dargs[@]}") >>"$logf" 2>&1 </dev/null &
  daemon_pid=$!
  up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
  check "daemon starts with the API off when a live socket holds the path" bash -c '[[ $1 -eq 1 ]] && grep -q "cannot listen on unix:.*AddressInUse" "$2"' _ "$up" "$logf" || diag "$(tail -5 "$logf")"
  check "the live socket file was not unlinked" test -S "$work/api.sock"
  kill -TERM "$daemon_pid"; for _ in $(seq 100); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
  kill "$lpid" 2>/dev/null; wait "$lpid" 2>/dev/null; rm -f "$work/api.sock"
fi

# --- an unsafe tokens file at start turns the API off ---
chmod 644 "$tokens"
(umask 022; exec "$PELICAN" "${dargs[@]}") >>"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0; for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; sleep 0.1; done
check "daemon starts without the API when the tokens file is 0644" test $up -eq 1 || diag "$(tail -20 "$logf")"
check "it says so" grep -q "API off" "$logf"
check "and no API socket exists" test ! -e "$work/api.sock"

echo "1..$n"
[[ $failed -eq 0 ]]
