#!/usr/bin/env bash
# c9: the example portable extensions speak the protocol for real.
# - echo-logger: handshake, logs every event, answers a command, exits on shutdown.
# - github-webhook: refuses to start without a secret file (an env secret is
#   ignored); handshake; signed POSTs on 127.0.0.1 become github.* emit
#   lines; unsigned or badly signed ones get 401; an X-GitHub-Event that
#   does not match the event classified from the signed body gets 400; a
#   repeated signed body gets 409 even under a fresh X-GitHub-Delivery; a
#   broken replay record gets 503 (never 202); none of those emit; the state
#   dir must be private (0700, ours, no symlink); the listener goes away on
#   shutdown.
# The host side (restart, timeouts, hooks) is covered by the Zig unit tests
# in src/extensions/host_test.zig; this checks the shipped scripts.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ex="$here/../../examples/extensions"
tmp="$(mktemp -d /tmp/pelican-c9-e2e.XXXXXX)"
cleanup() {
  set +e
  [[ -n "${lpid:-}" ]] && kill "$lpid" 2>/dev/null
  [[ -n "${wpid:-}" ]] && { pkill -P "$wpid" 2>/dev/null; kill "$wpid" 2>/dev/null; }
  rm -rf "$tmp"
  return 0
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- stderr:"; cat "$tmp"/*.err 2>/dev/null || true; exit 1; }

# The examples must be POSIX sh: no bashisms.
for f in "$ex"/echo-logger "$ex"/github-webhook; do
  head -1 "$f" | grep -qx '#!/bin/sh' || fail "$f is not #!/bin/sh"
  sh -n "$f" || fail "$f does not parse"
  if command -v busybox >/dev/null; then busybox sh -n "$f" || fail "$f does not parse in busybox sh"; fi
done

# ---- echo-logger
log="$tmp/events.log"
coproc EXT { ECHO_LOGGER_FILE="$log" exec sh "$ex/echo-logger" 2>"$tmp/logger.err"; }
lpid=$EXT_PID
echo '{"pelican":1,"type":"hello","daemon":"pelican"}' >&"${EXT[1]}"
IFS= read -r -t 5 hello <&"${EXT[0]}" || fail "echo-logger: no hello reply"
[[ "$hello" == *'"type":"hello"'* && "$hello" == *'"name":"echo-logger"'* && "$hello" == *'"subscribe":["*"]'* ]] || fail "bad hello: $hello"
echo '{"pelican":1,"type":"event","topic":"review.failed","source":"i1","seq":1,"payload":{"pr":7}}' >&"${EXT[1]}"
echo '{"pelican":1,"type":"event","topic":"coding.completed","source":"i2","seq":2,"payload":null}' >&"${EXT[1]}"
echo '{"pelican":1,"type":"command","id":42,"name":"echo-logger.path","args":[]}' >&"${EXT[1]}"
IFS= read -r -t 5 res <&"${EXT[0]}" || fail "echo-logger: no command reply"
[[ "$res" == *'"id":42'* && "$res" == *"$log"* ]] || fail "bad command reply: $res"
[[ "$(wc -l < "$log")" -eq 2 ]] || fail "expected 2 logged events, got: $(cat "$log")"
grep -q '"topic":"review.failed"' "$log" || fail "review.failed not logged"
echo '{"pelican":1,"type":"shutdown"}' >&"${EXT[1]}"
for _ in $(seq 50); do kill -0 "$lpid" 2>/dev/null || break; sleep 0.1; done
kill -0 "$lpid" 2>/dev/null && fail "echo-logger did not exit on shutdown"
echo "ok echo-logger"

# ---- github-webhook
if ! command -v busybox >/dev/null; then echo "skip github-webhook: no busybox"; exit 0; fi
if ! command -v openssl >/dev/null; then echo "skip github-webhook: no openssl to sign test requests"; exit 0; fi
port=$((20000 + RANDOM % 20000))
# No secret: it must refuse to run rather than accept unsigned webhooks.
if echo '{"pelican":1,"type":"hello"}' | GITHUB_WEBHOOK_PORT="$port" TMPDIR="$tmp" timeout 5 "$ex/github-webhook" >"$tmp/nosecret.out" 2>"$tmp/nosecret.err"; then
  fail "github-webhook started without a secret"
fi
grep -q "no secret" "$tmp/nosecret.err" || fail "no clear error without a secret: $(cat "$tmp/nosecret.err")"
# An environment secret is not a fallback: still refuses.
if echo '{"pelican":1,"type":"hello"}' | GITHUB_WEBHOOK_SECRET=k GITHUB_WEBHOOK_PORT="$port" TMPDIR="$tmp" timeout 5 "$ex/github-webhook" >"$tmp/envsecret.out" 2>"$tmp/envsecret.err"; then
  fail "github-webhook started with only GITHUB_WEBHOOK_SECRET"
fi
grep -q "GITHUB_WEBHOOK_SECRET is ignored" "$tmp/envsecret.err" || fail "no warning for the env secret: $(cat "$tmp/envsecret.err")"
secret='s3cret-6666'
printf '%s\n' "$secret" > "$tmp/secret"
chmod 600 "$tmp/secret"
# The state dir must be private: a 0755 dir or a symlink to a 0700 one is refused.
mkdir -m 755 "$tmp/opendir"
mkdir -m 700 "$tmp/state"
ln -s "$tmp/state" "$tmp/statelink"
for bad in "$tmp/opendir" "$tmp/statelink"; do
  if echo '{"pelican":1,"type":"hello"}' | GITHUB_WEBHOOK_STATE_DIR="$bad" GITHUB_WEBHOOK_SECRET_FILE="$tmp/secret" GITHUB_WEBHOOK_PORT="$port" timeout 5 "$ex/github-webhook" >"$tmp/badstate.out" 2>"$tmp/badstate.err"; then
    fail "github-webhook started with state dir $bad"
  fi
  grep -q "must be a real directory owned by uid" "$tmp/badstate.err" || fail "no clear error for state dir $bad: $(cat "$tmp/badstate.err")"
done
coproc WH { GITHUB_WEBHOOK_PORT="$port" GITHUB_WEBHOOK_SECRET_FILE="$tmp/secret" GITHUB_WEBHOOK_STATE_DIR="$tmp/state" TMPDIR="$tmp" exec "$ex/github-webhook" 2>"$tmp/webhook.err"; }
wpid=$WH_PID
echo '{"pelican":1,"type":"hello"}' >&"${WH[1]}"
IFS= read -r -t 5 hello <&"${WH[0]}" || fail "github-webhook: no hello reply"
[[ "$hello" == *'"emits":["github.*"]'* ]] || fail "bad hello: $hello"
for _ in $(seq 50); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$port " && break; sleep 0.1; done

sign() { printf '%s' "$1" | openssl dgst -sha256 -hmac "$2" | awk '{print "sha256=" $NF}'; }
post() { # event body [signature header value|-|""] [delivery id|-] -> HTTP status line
  local ev="$1" body="$2" sig="${3:-}" dl="${4:-d-$RANDOM$RANDOM$RANDOM}" sh="" dh=""
  [[ -z "$sig" ]] && sig="$(sign "$2" "$secret")"
  [[ "$sig" != "-" ]] && sh="X-Hub-Signature-256: $sig"$'\r\n'
  [[ "$dl" != "-" ]] && dh="X-GitHub-Delivery: $dl"$'\r\n'
  printf 'POST /hook HTTP/1.1\r\nHost: localhost\r\nX-GitHub-Event: %s\r\n%s%sContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s' \
    "$ev" "$sh" "$dh" "${#body}" "$body" | timeout 5 busybox nc 127.0.0.1 "$port" | head -1 | tr -d '\r'
}
st="$(post pull_request $'{"action":"opened",\n "number":7,"pull_request":{"title":"Fix it"}}')"
[[ "$st" == "HTTP/1.1 202 Accepted" ]] || fail "POST pull_request: $st"
IFS= read -r -t 5 ev <&"${WH[0]}" || fail "no emit for pull_request"
[[ "$ev" == '{"pelican":1,"type":"emit","topic":"github.pull_request.opened","payload":{"action":"opened", "number":7,"pull_request":{"title":"Fix it"}}}' ]] || fail "bad emit: $ev"
pushbody='{"ref":"refs/heads/main","commits":[],"pusher":{"name":"x"}}'
st="$(post push "$pushbody")"
[[ "$st" == "HTTP/1.1 202 Accepted" ]] || fail "POST push: $st"
IFS= read -r -t 5 ev <&"${WH[0]}" || fail "no emit for push"
[[ "$ev" == *'"topic":"github.push"'* ]] || fail "bad emit: $ev"
# Unauthenticated deliveries: 401 and no emit.
st="$(post push '{"ref":"x"}' -)"
[[ "$st" == "HTTP/1.1 401 Unauthorized" ]] || fail "unsigned POST: $st"
st="$(post push '{"ref":"x"}' "$(sign '{"ref":"x"}' wrong-secret)")"
[[ "$st" == "HTTP/1.1 401 Unauthorized" ]] || fail "wrongly signed POST: $st"
st="$(post push '{"ref":"x"}' "$(sign '{"ref":"y"}' "$secret")")"
[[ "$st" == "HTTP/1.1 401 Unauthorized" ]] || fail "signature of another body: $st"
st="$(post push '{"ref":"x"}' 'sha1=0000')"
[[ "$st" == "HTTP/1.1 401 Unauthorized" ]] || fail "non-sha256 signature: $st"
st="$(post push 'not json')"
[[ "$st" == "HTTP/1.1 400 Bad Request" ]] || fail "non-JSON body: $st"
# The event header is not signed: it must match the signed body's shape.
review='{"action":"submitted","review":{"id":1},"pull_request":{"number":7}}'
st="$(post pull_request "$review")"
[[ "$st" == "HTTP/1.1 400 Bad Request" ]] || fail "review body sent as pull_request: $st"
st="$(post push '{"action":"opened","pull_request":{"number":7}}')"
[[ "$st" == "HTTP/1.1 400 Bad Request" ]] || fail "pull_request body sent as push: $st"
# Classification never overlaps: pull_request + review + comment is a
# review comment, so it is refused as pull_request_review.
st="$(post pull_request_review '{"action":"created","review":{"id":1},"comment":{"id":2},"pull_request":{"number":7}}')"
[[ "$st" == "HTTP/1.1 400 Bad Request" ]] || fail "review-comment body sent as pull_request_review: $st"
st="$(post nosuchevent '{"zen":"x"}')"
[[ "$st" == "HTTP/1.1 400 Bad Request" ]] || fail "unknown event: $st"
# A nested key does not count as a top-level one.
st="$(post pull_request '{"action":"opened","x":{"pull_request":1}}')"
[[ "$st" == "HTTP/1.1 400 Bad Request" ]] || fail "nested pull_request key: $st"
# Delivery ids: required, and a repeat is refused (409) without an emit.
st="$(post push "$pushbody" "" -)"
[[ "$st" == "HTTP/1.1 400 Bad Request" ]] || fail "no delivery id: $st"
st="$(post pull_request_review "$review" "" fixed-id-1)"
[[ "$st" == "HTTP/1.1 202 Accepted" ]] || fail "POST review: $st"
IFS= read -r -t 5 ev <&"${WH[0]}" || fail "no emit for pull_request_review"
[[ "$ev" == *'"topic":"github.pull_request_review.submitted"'* ]] || fail "bad emit: $ev"
st="$(post pull_request_review "$review" "" fixed-id-1)"
[[ "$st" == "HTTP/1.1 409 Conflict" ]] || fail "replayed delivery: $st"
# The delivery id is unsigned: the same signed body under a fresh id is
# still a replay (deduped on the body digest).
st="$(post pull_request_review "$review" "" fresh-id-2)"
[[ "$st" == "HTTP/1.1 409 Conflict" ]] || fail "replayed body with a fresh delivery id: $st"
digest="$(printf '%s' "$review" | sha256sum | cut -c1-64)"
grep -q "$digest fixed-id-1" "$tmp/state/seen" || fail "body digest not recorded: $(cat "$tmp/state/seen")"
[[ "$(stat -c '%a' "$tmp/state/seen")" == 600 ]] || fail "replay record is not 0600"
ls "$tmp"/pelican-github-webhook.* >/dev/null 2>&1 && fail "state leaked outside the private dir"
# A broken replay record: 503, never 202, no emit; a retry after repair is accepted.
mv "$tmp/state/seen" "$tmp/seen.bak"
mkdir "$tmp/state/seen"
b3='{"ref":"refs/heads/b3","commits":[],"pusher":{"name":"y"}}'
st="$(post push "$b3")"
[[ "$st" == "HTTP/1.1 503 Service Unavailable" ]] || fail "broken record: $st"
rmdir "$tmp/state/seen"
mv "$tmp/seen.bak" "$tmp/state/seen"
st="$(post push "$b3")"
[[ "$st" == "HTTP/1.1 202 Accepted" ]] || fail "retry after repair: $st"
IFS= read -r -t 5 ev <&"${WH[0]}" || fail "no emit for the retried push"
[[ "$ev" == *'refs/heads/b3'* ]] || fail "bad emit: $ev"
# Upper-case hex in the signature is the same digest.
b4='{"ref":"refs/heads/b4","commits":[],"pusher":{"name":"z"}}'
st="$(post push "$b4" "sha256=$(sign "$b4" "$secret" | cut -d= -f2 | tr 'a-f' 'A-F')")"
[[ "$st" == "HTTP/1.1 202 Accepted" ]] || fail "upper-case signature: $st"
IFS= read -r -t 5 ev <&"${WH[0]}" || fail "no emit for the upper-case signed push"
st="$(printf 'GET / HTTP/1.1\r\n\r\n' | timeout 5 busybox nc 127.0.0.1 "$port" | head -1 | tr -d '\r')"
[[ "$st" == "HTTP/1.1 405 Method Not Allowed" ]] || fail "GET: $st"
if IFS= read -r -t 0.5 extra <&"${WH[0]}"; then fail "unexpected emit: $extra"; fi
echo '{"pelican":1,"type":"shutdown"}' >&"${WH[1]}"
for _ in $(seq 50); do kill -0 "$wpid" 2>/dev/null || break; sleep 0.1; done
kill -0 "$wpid" 2>/dev/null && fail "github-webhook did not exit on shutdown"
for _ in $(seq 20); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$port " || break; sleep 0.1; done
ss -ltn 2>/dev/null | grep -q "127.0.0.1:$port " && fail "listener still up after shutdown"
echo "ok github-webhook"
