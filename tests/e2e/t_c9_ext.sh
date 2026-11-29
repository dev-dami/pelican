#!/usr/bin/env bash
# c9: the example portable extensions speak the protocol for real.
# - echo-logger: handshake, logs every event, answers a command, exits on shutdown.
# - github-webhook: refuses to start without a secret; handshake; signed
#   POSTs on 127.0.0.1 become github.* emit lines; unsigned or badly signed
#   ones get 401 and emit nothing; the listener goes away on shutdown.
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
secret='s3cret-6666'
printf '%s\n' "$secret" > "$tmp/secret"
chmod 600 "$tmp/secret"
coproc WH { GITHUB_WEBHOOK_PORT="$port" GITHUB_WEBHOOK_SECRET_FILE="$tmp/secret" TMPDIR="$tmp" exec "$ex/github-webhook" 2>"$tmp/webhook.err"; }
wpid=$WH_PID
echo '{"pelican":1,"type":"hello"}' >&"${WH[1]}"
IFS= read -r -t 5 hello <&"${WH[0]}" || fail "github-webhook: no hello reply"
[[ "$hello" == *'"emits":["github.*"]'* ]] || fail "bad hello: $hello"
for _ in $(seq 50); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$port " && break; sleep 0.1; done

sign() { printf '%s' "$1" | openssl dgst -sha256 -hmac "$2" | awk '{print "sha256=" $NF}'; }
post() { # event body [signature header value|-] -> HTTP status line
  local ev="$1" body="$2" sig="${3:-$(sign "$2" "$secret")}" sh=""
  [[ "$sig" != "-" ]] && sh="X-Hub-Signature-256: $sig"$'\r\n'
  printf 'POST /hook HTTP/1.1\r\nHost: localhost\r\nX-GitHub-Event: %s\r\n%sContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s' \
    "$ev" "$sh" "${#body}" "$body" | timeout 5 busybox nc 127.0.0.1 "$port" | head -1 | tr -d '\r'
}
st="$(post pull_request $'{"action":"opened",\n "number":7,"pull_request":{"title":"Fix it"}}')"
[[ "$st" == "HTTP/1.1 202 Accepted" ]] || fail "POST pull_request: $st"
IFS= read -r -t 5 ev <&"${WH[0]}" || fail "no emit for pull_request"
[[ "$ev" == '{"pelican":1,"type":"emit","topic":"github.pull_request.opened","payload":{"action":"opened", "number":7,"pull_request":{"title":"Fix it"}}}' ]] || fail "bad emit: $ev"
st="$(post push '{"ref":"refs/heads/main"}')"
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
st="$(printf 'GET / HTTP/1.1\r\n\r\n' | timeout 5 busybox nc 127.0.0.1 "$port" | head -1 | tr -d '\r')"
[[ "$st" == "HTTP/1.1 405 Method Not Allowed" ]] || fail "GET: $st"
if IFS= read -r -t 0.5 extra <&"${WH[0]}"; then fail "unexpected emit: $extra"; fi
echo '{"pelican":1,"type":"shutdown"}' >&"${WH[1]}"
for _ in $(seq 50); do kill -0 "$wpid" 2>/dev/null || break; sleep 0.1; done
kill -0 "$wpid" 2>/dev/null && fail "github-webhook did not exit on shutdown"
for _ in $(seq 20); do ss -ltn 2>/dev/null | grep -q "127.0.0.1:$port " || break; sleep 0.1; done
ss -ltn 2>/dev/null | grep -q "127.0.0.1:$port " && fail "listener still up after shutdown"
echo "ok github-webhook"
