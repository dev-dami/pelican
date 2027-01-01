#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# a2-image: the built-in `agent` base image (busybox + git + CA certs + ssh/rg,
# copied from the host with their ELF closure; claude/codex bound at turn time).
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2image_agent.sh             # root: full rung
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2image_agent.sh --rootless  # root re-runs it as temp user pta2i<pid>
#   PELICAN=/path/to/pelican bash tests/e2e/t_a2image_agent.sh             # non-root: light rung
#
# Root (full rung, real daemon, instance on the image):
#   build agent; size < 50 MB; git init+commit inside an instance; TLS: git
#   against a local HTTPS server with a test CA (verifies with the CA, refuses
#   without); the host claude/codex bound at /opt/pelican/agents/<kind> via
#   `image extend --with bind:` start (--version); doctor reports the image.
# Light rung (rootless): the light rung has no private rootfs, so it builds
#   the image as the user and runs the copied git through the copied loader
#   (proves the dependency closure is complete) plus doctor.
# TAP output; exit 1 if any check fails.
set -uo pipefail

PELICAN="${PELICAN:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_a2image: no binary at $PELICAN" >&2; exit 2; }

if [[ "${1:-}" == "--rootless" ]]; then
  [[ $(id -u) -eq 0 ]] || { echo "t_a2image: --rootless is run as root" >&2; exit 2; }
  command -v setpriv >/dev/null || { echo "1..0 # skip no setpriv"; exit 0; }
  rl_user="pta2i$$"; rl_user="${rl_user:0:31}"; rl_created=0 rl_work="" rl_cg="" rl_cg_created=0
  rl_cleanup() {
    if [[ $rl_cg_created -eq 1 && -d "$rl_cg" ]]; then
      echo 1 >"$rl_cg/cgroup.kill" 2>/dev/null || true
      for _ in $(seq 50); do [[ -s "$rl_cg/cgroup.procs" ]] || break; sleep 0.1; done
      rmdir "$rl_cg" 2>/dev/null || echo "t_a2image: could not remove $rl_cg" >&2
    fi
    if [[ $rl_created -eq 1 ]]; then
      kill_uid "$rl_user"
      sleep 0.2
      userdel "$rl_user" 2>/dev/null || echo "t_a2image: could not delete user $rl_user" >&2
    fi
    [[ -n "$rl_work" ]] && rm -rf "$rl_work"
  }
  trap rl_cleanup EXIT
  if id -u "$rl_user" >/dev/null 2>&1; then echo "Bail out! user $rl_user exists"; exit 1; fi
  useradd --system --no-create-home --shell /usr/sbin/nologin "$rl_user" || { echo "Bail out! useradd failed"; exit 1; }
  rl_created=1
  rl_work="$(mktemp -d /tmp/pelican-a2image-rl-XXXX)"
  mkdir -p "$rl_work/bin" "$rl_work/home"
  cp "$PELICAN" "$rl_work/bin/pelican"
  cp "${BASH_SOURCE[0]}" "$rl_work/bin/t_a2image_agent.sh"
  chmod 755 "$rl_work" "$rl_work/bin" "$rl_work/bin/pelican" "$rl_work/bin/t_a2image_agent.sh"
  chown "$rl_user:" "$rl_work/home"; chmod 700 "$rl_work/home"
  rl_cg="/sys/fs/cgroup/pelican-test-a2image-rl-$$"
  if [[ -w /sys/fs/cgroup && ! -e "$rl_cg" ]] && mkdir "$rl_cg"; then rl_cg_created=1; fi
  set +e
  # shellcheck disable=SC2016
  bash -c '[[ -n "$1" ]] && echo $$ >"$1/cgroup.procs"; shift; exec "$@"' _ \
    "$([[ $rl_cg_created -eq 1 ]] && echo "$rl_cg")" \
    setpriv --reuid "$rl_user" --regid "$(id -g "$rl_user")" --clear-groups \
    env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$rl_work/home" \
    PELICAN="$rl_work/bin/pelican" bash "$rl_work/bin/t_a2image_agent.sh"
  exit $?
fi

is_root=0; [[ $(id -u) -eq 0 ]] && is_root=1
work="$(mktemp -d /tmp/pelican-a2image-XXXX)"
chmod 755 "$work"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE
mkdir -p "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"
chmod 700 "$PELICAN_RUN_DIR"
cg="" cg_ours=0 srv_cg="" srv_cg_ours=0 daemon_pid="" sb="" sb_created=0
if [[ $is_root -eq 1 ]]; then
  cg="/sys/fs/cgroup/pelican-test-a2image-$$"; [[ -e "$cg" ]] || cg_ours=1
  srv_cg="/sys/fs/cgroup/pelican-test-a2image-srv-$$"
  sb="pta2isb$$"; sb="${sb:0:31}"
  if id -u "$sb" >/dev/null 2>&1; then echo "Bail out! sandbox user $sb exists"; exit 1; fi
  useradd --system --no-create-home --shell /usr/sbin/nologin "$sb" || { echo "Bail out! useradd $sb failed"; exit 1; }
  sb_created=1
fi
logf="$work/daemon-a2image.log"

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
cleanup() {
  if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill -TERM "$daemon_pid" 2>/dev/null
    for _ in $(seq 50); do kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$daemon_pid" 2>/dev/null || true
  fi
  [[ $cg_ours -eq 1 ]] && kill_cgroup_tree "$cg"
  [[ $srv_cg_ours -eq 1 ]] && kill_cgroup_tree "$srv_cg"
  local m
  while IFS= read -r m; do [[ -n "$m" ]] && umount -l "$m" 2>/dev/null; done < <(grep -F " $work" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "$work"
  if [[ $sb_created -eq 1 ]]; then
    kill_uid "$sb"; sleep 0.2
    userdel "$sb" 2>/dev/null || echo "t_a2image: could not delete user $sb" >&2
  fi
}
trap cleanup EXIT

n=0 failed=0
ok()    { n=$((n + 1)); echo "ok $n - $*"; }
notok() { n=$((n + 1)); failed=$((failed + 1)); echo "not ok $n - $*"; }
skip()  { n=$((n + 1)); echo "ok $n - # SKIP $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
P()     { timeout 60 "$PELICAN" "$@"; }
echo "# t_a2image: uid=$(id -u) work=$work"

# Host agent CLIs (root may see them; the rootless temp user usually not).
claude_bin="" codex_bin=""
if c="$(command -v claude 2>/dev/null)"; then claude_bin="$(readlink -f "$c")"; fi
[[ -z "$claude_bin" && -x "$HOME/.local/bin/claude" ]] && claude_bin="$(readlink -f "$HOME/.local/bin/claude")"
if c="$(command -v codex 2>/dev/null)" || { [[ -x "$HOME/.local/bin/codex" ]] && c="$HOME/.local/bin/codex"; }; then
  r="$(readlink -f "$c")"
  if [[ "$(head -c4 "$r" | od -An -c | tr -d ' ')" == *ELF* ]]; then codex_bin="$r"
  else
    pkg="$(dirname "$(dirname "$r")")"
    codex_bin="$(ls "$pkg"/node_modules/@openai/codex-linux-*/vendor/*/bin/codex 2>/dev/null | head -1)"
  fi
fi

# --- 1. build ------------------------------------------------------------------
if out="$(P image build --base agent 2>&1)"; then ok "image build --base agent"; else notok "image build --base agent"; diag "$out"; fi
diag "$out"
L="$PELICAN_DATA_DIR/images/agent/layer"
size=$(du -s --block-size=1 "$L" 2>/dev/null | cut -f1)
if [[ -n "$size" ]] && (( size < 50 * 1000 * 1000 )); then ok "agent layer is $size bytes on disk (< 50 MB)"; else notok "agent layer size ${size:-?} (want < 50 MB)"; fi
[[ "$out" == *"MiB on disk"* ]] && ok "build reports its size" || notok "build reports its size"
missing=""
for f in bin/busybox bin/sh usr/bin/git usr/lib/git-core/git-remote-http etc/ssl/certs/ca-certificates.crt etc/gitconfig etc/passwd etc/group etc/profile; do
  [[ -e "$L/$f" || -L "$L/$f" ]] || missing+=" $f"
done
for d in tmp workspace opt/pelican/agents/claude opt/pelican/agents/codex; do [[ -d "$L/$d" ]] || missing+=" $d/"; done
[[ -z "$missing" ]] && ok "layer has git, https helper, certs, passwd, /tmp, agent mountpoints" || notok "layer is missing:$missing"
[[ -L "$L/usr/lib/git-core/git-remote-https" ]] && ok "git-remote-https links to git-remote-http" || notok "no git-remote-https link"
grep -q '^root:x:0:0:[^:]*:/workspace:/bin/sh$' "$L/etc/passwd" && ok "passwd: instance user root, HOME=/workspace" || notok "passwd root entry"
grep -q 'LANG=C.UTF-8' "$L/etc/profile" && ok "profile sets C.UTF-8" || notok "profile LANG"
if [[ "$(stat -c %a "$L/tmp")" == 1777 ]]; then ok "/tmp is 1777"; else notok "/tmp mode $(stat -c %a "$L/tmp")"; fi
if out="$(P image create agent 2>&1)"; then notok "second build must refuse"; else [[ "$out" == *"already exists"* ]] && ok "second build refuses" || { notok "second build message"; diag "$out"; }; fi
out="$(P image create bogus 2>&1)"; [[ "$out" == *"'minimal', 'host' or 'agent'"* ]] && ok "unknown base names agent" || { notok "unknown base message"; diag "$out"; }

# Closure check without a rootfs: run the copied binaries through the copied
# loader with only the copied libs (works on both rungs).
ld="$L/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"; [[ -e "$ld" ]] || ld="$(ls "$L"/usr/lib/*/ld-linux-*.so.* 2>/dev/null | head -1)"
libdir="$(dirname "$ld")"
if [[ -n "$ld" ]] && v="$("$ld" --library-path "$libdir" "$L/usr/bin/git" --version 2>&1)"; then ok "copied git runs on copied libs only ($v)"; else notok "copied git on copied libs"; diag "$v"; fi
if v="$("$ld" --library-path "$libdir" --list "$L/usr/lib/git-core/git-remote-http" 2>&1)" && ! grep -q "not found" <<<"$v"; then ok "git-remote-http closure complete"; else notok "git-remote-http closure"; diag "$v"; fi
if [[ -n "$claude_bin" && -r "$claude_bin" ]]; then
  if v="$("$ld" --library-path "$libdir" "$claude_bin" --version 2>&1)"; then ok "host claude runs on the image's libs ($v)"; else notok "claude on image libs"; diag "$v"; fi
else skip "claude not installed or not readable here"; fi

# --- doctor ---------------------------------------------------------------------
dout="$(P doctor 2>&1)"
grep -q "agent image: can be built" <<<"$dout" && ok "doctor: agent image can be built" || { notok "doctor agent image line"; diag "$(grep -i agent <<<"$dout")"; }
if [[ -n "$claude_bin" && -r "$claude_bin" ]]; then
  # jf2-agentpath: doctor reports what the DAEMON will run; a claude only
  # this shell finds (e.g. ~/.local/bin as root) is a named warning.
  grep -Eq "✓ claude: [0-9]|! claude: found at .* but the daemon will not find it" <<<"$dout" && ok "doctor: claude line (daemon view)" || { notok "doctor claude line"; diag "$(grep claude <<<"$dout")"; }
else grep -q "claude:" <<<"$dout" && ok "doctor: claude line present" || notok "doctor: claude line"; fi
grep -q "codex:" <<<"$dout" && ok "doctor: codex line present" || notok "doctor: codex line"
djson="$(P doctor --json 2>&1)"
grep -q '"agent":{' <<<"$djson" && ok "doctor --json has agent" || notok "doctor --json agent"

if [[ $is_root -ne 1 ]]; then
  echo "# light rung: no private rootfs, instance checks need root (full rung)"
  echo "1..$n"; [[ $failed -eq 0 ]]; exit $?
fi

# --- 2. full rung: instances on the image -----------------------------------------
withs=()
[[ -n "$claude_bin" ]] && withs+=(--with "bind:$(dirname "$claude_bin"):/opt/pelican/agents/claude")
[[ -n "$codex_bin" ]] && withs+=(--with "bind:$(dirname "$(dirname "$codex_bin")"):/opt/pelican/agents/codex")
img=agent
if [[ ${#withs[@]} -gt 0 ]]; then
  if out="$(P image extend agent "${withs[@]}" --name agent-clis 2>&1)"; then ok "extend agent with bind: claude/codex"; img=agent-clis
  else notok "extend agent with bind:"; diag "$out"; fi
  out="$(P image extend agent --with bind:/proc:/proc 2>&1)"; [[ "$out" == *reserved* ]] && ok "bind: onto /proc refused" || { notok "bind: /proc not refused"; diag "$out"; }
  badfail=0
  for bad in / /root /etc /var/lib "$PELICAN_DATA_DIR" "$PELICAN_CONFIG_DIR" /run /dev; do
    out="$(P image extend agent --with "bind:$bad:/opt/x" --name agent-bad 2>&1)"
    [[ $? -ne 0 && "$out" == *"refusing source"* ]] || { notok "bind source $bad not refused"; diag "$out"; badfail=1; }
  done
  [[ $badfail -eq 0 ]] && ok "bind sources /, /root, /etc, /var/lib, pelican dirs, /run, /dev refused"
  sockd="$work/sockdir"; mkdir -p "$sockd/sub"
  python3 -I -c 'import socket,sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$sockd/sub/s.sock"
  out="$(P image extend agent --with "bind:$sockd:/opt/x" --name agent-sock 2>&1)"
  [[ "$out" == *socket* ]] && ok "bind source containing a unix socket refused" || { notok "socket source not refused"; diag "$out"; }
fi

# network = "allow": own netns, egress only through the daemon's CONNECT
# proxy (HTTPS_PROXY). The local TLS test server is on host loopback, which
# the proxy refuses unless egress_allow names it.
printf '[security]\nsandbox_user = "%s"\nnetwork = "allow"\negress_allow = ["127.0.0.1"]\n' "$sb" >"$PELICAN_CONFIG_DIR/pelican.toml"
(umask 0027; exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >"$logf" 2>&1 </dev/null &
daemon_pid=$!
up=0
for _ in $(seq 100); do P status >/dev/null 2>&1 && { up=1; break; }; kill -0 "$daemon_pid" 2>/dev/null || break; sleep 0.1; done
[[ $up -eq 1 ]] && ok "daemon up" || { notok "daemon up"; diag "$(tail -n 20 "$logf")"; echo "1..$n"; exit 1; }

mark="a2imark-$$"
if out="$(P spawn ag --image "$img" -- /bin/sh -c "while :; do sleep 1; done; : $mark" 2>&1)"; then ok "spawn on $img"; else notok "spawn on $img"; diag "$out"; diag "$(tail -n 20 "$logf")"; fi
X() { P exec ag -- /bin/sh -c "$1" 2>&1; }

out="$(X 'cd /workspace && git init -q r && cd r && echo hi > f && git add f && git commit -qm first && git log --format="%an <%ae> %s"')"
[[ "$out" == *"Pelican Agent <agent@pelican.invalid> first"* ]] && ok "git init + commit inside the instance" || { notok "git commit in instance"; diag "$out"; }
out="$(X 'id -u; echo $HOME; . /etc/profile; echo $LANG; printf "\303\251" | wc -c')"
diag "$out"
[[ "$out" == *C.UTF-8* ]] && ok "profile gives C.UTF-8" || notok "profile LANG in instance"
out="$(X 'ls /opt/pelican/agents/; test -d /tmp && touch /tmp/x && echo tmp-ok')"
[[ "$out" == *claude*codex*tmp-ok* ]] && ok "/opt/pelican/agents/{claude,codex} and writable /tmp" || { notok "mountpoints/tmp"; diag "$out"; }

# Agent CLIs bound at /opt/pelican/agents/<kind> through the image's binds,
# mounted read-only by the full rung (isolation Rootfs.binds).
out="$(X 'grep " /opt/pelican/agents/" /proc/self/mountinfo')"
if [[ $img == agent-clis ]]; then
  want=claude; [[ -z "$claude_bin" ]] && want=codex
  if grep -Eq " /opt/pelican/agents/$want ro,nosuid,nodev[, ]" <<<"$out"; then ok "binds mounted read-only, nosuid, nodev"; else notok "bind mount flags"; diag "$out"; fi
fi
if [[ -n "$claude_bin" && $img == agent-clis ]]; then
  out="$(X "/opt/pelican/agents/claude/$(basename "$claude_bin") --version")"
  [[ "$out" == *"Claude Code"* ]] && ok "bound claude starts in the instance: $out" || { notok "bound claude --version in the instance"; diag "$out"; }
  out="$(X "touch /opt/pelican/agents/claude/x 2>&1 || echo refused")"
  [[ "$out" == *refused* ]] && ok "bound claude dir is read-only" || { notok "bound dir writable"; diag "$out"; }
else skip "no host claude"; fi
if [[ -n "$codex_bin" && $img == agent-clis ]]; then
  out="$(X "/opt/pelican/agents/codex/bin/codex --version")"
  [[ "$out" == codex-cli* ]] && ok "bound codex starts in the instance: $out" || { notok "bound codex --version in the instance"; diag "$out"; }
else skip "no host codex"; fi

# A bind whose source is gone must refuse the launch, never start without it.
mkdir -p "$work/tooldir"; echo t >"$work/tooldir/t"
if out="$(P image extend agent --with "bind:$work/tooldir:/opt/tool" --name agent-gone 2>&1)"; then
  rm -rf "$work/tooldir"
  if out="$(P spawn gone --image agent-gone -- /bin/sh -c "sleep 30; : $mark" 2>&1)"; then
    notok "spawn with a missing bind source must fail"; diag "$out"; P destroy gone >/dev/null 2>&1
  else ok "spawn refused: bind source missing ($(head -c 160 <<<"$out"))"; fi
else notok "extend with a temp bind"; diag "$out"; fi

# TLS: local HTTPS server with a test-only CA. git must verify it with that CA
# (handshake passes, then HTTP 404) and refuse it with the image's default
# bundle (the CA is not in it), which also proves the bundle loads.
if command -v openssl >/dev/null && command -v python3 >/dev/null; then
  t="$work/tls"; mkdir -p "$t"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=pelican-a2image-test-ca -keyout "$t/ca.key" -out "$t/ca.pem" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -keyout "$t/srv.key" -out "$t/srv.csr" >/dev/null 2>&1
  printf 'subjectAltName=IP:127.0.0.1\n' >"$t/ext"
  openssl x509 -req -in "$t/srv.csr" -CA "$t/ca.pem" -CAkey "$t/ca.key" -CAcreateserial -days 1 -extfile "$t/ext" -out "$t/srv.pem" >/dev/null 2>&1
  port=$((20000 + RANDOM % 20000))
  mkdir "$srv_cg" && srv_cg_ours=1
  # shellcheck disable=SC2016
  bash -c 'echo $$ >"$1/cgroup.procs"; exec python3 -c "
import http.server, ssl, sys
s = http.server.HTTPServer((\"127.0.0.1\", int(sys.argv[1])), http.server.BaseHTTPRequestHandler)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[2], sys.argv[3])
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()" "$2" "$3" "$4"' _ "$srv_cg" "$port" "$t/srv.pem" "$t/srv.key" >/dev/null 2>&1 &
  disown $! 2>/dev/null || true
  for _ in $(seq 50); do (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null && break; sleep 0.1; done
  P write ag ca.pem <"$t/ca.pem" >/dev/null 2>&1
  # NO_PROXY covers 127.0.0.1: drop it so git goes through HTTPS_PROXY.
  pre='unset NO_PROXY no_proxy; echo "proxy=$HTTPS_PROXY" >&2;'
  with_ca="$(X "$pre git -c http.sslVerify=true -c http.sslCAInfo=/workspace/ca.pem ls-remote https://127.0.0.1:$port/r.git")"
  no_ca="$(X "$pre git -c http.sslVerify=true ls-remote https://127.0.0.1:$port/r.git")"
  grep -q '^proxy=http://127.0.0.1:' <<<"$with_ca" && ok "git sees HTTPS_PROXY (egress proxy)" || { notok "no HTTPS_PROXY in the instance"; diag "$with_ca"; }
  # The bare test server answers 501: an HTTP status means TLS succeeded.
  if ! grep -qiE 'certificate|ssl|tls' <<<"$with_ca" && grep -qiE 'returned error: [0-9]{3}|not found|repository' <<<"$with_ca"; then ok "TLS verifies with the test CA (got HTTP after handshake)"; else notok "TLS with test CA"; diag "$with_ca"; fi
  if grep -qiE 'certificate|verif' <<<"$no_ca" && ! grep -qi 'error setting certificate' <<<"$no_ca"; then ok "default bundle loads and rejects the unknown CA"; else notok "default bundle"; diag "$no_ca"; fi
  kill_cgroup_tree "$srv_cg"; srv_cg_ours=0
else skip "no openssl/python3 for the TLS check"; fi

P destroy ag >/dev/null 2>&1 && ok "destroy" || notok "destroy"
mark_running "$mark" && notok "instance processes left" || ok "no instance processes left"
echo "1..$n"
[[ $failed -eq 0 ]]
