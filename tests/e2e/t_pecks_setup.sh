#!/usr/bin/env bash
# pecks-setup: the three `pelican setup` findings from the review, end to end.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_setup.sh      # as root
#
# Finding 4: an existing claude.key that is a symlink is refused and the file
# it points at keeps its bytes, mode and inode.
# Finding 5: the config lock comes first, the whole new config is checked
# before anything is written, and every "nothing changed" really changed
# nothing (bytes, modes and inodes compared). Two setups at once leave one
# key and one config that agree.
# Finding 11: the prompt is on screen before it waits, and Ctrl-C, Ctrl-Z,
# Ctrl-\ and a hangup all leave the terminal with echo on. Driven through a
# real pty in python3, with a job-control session so Ctrl-Z reaches the child.
#
# Creates only mktemp dirs under /tmp/pelican-peckssetup-<pid> and removes
# exactly those, killing only the PIDs it started. Fake keys only.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x $PELICAN ]] || { echo "t_pecks_setup: no binary at $PELICAN" >&2; exit 2; }
PELICAN="$(readlink -f "$PELICAN")"
command -v python3 >/dev/null || { echo "t_pecks_setup: needs python3" >&2; exit 2; }
uid="$(id -u)"

# The only keys in this script. One line each, never a real one.
KEY1="sk-ant-peckssetup-$$-$RANDOM-one"
KEY2="sk-ant-peckssetup-$$-$RANDOM-two"

work="$(mktemp -d "/tmp/pelican-peckssetup-$$-XXXX")" || exit 2
chmod 700 "$work"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CONFIG_DIR PELICAN_DATA_DIR PELICAN_RUN_DIR
unset SUDO_USER SUDO_UID DOAS_USER PKEXEC_UID
export HOME="$work/home"
mkdir -p "$HOME"; chmod 700 "$HOME"
log="$work/out.log"; : >"$log"

n=0 failed=0
ok()     { n=$((n+1)); echo "ok $n - $*"; }
notok()  { n=$((n+1)); failed=$((failed+1)); echo "not ok $n - $*"; }
notrun() { n=$((n+1)); echo "ok $n - # NOT RUN $*"; }
diag()   { sed 's/^/# /' <<<"$*"; }
sha()    { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
mode()   { stat -c '%a' "$1" 2>/dev/null; }
ino()    { stat -c '%i' "$1" 2>/dev/null; }
links()  { stat -c '%h' "$1" 2>/dev/null; }
# sha of the key as setup writes it: one line, one trailing newline.
ksha()   { printf '%s\n' "$1" | sha256sum | cut -d' ' -f1; }

# A config directory setup will accept: ours, 0700.
newdir() { local d="$work/$1"; mkdir -m 700 "$d"; printf '%s' "$d"; }

printf '%s\n' "$KEY1" >"$work/k1"; printf '%s\n' "$KEY2" >"$work/k2"
chmod 600 "$work/k1" "$work/k2"

# `pelican setup` probes the host first; where it cannot run a peck every
# check below is a NOT RUN, never a pass.
d0="$(newdir probe)"
if ! "$PELICAN" setup --key-file "$work/k1" --config "$d0/pelican.toml" >"$log" 2>&1; then
  if grep -q "cannot run a peck" "$log"; then
    diag "$(cat "$log")"
    notrun "pelican setup: this host cannot run a peck; the setup checks were not exercised"
    echo "1..$n"
    echo "# failed $failed"
    rm -rf "$work"
    exit 0
  fi
fi

# ---------------------------------------------------------------- finding 5
d1="$(newdir basic)"; cfg1="$d1/pelican.toml"
if "$PELICAN" setup --key-file "$work/k1" --config "$cfg1" >"$log" 2>&1; then
  ok "setup installs a key with --key-file"
else
  notok "setup installs a key with --key-file"; diag "$(cat "$log")"
fi
[[ -f $d1/claude.key ]] && ok "setup wrote claude.key beside the config" || notok "setup wrote claude.key beside the config"
[[ "$(mode "$d1/claude.key")" == "600" ]] && ok "claude.key is 0600" || notok "claude.key is 0600 (got $(mode "$d1/claude.key"))"
[[ "$(sha "$d1/claude.key")" == "$(ksha "$KEY1")" ]] && ok "claude.key holds exactly the key and one newline" || notok "claude.key holds exactly the key and one newline"
grep -qF "creds.claude_api_key_file = \"$d1/claude.key\"" "$cfg1" \
  && ok "the config points at that key file" || notok "the config points at that key file"
if grep -qF "$KEY1" "$log" "$cfg1"; then notok "the key never appears in output or the config"; else ok "the key never appears in output or the config"; fi
# Nothing else in the work dir may hold the key either (no temp leftovers);
# the key file itself and the file the key was read from are the exceptions.
if grep -rlF "$KEY1" "$work" 2>/dev/null | grep -qv -e "/claude\.key$" -e "^$work/k1$"; then
  notok "no file other than the key file holds the key"
  diag "$(grep -rlF "$KEY1" "$work" 2>/dev/null | grep -v -e "/claude\.key$" -e "^$work/k1$")"
else
  ok "no file other than the key file holds the key"
fi

# A second run with the same key and the same config changes nothing at all.
before="$(sha "$d1/claude.key") $(mode "$d1/claude.key") $(ino "$d1/claude.key") $(sha "$cfg1") $(ino "$cfg1")"
if "$PELICAN" setup --key-file "$work/k1" --config "$cfg1" >"$log" 2>&1; then
  after="$(sha "$d1/claude.key") $(mode "$d1/claude.key") $(ino "$d1/claude.key") $(sha "$cfg1") $(ino "$cfg1")"
  [[ $before == "$after" ]] && ok "a repeat setup leaves bytes, modes and inodes alone" \
    || notok "a repeat setup leaves bytes, modes and inodes alone (before: $before, after: $after)"
else
  notok "a repeat setup with the same key succeeds"; diag "$(cat "$log")"
fi

# ---------------------------------------------------------------- finding 4
d4="$(newdir symlink)"; cfg4="$d4/pelican.toml"
other="$(newdir private)"; target="$other/other-private-file"
printf 'keep me\n' >"$target"; chmod 600 "$target"
t_before="$(sha "$target") $(mode "$target") $(ino "$target")"
ln -s "$target" "$d4/claude.key"
if "$PELICAN" setup --key-file "$work/k2" --config "$cfg4" >"$log" 2>&1; then
  notok "finding 4: a claude.key symlink is refused"
  diag "$(cat "$log")"
else
  ok "finding 4: a claude.key symlink is refused"
  grep -q "symlink" "$log" && ok "finding 4: the refusal names the symlink" || { notok "finding 4: the refusal names the symlink"; diag "$(cat "$log")"; }
fi
t_after="$(sha "$target") $(mode "$target") $(ino "$target")"
[[ $t_before == "$t_after" ]] && ok "finding 4: the file the symlink points at is untouched (bytes, mode, inode)" \
  || notok "finding 4: the file the symlink points at is untouched (before: $t_before, after: $t_after)"
[[ -L $d4/claude.key ]] && ok "finding 4: the symlink is still a symlink" || notok "finding 4: the symlink is still a symlink"
grep -qF "$KEY2" "$target" && notok "finding 4: the key is not in the linked file" || ok "finding 4: the key is not in the linked file"

# ---------------------------------------------------------------- finding 5
# An OAuth conflict must not replace a working key.
d5="$(newdir oauth)"; cfg5="$d5/pelican.toml"
"$PELICAN" setup --key-file "$work/k1" --config "$cfg5" >"$log" 2>&1
cat >"$cfg5" <<EOF
[agents]
creds.claude_api_key_file = "$d5/claude.key"
creds.claude_oauth_token_file = "/nonexistent/oauth.json"
EOF
chmod 600 "$cfg5"
k_before="$(sha "$d5/claude.key") $(mode "$d5/claude.key") $(ino "$d5/claude.key")"
c_before="$(sha "$cfg5") $(ino "$cfg5")"
if "$PELICAN" setup --key-file "$work/k2" --config "$cfg5" >"$log" 2>&1; then
  notok "finding 5: an OAuth conflict is refused"; diag "$(cat "$log")"
else
  ok "finding 5: an OAuth conflict is refused"
  grep -q "nothing changed" "$log" && ok "finding 5: the OAuth refusal says nothing changed" || { notok "finding 5: the OAuth refusal says nothing changed"; diag "$(cat "$log")"; }
fi
[[ "$(sha "$d5/claude.key") $(mode "$d5/claude.key") $(ino "$d5/claude.key")" == "$k_before" ]] \
  && ok "finding 5: the OAuth conflict left the working key untouched (bytes, mode, inode)" \
  || notok "finding 5: the OAuth conflict left the working key untouched"
[[ "$(sha "$cfg5") $(ino "$cfg5")" == "$c_before" ]] && ok "finding 5: the OAuth conflict left the config untouched" || notok "finding 5: the OAuth conflict left the config untouched"

# Invalid TOML must not replace a working key either.
d5b="$(newdir badtoml)"; cfg5b="$d5b/pelican.toml"
"$PELICAN" setup --key-file "$work/k1" --config "$cfg5b" >"$log" 2>&1
printf '[agents\nbroken = \n' >"$cfg5b"
k_before="$(sha "$d5b/claude.key") $(mode "$d5b/claude.key") $(ino "$d5b/claude.key")"
c_before="$(sha "$cfg5b") $(ino "$cfg5b")"
if "$PELICAN" setup --key-file "$work/k2" --config "$cfg5b" >"$log" 2>&1; then
  notok "finding 5: an invalid config is refused"; diag "$(cat "$log")"
else
  ok "finding 5: an invalid config is refused"
  grep -q "nothing changed" "$log" && ok "finding 5: the invalid-config refusal says nothing changed" || { notok "finding 5: the invalid-config refusal says nothing changed"; diag "$(cat "$log")"; }
fi
[[ "$(sha "$d5b/claude.key") $(mode "$d5b/claude.key") $(ino "$d5b/claude.key")" == "$k_before" ]] \
  && ok "finding 5: the invalid config left the working key untouched (bytes, mode, inode)" \
  || notok "finding 5: the invalid config left the working key untouched"
[[ "$(sha "$cfg5b") $(ino "$cfg5b")" == "$c_before" ]] && ok "finding 5: the invalid config left the config untouched" || notok "finding 5: the invalid config left the config untouched"

# Two setups at once: one key and one config, and they agree.
d5c="$(newdir race)"; cfg5c="$d5c/pelican.toml"
"$PELICAN" setup --key-file "$work/k1" --config "$cfg5c" >"$work/race1.log" 2>&1 &
p1=$!
"$PELICAN" setup --key-file "$work/k2" --config "$cfg5c" >"$work/race2.log" 2>&1 &
p2=$!
wait "$p1"; r1=$?
wait "$p2"; r2=$?
[[ $r1 -eq 0 || $r2 -eq 0 ]] && ok "finding 5: at least one of two concurrent setups succeeded" || { notok "finding 5: two concurrent setups both failed"; diag "$(cat "$work/race1.log" "$work/race2.log")"; }
final="$(sha "$d5c/claude.key")"
if [[ $final == "$(ksha "$KEY1")" || $final == "$(ksha "$KEY2")" ]]; then
  ok "finding 5: the key left by two concurrent setups is exactly one of the two"
else
  notok "finding 5: the key left by two concurrent setups is exactly one of the two"
fi
[[ "$(mode "$d5c/claude.key")" == "600" && "$(links "$d5c/claude.key")" == "1" ]] \
  && ok "finding 5: that key is a single 0600 file" || notok "finding 5: that key is a single 0600 file (mode $(mode "$d5c/claude.key"), links $(links "$d5c/claude.key"))"
grep -qF "creds.claude_api_key_file = \"$d5c/claude.key\"" "$cfg5c" \
  && ok "finding 5: the surviving config points at the surviving key" || notok "finding 5: the surviving config points at the surviving key"
leftover="$(find "$d5c" -name '*.tmp.*' -print -quit)"
[[ -z $leftover ]] && ok "finding 5: no temporary file is left behind" || notok "finding 5: no temporary file is left behind ($leftover)"

# --------------------------------------------------------------- finding 11
# A real pty, with a job-control session so Ctrl-Z reaches the child, and the
# terminal flags read back after each signal.
python3 - "$PELICAN" "$work" "$KEY1" <<'PY' >"$work/pty.log" 2>&1
import os, sys, pty, fcntl, termios, signal, select, time

pelican, work, key = sys.argv[1], sys.argv[2], sys.argv[3]
fails = 0

def report(good, name, detail=""):
    global fails
    if good:
        print("PASS " + name)
    else:
        fails += 1
        print("FAIL " + name + (" :: " + " ".join(detail.split())[:300] if detail else ""))

def spawn(tag, env):
    """pelican setup on a pty, in its own session but a non-orphaned pgrp."""
    master, slave = pty.openpty()
    r, w = os.pipe()
    shim = os.fork()
    if shim == 0:
        os.close(master); os.close(r)
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        kid = os.fork()
        if kid == 0:
            os.setpgid(0, 0)
            for fd in (0, 1, 2):
                os.dup2(slave, fd)
            if slave > 2:
                os.close(slave)
            os.close(w)
            os.execvpe(pelican, [pelican, "setup", "--config", tag + "/pelican.toml"], env)
            os._exit(127)
        os.setpgid(kid, kid)
        os.write(w, str(kid).encode()); os.close(w)
        try:
            os.tcsetpgrp(slave, kid)
        except OSError:
            pass
        os.close(slave)
        _, st = os.waitpid(kid, 0)
        os._exit(os.WEXITSTATUS(st) if os.WIFEXITED(st) else 200 + os.WTERMSIG(st))
    os.close(slave); os.close(w)
    kid = int(os.read(r, 32) or b"0"); os.close(r)
    return master, kid, shim

def drain(master, shim, seconds):
    out = b""
    end = time.time() + seconds
    status = None
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.05)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                chunk = b""
            if chunk:
                out += chunk
            elif status is not None:
                break
        pid, st = os.waitpid(shim, os.WNOHANG)
        if pid == shim:
            status = st
            # Read whatever is still buffered, then stop.
            while True:
                r, _, _ = select.select([master], [], [], 0.05)
                if not r:
                    break
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
            break
    return out, status

def exitcode(status):
    if status is None:
        return None
    return os.WEXITSTATUS(status) if os.WIFEXITED(status) else 200 + os.WTERMSIG(status)

def echo_on(master):
    return bool(termios.tcgetattr(master)[3] & termios.ECHO)

env = dict(os.environ)
env.pop("PELICAN_CONFIG_DIR", None)
env.pop("PELICAN_CONFIG", None)

cases = [
    ("Ctrl-C", 0x03, None),
    ("Ctrl-Z", 0x1a, None),
    ("Ctrl-\\\\", 0x1c, None),
    ("hangup", None, signal.SIGHUP),
]
first = True
for tag, byte, sig in cases:
    d = os.path.join(work, "pty-" + tag.replace("\\", "").replace("-", "").lower())
    os.makedirs(d, mode=0o700, exist_ok=True)
    master, kid, shim = spawn(d, env)
    out, _ = drain(master, shim, 5 if first else 0.7)
    if first:
        report(b"paste the Claude API key" in out, "finding 11: the prompt is visible before it waits", out.decode("utf-8", "replace"))
        try:
            with open("/proc/%d/cmdline" % kid, "rb") as f:
                cmd = f.read().replace(b"\0", b" ")
            with open("/proc/%d/environ" % kid, "rb") as f:
                environ = f.read()
            report(key.encode() not in cmd and key.encode() not in environ,
                   "finding 11: the key is not in the prompt process's argv or environment")
        except OSError as e:
            report(False, "finding 11: the key is not in the prompt process's argv or environment", str(e))
        first = False
    if byte is not None:
        os.write(master, bytes([byte]))
    else:
        os.kill(kid, sig)
    out2, status = drain(master, shim, 10)
    out += out2
    code = exitcode(status)
    report(code is not None and code != 0,
           "finding 11: %s ends the prompt without a key" % tag,
           "exit=%r out=%r" % (code, out))
    report(echo_on(master),
           "finding 11: %s leaves terminal echo on" % tag,
           "lflag=%#x" % termios.tcgetattr(master)[3])
    report(not os.path.exists(os.path.join(d, "claude.key")),
           "finding 11: %s wrote no key" % tag)
    report(key.encode() not in out,
           "finding 11: %s printed no key" % tag)
    if status is None:
        try:
            os.kill(kid, signal.SIGKILL)
        except OSError:
            pass
    os.close(master)

print("FAILS %d" % fails)
sys.exit(1 if fails else 0)
PY
pty_rc=$?
while IFS= read -r line; do
  case $line in
    PASS\ *) ok "${line#PASS }" ;;
    FAIL\ *) notok "${line#FAIL }" ;;
    FAILS\ *) ;;
    *) [[ -n $line ]] && diag "$line" ;;
  esac
done <"$work/pty.log"
[[ $pty_rc -eq 0 ]] || notok "finding 11: the pty driver exited $pty_rc"

echo "1..$n"
echo "# failed $failed"
[[ -d $work ]] && rm -rf "$work"
[[ $failed -eq 0 ]]
