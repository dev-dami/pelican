#!/usr/bin/env bash
# pecks-edges: what a first user trips on, on a real daemon with the real
# claude against the local mock model.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_pecks_edges.sh      # as root
#
# setup finds a claude that is not on the service's PATH, status and config
# set are quiet, run says how to leave, a later run says the peck's copy is
# old, apply works twice and its second work merges on top of the first, allow
# and rm answer, errors use public names, ssh's "Shared connection ... closed."
# never reaches the user, apply never moves a branch the user or a worktree is
# using and never drops a commit Claude made in the peck, no escape sequence
# reaches the terminal, and a user with a hardware key sees the question their
# key asks, once per run, because the first connect keeps ssh's stderr on the
# terminal.
#
# Creates: a mktemp dir under /tmp, cgroup
# /sys/fs/cgroup/pelican-test-pecksedges-<pid> and a throwaway sshd. Removes
# exactly those and kills only PIDs it recorded. A fake key only.
set -uo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
skip() { echo "SKIP: pecks-edges: $*"; exit 0; }
[[ -x $PELICAN ]] || { echo "t_pecks_edges: no binary at $PELICAN" >&2; exit 2; }
PELICAN="$(readlink -f "$PELICAN")"
[[ $(id -u) -eq 0 ]] || skip "the full rung needs root"
for c in node git curl timeout claude python3 sshd ssh-keygen ssh; do command -v "$c" >/dev/null || skip "needs $c"; done
CL="$(readlink -f "$(command -v claude)")"
sys_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

work="$(mktemp -d /tmp/pelican-pecksedges-XXXXXX)"; chmod 755 "$work"
unset PELICAN_SOCKET PELICAN_CONFIG PELICAN_CGROUP_BASE SUDO_USER SUDO_UID XDG_CONFIG_HOME XDG_STATE_HOME
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL CLAUDE_CODE_OAUTH_TOKEN CLAUDE_CONFIG_DIR
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE SSH_AUTH_SOCK
export GIT_CONFIG_NOSYSTEM=1 HOME="$work/home"
export PELICAN_CONFIG_DIR="$work/etc" PELICAN_DATA_DIR="$work/data" PELICAN_RUN_DIR="$work/run"
mkdir -p "$HOME/.local/bin" "$PELICAN_CONFIG_DIR" "$PELICAN_DATA_DIR" "$PELICAN_RUN_DIR"; chmod 700 "$HOME" "$PELICAN_RUN_DIR"
# Where Claude's installer puts it: not on the service's PATH.
ln -s "$CL" "$HOME/.local/bin/claude"
logf="$work/daemon.log"; cg="/sys/fs/cgroup/pelican-test-pecksedges-$$"; cg_ours=0
[[ -e $cg ]] || cg_ours=1
daemon_pid="" mock_pid="" sshd_pid=""

stop() { # pid
  [[ -n $1 ]] && kill -0 "$1" 2>/dev/null || return 0
  kill -TERM "$1" 2>/dev/null
  for _ in $(seq 100); do kill -0 "$1" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$1" 2>/dev/null
  wait "$1" 2>/dev/null
}
cleanup() {
  local d m s
  for s in "$work"/ctl/*; do
    [[ -S $s ]] && ssh -F /dev/null -o ControlPath="$s" -O exit x >/dev/null 2>&1
  done
  stop "$sshd_pid"; stop "$daemon_pid"; stop "$mock_pid"
  if [[ $cg_ours -eq 1 && -d $cg ]]; then
    while IFS= read -r d; do echo 1 >"$d/cgroup.kill" 2>/dev/null; done < <(find "$cg" -depth -type d)
    sleep 0.3
    while IFS= read -r d; do rmdir "$d" 2>/dev/null; done < <(find "$cg" -depth -type d)
  fi
  while IFS= read -r m; do [[ -n $m ]] && umount -l "$m" 2>/dev/null; done \
    < <(grep -F " $work/" /proc/self/mountinfo | awk '{print $5}' | sort -r)
  rm -rf "${work:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

n=0 failed=0
ok()    { n=$((n+1)); echo "ok $n - $*"; }
notok() { n=$((n+1)); failed=$((failed+1)); echo "not ok $n - $*"; }
diag()  { sed 's/^/# /' <<<"$*"; }
check() { local what=$1; shift; if "$@"; then ok "$what"; else notok "$what"; diag "$out"; fi; }
has()   { [[ $out == *"$1"* ]]; }
hasno() { [[ $out != *"$1"* ]]; }
# An escape sequence from a peck or from ssh must never reach the terminal.
has_no_esc() { local s=$1; [[ $s != *$'\033'* ]]; }
P()     { timeout 120 "$PELICAN" "$@"; }
# The client script where the server's own user sits.
C()     { PELICAN_BIN="$PELICAN" timeout 120 sh "$repo/src/client/pecks.sh" "$@"; }

# Runs a command on a terminal, leaves Claude's screen with Ctrl-] once it has
# been quiet for 3 s, and writes everything the terminal got to $1.
cat >"$work/on_terminal.py" <<'EOF'
import fcntl, os, pty, select, signal, struct, sys, termios, time
out, argv = sys.argv[1], sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(argv[0], argv)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
buf, sent, last, end = b"", False, time.time(), time.time() + 90
while time.time() < end:
    if select.select([fd], [], [], 0.2)[0]:
        try:
            got = os.read(fd, 65536)
        except OSError:
            break
        if not got:
            break
        buf, last = buf + got, time.time()
    elif not sent and len(buf) > 600 and time.time() - last > 3:
        os.write(fd, b"\x1d")
        sent = True
else:
    os.kill(pid, signal.SIGKILL)
open(out, "wb").write(buf)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
EOF

PORT=$((20000 + ($$ * 7919) % 20000))
REQLOG="$work/requests.jsonl" PORT="$PORT" node "$repo/tests/e2e/a2_agent_mock.js" >"$work/mock.log" 2>&1 </dev/null &
mock_pid=$!

# ---------------------------------------------------------------- setup, daemon
cat >"$PELICAN_CONFIG_DIR/pelican.toml" <<EOF
[security]
network = "deny"
uid_range = "$((1700000000 + ($$ % 100000) * 64)):64"

[agents]
claude_base_url = "http://127.0.0.1:$PORT"

[agents.gateway]
allow_http_loopback = true
EOF
printf 'sk-ant-fake-pecksedges-%s\n' "$$" >"$work/key.in"; chmod 600 "$work/key.in"

out="$(PATH=$sys_path P setup --key-file "$work/key.in" 2>&1)"; rc=$?
check "1: setup exits 0" test $rc -eq 0
out="$(P config get agents.claude 2>&1)"
check "1: setup points the daemon at the installer's claude" has "$HOME/.local/bin/claude"
has "$HOME/.local/bin/claude" || P config set agents.claude "$CL" >/dev/null 2>&1

(umask 022; PATH=$sys_path exec "$PELICAN" daemon --foreground --cgroup-root "$cg") >>"$logf" 2>&1 </dev/null &
daemon_pid=$!
for _ in $(seq 200); do P status >/dev/null 2>&1 && break; sleep 0.1; done
out="$(P status 2>&1)"
has "rung:" || { notok "daemon starts"; diag "$(tail -20 "$logf")"; echo "1..$n"; exit 1; }
[[ "$(sed -n 's/^rung: *//p' <<<"$out" | head -1)" == full* ]] || skip "this host is not full rung"
check "8: status on a new server asks for no image" hasno "image create"
out="$(P config set agents.claude "$HOME/.local/bin/claude" 2>&1)"; rc=$?
check "8: config set agents.claude succeeds" test $rc -eq 0
check "8: config set agents.claude warns of nothing" hasno deprecated
out="$(P --help 2>&1)"
check "8: --help lists login" grep -q '^  login ' <<<"$out"

# ---------------------------------------------------------------- first run
mkdir -p "$work/repo"; cd "$work/repo" || exit 1
git init -q -b main . && git config user.email t@example.invalid && git config user.name t
printf 'hello\n' >notes.txt; git add notes.txt; git commit -qm one

out="$(C allow pypi.org 2>&1)"; rc=$?
check "6: allow before run fails" test $rc -eq 1
check "6: ...says to run first" has 'pelican run'
check "6: ...with no internal name or code" eval 'hasno peck- && hasno not_found && hasno instance'

python3 "$work/on_terminal.py" "$work/run.raw" env PELICAN_BIN="$PELICAN" TERM=xterm-256color sh "$repo/src/client/pecks.sh" run; rc=$?
out="$(tr -d '\r' <"$work/run.raw" | LC_ALL=C tr -d '\000-\010\013-\037')"
check "1: run opens Claude and detaches" eval '[[ $rc -eq 0 ]] && has "Detached from Claude."'
check "4: Ctrl-] is named before the screen opens" has 'Ctrl-]'
tail_text="${out##*Detached from Claude.}"
out="$tail_text"
check "4: after detaching it says how to come back" has 'pelican run'
inst="$(P peck list --json | sed -n 's/.*"id":"\([^"]*\)".*/peck-\1/p' | head -1)"
id="${inst#peck-}"
peck() { P exec "$inst" -- sh -c "$1"; }
out="$(peck 'ls -A /root /root/.local 2>&1')"
check "1: /root stays hidden from the peck" eval 'hasno share && hasno claude && hasno .local/'

# ---------------------------------------------------------------- allow
out="$(C allow 2>&1)"; rc=$?
check "5: allow with no site on a new peck exits 0" test $rc -eq 0
check "5: ...says it reaches none" has 'no site'
out="$(C allow PyPI.org. 2>&1)"; rc=$?
check "5: allow says what happened" eval '[[ $rc -eq 0 ]] && has pypi.org && has "$id"'
C allow example.com >/dev/null 2>&1
out="$(C allow 2>&1)"
check "5: allow with no site lists them" eval 'has pypi.org && has example.com'
out="$(C allow https://pypi.org/x 2>&1)"; rc=$?
check "6: a bad site is refused" test $rc -eq 1
check "6: ...in plain words" eval 'has pypi.org && hasno bad_params && hasno peck- && hasno "peck allow"'

# ---------------------------------------------------------------- an older copy
dry_run() { C run </dev/null 2>&1; }
out="$(dry_run)"
check "2: nothing changed, nothing said" hasno 'older copy'
printf 'mine\n' >>notes.txt
out="$(dry_run)"
check "2: a changed tracked file is reported" has 'older copy'
check "2: ...on one line, with how to get a fresh one" eval '[[ $(grep -c "older copy" <<<"$out") -eq 1 ]] && has "pelican rm"'
git checkout -q notes.txt; printf 'new\n' >new.txt
out="$(dry_run)"
check "2: a new untracked file is reported" has 'older copy'
rm new.txt
out="$(dry_run)"
check "2: back to what was sent, nothing said" hasno 'older copy'

# ---------------------------------------------------------------- apply twice
branch="pelican/$id"
peck 'echo first >>/workspace/notes.txt'
out="$(C apply 2>&1)"; rc=$?
check "3: first apply" test $rc -eq 0
git merge -q "$branch" >/dev/null 2>&1
out="$(dry_run)"
check "2: after the user merged the peck's work, nothing is said" hasno 'older copy'
# The peck moves on; a diff fetches it; the laptop still holds what was applied.
peck 'echo second >>/workspace/notes.txt'
C diff >/dev/null 2>&1
out="$(dry_run)"
check "2: after apply, merge and a newer diff, nothing is said" hasno 'older copy'
out="$(C apply 2>&1)"; rc=$?
check "3: a second apply with new work succeeds" test $rc -eq 0
out="$(git show "$branch:notes.txt" 2>&1)"
check "3: ...and moved the branch forward" has second

# The user's own commit on the branch is never lost.
git switch -q "$branch"; printf 'own\n' >own.txt; git add own.txt; git commit -qm own; git switch -q main
own="$(git rev-parse "$branch")"
peck 'echo third >>/workspace/notes.txt'
out="$(C apply 2>&1)"; rc=$?
check "3: a branch with the user's commit is refused" eval '[[ $rc -eq 1 && $(git rev-parse "$branch") == "$own" ]]'
git branch -q -f "$branch" "$own^"
git worktree add -q "$work/wt" "$branch"
held="$(git rev-parse "$branch")"
out="$(C apply 2>&1)"; rc=$?
check "3: a branch checked out in a worktree is not moved" eval '[[ $rc -eq 1 && $(git rev-parse "$branch") == "$held" ]] && has "checked out"'
git worktree remove --force "$work/wt"
# An older point of the peck's own work is an ancestor of the new: move it.
git branch -q -f "$branch" "$held^"
out="$(C apply 2>&1)"; rc=$?
check "3: an ancestor of the new work moves forward" eval '[[ $rc -eq 0 && $(git show "$branch:notes.txt") == *third* ]]'

# The user moves the branch from another terminal between the read and the
# write. Only the guarded compare-and-swap writes, so their commit survives.
peck 'echo raced >>/workspace/notes.txt'
keep="$(git rev-parse "$branch")"
mkdir -p "$work/wrap"
cat >"$work/wrap/git" <<EOF
#!/bin/sh
real='$(command -v git)'
state='$work/wrap.state'
if [ -e "\$state" ]; then
  case " \$* " in
  *" rev-parse -q --verify refs/heads/$branch "*)
    "\$real" "\$@"; rc=\$?
    rm -f "\$state"
    cur=\$("\$real" rev-parse "refs/heads/$branch")
    new=\$("\$real" commit-tree "refs/heads/$branch^{tree}" -p "\$cur" -m 'the user, in another terminal')
    "\$real" update-ref "refs/heads/$branch" "\$new" "\$cur"
    exit \$rc
    ;;
  esac
fi
exec "\$real" "\$@"
EOF
chmod 755 "$work/wrap/git"
: >"$work/wrap.state"
out="$(PATH="$work/wrap:$PATH" C apply 2>&1)"; rc=$?
check "3: a branch the user moved between the read and the write keeps their commit" \
  eval '[[ $rc -eq 1 && "$(git log -1 --format=%s "$branch")" == "the user, in another terminal" ]]'
check "3: ...and the race did happen" test ! -e "$work/wrap.state"
git branch -q -f "$branch" "$keep"

# A branch a second worktree is rebasing is in use there, even though `git
# worktree list` shows that worktree as detached. The branch itself has not
# moved: a rebase only moves it at the end. The path holds a space, as a
# worktree's path may.
peck 'echo rebasing >>/workspace/notes.txt'
held="$(git rev-parse "$branch")"
git worktree add -q "$work/wt rb" "$branch"
GIT_SEQUENCE_EDITOR=true git -C "$work/wt rb" rebase -i --exec false HEAD~1 >/dev/null 2>&1
rbdir="$(git -C "$work/wt rb" rev-parse --absolute-git-dir)"
check "3: the second worktree is mid-rebase (control)" eval '[[ -d "$rbdir/rebase-merge" || -d "$rbdir/rebase-apply" ]]'
out="$(C apply 2>&1)"; rc=$?
check "3: a branch a worktree is rebasing is not moved" \
  eval '[[ $rc -eq 1 && $(git rev-parse "$branch") == "$held" ]] && has "checked out"'
git -C "$work/wt rb" rebase --abort >/dev/null 2>&1
git worktree remove -f "$work/wt rb"

# The same for a worktree mid-bisect, which git records in BISECT_START.
peck 'echo bisecting >>/workspace/notes.txt'
held="$(git rev-parse "$branch")"
git worktree add -q "$work/wt-bs" "$branch"
git -C "$work/wt-bs" bisect start >/dev/null 2>&1
git -C "$work/wt-bs" bisect bad >/dev/null 2>&1
git -C "$work/wt-bs" bisect good "$(git -C "$work/wt-bs" rev-list --max-parents=0 HEAD)" >/dev/null 2>&1
check "3: the second worktree is mid-bisect (control)" \
  test -e "$(git -C "$work/wt-bs" rev-parse --absolute-git-dir)/BISECT_START"
out="$(C apply 2>&1)"; rc=$?
check "3: a branch a worktree is bisecting is not moved" \
  eval '[[ $rc -eq 1 && $(git rev-parse "$branch") == "$held" ]] && has "checked out"'
git -C "$work/wt-bs" bisect reset >/dev/null 2>&1
git worktree remove -f "$work/wt-bs"

# And while that worktree's directory is away, as on an unplugged drive.
peck 'echo away >>/workspace/notes.txt'
held="$(git rev-parse "$branch")"
git worktree add -q "$work/wt-away" "$branch"
GIT_SEQUENCE_EDITOR=true git -C "$work/wt-away" rebase -i --exec false HEAD~1 >/dev/null 2>&1
adm="$(git -C "$work/wt-away" rev-parse --absolute-git-dir)"
check "3: the worktree to be unplugged is mid-rebase (control)" test -s "$adm/rebase-merge/head-name"
mv "$work/wt-away" "$work/wt-unplugged"
out="$(C apply 2>&1)"; rc=$?
check "3: a branch a missing worktree is rebasing is not moved" \
  eval '[[ $rc -eq 1 && $(git rev-parse "$branch") == "$held" ]] && has "checked out"'
mv "$work/wt-unplugged" "$work/wt-away"
# What cannot be read might be using the branch.
rm "$adm/rebase-merge/head-name"; mkdir "$adm/rebase-merge/head-name"
out="$(C apply 2>&1)"; rc=$?
check "3: a worktree whose state cannot be read stops the move" \
  eval '[[ $rc -eq 1 && $(git rev-parse "$branch") == "$held" ]] && has "cannot tell"'
rmdir "$adm/rebase-merge/head-name"
git worktree remove -f -f "$work/wt-away"

# ---------------------------------------------------------------- merging a second apply
# Claude leaves its work uncommitted, so each apply wraps the whole work tree in
# one commit on top of the copy that was sent. A second apply must build on the
# first, or merging it collides with what the user has already merged.
git switch -q main
# Main holds exactly what the last apply brought back, as a user who merged it.
git reset -q --hard "$branch"
merge() { out="$(git merge -q -m "pecks edges: $1" "$branch" 2>&1)"; rc=$?; [[ $rc -eq 0 ]] || git merge --abort >/dev/null 2>&1; }
peck 'printf "%s\n" one >/workspace/together.txt'
out="$(C apply 2>&1)"; rc=$?
check "9: apply a new file" test $rc -eq 0
merge "the first apply"
check "9: ...it merges" test $rc -eq 0
peck 'printf "%s\n" two >>/workspace/together.txt'
out="$(C apply 2>&1)"; rc=$?
check "9: a second apply succeeds" test $rc -eq 0
merge "the second apply"
check "9: ...and merges without a conflict" test $rc -eq 0
out="$(cat together.txt 2>&1)"
check "9: ...with both lines" eval '[[ $(cat together.txt) == *one*two* ]]'

# Applying again with no new work changes nothing at all.
before="$(git rev-parse "$branch")"
out="$(C apply 2>&1)"; rc=$?
check "9: applying with no new work exits 0" test $rc -eq 0
check "9: ...and leaves the branch on the same commit" eval '[[ $(git rev-parse "$branch") == "$before" ]]'

# Claude undoes its work: the undo has to reach the user too.
peck 'printf "%s\n" one >/workspace/together.txt'
out="$(C apply 2>&1)"; rc=$?
check "9: an undo applies" test $rc -eq 0
merge "the undo"
check "9: ...merges" test $rc -eq 0
out="$(cat together.txt 2>&1)"
check "9: ...and the line is gone" eval '[[ $(cat together.txt) != *two* ]]'

# Claude commits its work in the peck between two applies.
peck 'export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=Claude GIT_AUTHOR_EMAIL=claude@example.invalid GIT_COMMITTER_NAME=Claude GIT_COMMITTER_EMAIL=claude@example.invalid; cd /workspace && printf "%s\n" three >committed.txt && git add committed.txt && git commit -qm "work in the peck"'
out="$(C apply 2>&1)"; rc=$?
check "9: apply after Claude committed in the peck" test $rc -eq 0
merge "the commit in the peck"
check "9: ...merges" test $rc -eq 0
out="$(cat committed.txt 2>&1)"
check "9: ...with the committed file" has three

# The user merged and deleted the branch, then the peck moves on.
git branch -q -D "$branch"
peck 'printf "%s\n" four >>/workspace/together.txt'
out="$(C apply 2>&1)"; rc=$?
check "9: apply after the user deleted the branch" test $rc -eq 0
merge "after the branch was deleted"
check "9: ...merges" test $rc -eq 0
out="$(cat together.txt 2>&1)"
check "9: ...with the new line" has four

# ---------------------------------------------------------------- a commit in the peck
# Claude commits exactly the content, and on exactly the base, of the snapshot
# the last apply already wrapped. It is still a new commit, and the branch has
# to hold it, or merging the branch later drops Claude's work.
git switch -q main
peck 'cd /workspace && printf "%s\n" twin >twin.txt'
peck 'cd /workspace && git checkout -q --detach HEAD'
check "10: the peck is on a detached HEAD (control)" eval '[[ "$(peck "cd /workspace && git symbolic-ref -q HEAD")" != refs/heads/* ]]'
out="$(C apply 2>&1)"; rc=$?
check "10: apply of uncommitted work in a peck on a detached HEAD" test $rc -eq 0
twin="$(peck 'cd /workspace && git add -A && git -c user.name=Claude -c user.email=claude@example.invalid commit -qm "the same content, committed" && git rev-parse HEAD' | tail -n 1)"
out="$(C apply 2>&1)"; rc=$?
check "10: a commit in the peck lands in the branch's history" \
  eval '[[ $rc -eq 0 ]] && git merge-base --is-ancestor "$twin" "refs/heads/$branch"'
before="$(git rev-parse "$branch")"
out="$(C apply 2>&1)"; rc=$?
check "10: applying again with no new work still moves nothing" \
  eval '[[ $rc -eq 0 && $(git rev-parse "$branch") == "$before" ]]'

# ---------------------------------------------------------------- over ssh
d="$work/ssh" laptop="$work/laptop" sport=$((20000 + RANDOM % 20000))
mkdir -p "$d" "$work/ctl" "$work/bin" "$laptop"; chmod 700 "$d" "$work/ctl" "$laptop"
ssh-keygen -q -t ed25519 -N '' -f "$d/host_key"; ssh-keygen -q -t ed25519 -N '' -f "$d/user_key"
cp "$d/user_key.pub" "$d/authorized_keys"
printf '[127.0.0.1]:%s %s\n' "$sport" "$(cut -d' ' -f1,2 "$d/host_key.pub")" >"$d/known_hosts"
cat >"$d/force.sh" <<EOF
export HOME="$HOME" PATH="$(dirname "$PELICAN"):/usr/bin:/bin"
export PELICAN_CONFIG_DIR="$PELICAN_CONFIG_DIR" PELICAN_DATA_DIR="$PELICAN_DATA_DIR" PELICAN_RUN_DIR="$PELICAN_RUN_DIR"
exec /bin/sh -c "\$SSH_ORIGINAL_COMMAND"
EOF
cat >"$d/sshd_config" <<EOF
Port $sport
ListenAddress 127.0.0.1
HostKey $d/host_key
PidFile $d/sshd.pid
AuthorizedKeysFile $d/authorized_keys
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
UsePAM yes
PermitUserRC no
ForceCommand /bin/sh $d/force.sh
EOF
cat >"$d/config" <<EOF
Host pecks-test
  HostName 127.0.0.1
  Port $sport
  User $(id -un)
  IdentityFile $d/user_key
  IdentitiesOnly yes
  IdentityAgent none
  UserKnownHostsFile $d/known_hosts
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  BatchMode yes
EOF
printf '#!/bin/sh\nexec "%s" -F "%s" -o "ControlPath=%s/%%C" "$@"\n' "$(command -v ssh)" "$d/config" "$work/ctl" >"$work/bin/ssh"
chmod 755 "$work/bin/ssh"
"$(command -v sshd)" -D -f "$d/sshd_config" -E "$d/sshd.log" &
sshd_pid=$!
for _ in $(seq 50); do
  "$work/bin/ssh" -o ControlMaster=no -o ControlPath=none pecks-test true 2>/dev/null && break
  sleep 0.2
done
L() { env -i HOME="$laptop" PATH="$work/bin:/usr/bin:/bin" GIT_CONFIG_NOSYSTEM=1 TERM=xterm-256color "$@"; }
out="$(L sh "$repo/src/client/pecks.sh" login pecks-test 2>&1)"; rc=$?
check "7: login over ssh" test $rc -eq 0
L python3 "$work/on_terminal.py" "$work/ssh.raw" sh "$repo/src/client/pecks.sh" run; rc=$?
out="$(tr -d '\r' <"$work/ssh.raw" | LC_ALL=C tr -d '\000-\010\013-\037')"
check "7: run over ssh opens Claude and detaches" eval '[[ $rc -eq 0 ]] && has "Detached from Claude."'
check "7: ssh's closing line is not shown" eval 'hasno "Shared connection to" && hasno "Connection to 127"'
# ssh's own errors still are: a stand-in that fails the screen as ssh would.
mkdir -p "$work/badbin"
cat >"$work/badbin/ssh" <<EOF
#!/bin/sh
[ "\$1" != -t ] && exec "$work/bin/ssh" "\$@"
echo 'ssh: a real error' >&2
printf 'ssh: not in my terminal \033[2J\033[H\033[1mred\033[0m\n' >&2
printf 'Shared connection to pecks-test closed.\r\n' >&2
printf 'Connection to pecks-test closed by remote host.\r\n' >&2
exit 255
EOF
chmod 755 "$work/badbin/ssh"
out="$(L env PATH="$work/badbin:/usr/bin:/bin" sh "$repo/src/client/pecks.sh" run </dev/null 2>&1)"; rc=$?
check "7: a failed screen still shows ssh's errors" eval '[[ $rc -eq 1 ]] && has "ssh: a real error" && has "closed by remote host" && has "connection lost"'
check "7: ...but not the closing line" hasno 'Shared connection to'
check "7: ...and an escape sequence from ssh never reaches the terminal" has_no_esc "$out"

# ssh's words arrive as they are said: one that asks for a touch is not a hang.
mkdir -p "$work/askbin"
cat >"$work/askbin/ssh" <<EOF
#!/bin/sh
# Asks for a touch on the call named in \$ASK, and waits for it.
for last; do :; done
case "\$1 \$last" in
"\$ASK"*)
  printf 'Confirm user presence for key \033[31mX\r\n' >&2
  i=0
  while [ ! -e "\$GO" ] && [ \$i -lt 200 ]; do sleep 0.1; i=\$((i+1)); done
  [ -e "\$GO" ] || exit 255
  ;;
esac
[ "\$1" != -t ] || exit 0
exec "$work/bin/ssh" "\$@"
EOF
chmod 755 "$work/askbin/ssh"
asked() { # label, the call that asks, then the client's argument
  local label=$1 ask=$2 seen=no p; shift 2
  rm -f "$work/go"; : >"$work/ask.err"
  L env PATH="$work/askbin:/usr/bin:/bin" ASK="$ask" GO="$work/go" sh "$repo/src/client/pecks.sh" "$@" >"$work/ask.out" 2>"$work/ask.err" </dev/null &
  p=$!
  for _ in $(seq 150); do
    grep -q 'Confirm user presence' "$work/ask.err" && { seen=yes; break; }
    kill -0 "$p" 2>/dev/null || break
    sleep 0.1
  done
  : >"$work/go"
  wait "$p"; rc=$?
  out="$(cat "$work/ask.err")"
  check "11: $label: the request shows while ssh still waits, and the call succeeds" eval '[[ $seen == yes && $rc -eq 0 ]]'
  check "11: $label: ...made harmless" has_no_esc "$out"
}
asked "a plain call" "-T pelican 'peck' 'list'" list
asked "the screen" "-t pelican 'peck' 'live'" run
L sh "$repo/src/client/pecks.sh" rm >/dev/null 2>&1
asked "the copy" "-T pelican 'peck' 'put'" run

# A master ssh leaves in the background must not hold the script.
mkdir -p "$work/lingerbin"
cat >"$work/lingerbin/ssh" <<EOF
#!/bin/sh
sleep 60 >/dev/null </dev/null &
echo \$! >"$work/linger.pid"
echo 'ssh: said before leaving' >&2
printf '[]\n'
EOF
chmod 755 "$work/lingerbin/ssh"
t0=$SECONDS
out="$(L env PATH="$work/lingerbin:/usr/bin:/bin" timeout 30 sh "$repo/src/client/pecks.sh" list 2>&1)"; rc=$?
took=$((SECONDS - t0))
check "11: a child that keeps ssh's stderr open does not hang the script" \
  eval '[[ $rc -eq 0 && $took -lt 20 ]] && has "said before leaving" && has "[]"'
kill "$(cat "$work/linger.pid")" 2>/dev/null
"$work/bin/ssh" -O exit pecks-test >/dev/null 2>&1
t0=$SECONDS
out="$(L timeout 30 sh "$repo/src/client/pecks.sh" list 2>&1)"; rc=$?
took=$((SECONDS - t0))
check "11: a real ssh that leaves a master behind returns at once" eval '[[ $rc -eq 0 && $took -lt 20 ]]'
check "11: ...and the master was left (control)" "$work/bin/ssh" -O check pecks-test

# ---------------------------------------------------------------- a hardware key
# OpenSSH prints "Confirm user presence for key ..." only when its stderr is a
# terminal, and the client pipes ssh's stderr through `relay`. So the first
# connect of a run is made with ssh's stderr left on the terminal: once, only
# with a control directory that can share it, and never for a stderr that is a
# file. The stand-in below asks for a touch on a connect, as OpenSSH does, only
# when its stderr is a terminal, and says noise on every `-O` call.
mkdir -p "$work/keybin" "$work/failbin"
cat >"$work/keybin/ssh" <<EOF
#!/bin/sh
if [ "\$1" = -O ]; then
  printf '%s\n' "check: \$*" >>"\$CALLS"
  echo "master-check on stdout"
  echo "master-check on stderr" >&2
  [ -e "\$SHARED" ]
  exit \$?
fi
printf '%s\n' "connect: \$*" >>"\$CALLS"
if [ -t 2 ]; then
  printf 'Confirm user presence for key ED25519 SHA256:pecktouch\r\n' >&2
  [ -z "\$KEEPSHARED" ] || : >"\$SHARED"
fi
case \$* in
*" 'open' "*)
  # So that a run goes on to its second call: the peck already has work.
  for last; do :; done
  last=\${last##* }
  last=\${last#\'}; last=\${last%\'}
  printf '{"id":"%s","new":false,"state":"active"}\n' "\$last"
  ;;
*) printf '[]\n' ;;
esac
EOF
chmod 755 "$work/keybin/ssh"
keycalls="$work/key.calls" keyshared="$work/key.shared"
: >"$keycalls"; rm -f "$keyshared"
out="$(L env CALLS="$keycalls" SHARED="$keyshared" KEEPSHARED=1 PATH="$work/keybin:/usr/bin:/bin" \
  script -qec "sh '$repo/src/client/pecks.sh' list" /dev/null 2>&1)"; rc=$?
check "12: on a terminal, the first connect leaves ssh's stderr on the terminal" \
  eval '[[ $rc -eq 0 ]] && has "Confirm user presence for key"'
check "12: ...it asks for no terminal of its own and returns nothing from a peck" \
  eval 'grep -q "^connect: -T .*-- pecks-test true\$" "$keycalls"'
check "12: ...what the shared connection says is dropped, and list still answers" \
  eval 'hasno master-check && has "[]"'
: >"$keycalls"; rm -f "$keyshared"
out="$(L env CALLS="$keycalls" SHARED="$keyshared" PATH="$work/keybin:/usr/bin:/bin" \
  script -qec "sh '$repo/src/client/pecks.sh' run" /dev/null 2>&1)"; rc=$?
check "12: a run asks for a touch once, although nothing is shared afterwards" \
  eval '[[ $rc -eq 0 && $(grep -c "Confirm user presence" <<<"$out") -eq 1 ]]'
check "12: ...and only the first of its three calls made a connection" \
  test "$(grep -c '^connect: ' "$keycalls")" -eq 3
: >"$keycalls"; rm -f "$keyshared"
L env CALLS="$keycalls" SHARED="$keyshared" PATH="$work/keybin:/usr/bin:/bin" \
  sh "$repo/src/client/pecks.sh" list >"$work/key.out" 2>"$work/key.err" </dev/null; rc=$?
check "12: with stderr on a file there is no first connect and no check" \
  eval '[[ $rc -eq 0 && $(grep -c "^check: " "$keycalls") -eq 0 && $(grep -c "^connect: " "$keycalls") -eq 1 ]]'
check "12: ...and ssh's ask never was for a file" \
  eval '[[ ! -s "$work/key.err" && "$(cat "$work/key.out")" == "[]" ]]'
# A control directory that can't be used: ssh's request can't be shown.
mkdir -p "$work/noidbin"; printf '#!/bin/sh\nexit 1\n' >"$work/noidbin/id"; chmod 755 "$work/noidbin/id"
: >"$keycalls"; rm -f "$keyshared"
out="$(L env CALLS="$keycalls" SHARED="$keyshared" PATH="$work/noidbin:$work/keybin:/usr/bin:/bin" \
  script -qec "sh '$repo/src/client/pecks.sh' run" /dev/null 2>&1)"; rc=$?
check "12: with nothing to share, a run says once that a key may need touches" \
  eval '[[ $rc -eq 0 && $(grep -c "touch it whenever this waits" <<<"$out") -eq 1 && $(grep -c "^connect: " "$keycalls") -eq 2 ]]'
L env CALLS="$keycalls" SHARED="$keyshared" PATH="$work/noidbin:$work/keybin:/usr/bin:/bin" \
  sh "$repo/src/client/pecks.sh" list >"$work/key.out" 2>"$work/key.err" </dev/null; rc=$?
check "12: ...and nothing of it in a file" eval '[[ $rc -eq 0 && ! -s "$work/key.err" ]]'
cat >"$work/failbin/ssh" <<EOF
#!/bin/sh
if [ "\$1" = -O ]; then
  printf '%s\n' "check: \$*" >>"\$CALLS"
  exit 1
fi
printf '%s\n' "connect: \$*" >>"\$CALLS"
echo 'Confirm user presence for key ED25519 SHA256:pecktouch' >&2
echo 'ssh: connect to host pecks-test port 22: no route to host' >&2
exit \${SAY:-255}
EOF
chmod 755 "$work/failbin/ssh"
: >"$keycalls"
out="$(L env CALLS="$keycalls" PATH="$work/failbin:/usr/bin:/bin" \
  script -qec "sh '$repo/src/client/pecks.sh' list" /dev/null 2>&1)"; rc=$?
check "12: a first connect that fails is not tried again" \
  eval '[[ $rc -eq 1 && $(grep -c "^connect: " "$keycalls") -eq 1 ]]'
check "12: ...its error shows once, and the verdict of a call that cannot reach shows once" \
  eval '[[ $(grep -c "no route to host" <<<"$out") -eq 1 && $(grep -c "cannot reach pecks-test" <<<"$out") -eq 1 ]]'
out="$(L env CALLS="$keycalls" SAY=3 PATH="$work/failbin:/usr/bin:/bin" \
  script -qec "sh '$repo/src/client/pecks.sh' list" /dev/null 2>&1)"; rc=$?
check "12: ...an ssh that fails in its own way still ends with that one error" \
  eval '[[ $rc -eq 1 && $(grep -c "no route to host" <<<"$out") -eq 1 ]] && hasno "cannot reach"'
# What the check costs: one ssh process, which asks the master itself.
shared_ok=yes
t0=$(date +%s%N)
for _ in 1 2 3 4 5; do "$work/bin/ssh" -O check pecks-test >/dev/null 2>&1 || shared_ok=no; done
diag "the check against a live master ($shared_ok) took $(( ($(date +%s%N) - t0) / 5000000 )) ms each"

# ---------------------------------------------------------------- rm
out="$(C rm 2>&1)"; rc=$?
check "5: rm says what happened" eval '[[ $rc -eq 0 ]] && has "$id" && has emoved'
out="$(C rm 2>&1)"; rc=$?
check "6: rm with no peck says so plainly" eval '[[ $rc -eq 1 ]] && has "pelican run" && hasno peck-'

echo "1..$n"
[[ $failed -eq 0 ]] || { echo "# FAILED $failed of $n"; exit 1; }
