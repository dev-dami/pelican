#!/bin/sh
# Laptop side of pecks: sends a repo to its peck once, opens Claude there, and
# brings the changes back as a branch. Needs only git and ssh. `pelican` embeds
# this file and runs it on the server too, where no login is saved.

set -u
umask 077

tmp=
dest=
root=
id=
base_file=
pending_file=
trees_file=
applied_file=
lock_path=
lock_file=
claim_file=
breaking=
checked=
format=
control=
probed=

# Repository redirects from the environment would point us at another repo.
unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
	GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_NAMESPACE
GIT_NO_REPLACE_OBJECTS=1
export GIT_NO_REPLACE_OBJECTS

say() {
	printf 'pelican: %s\n' "$*" >&2
}

die() {
	say "$@"
	exit 1
}

usage() {
	cat >&2 <<'EOF'
usage: pelican login <destination> | logout
       pelican run [prompt] | diff | apply | list | rm | allow [domain]
       pelican preview [port]
EOF
	exit 64
}

cleanup() {
	[ -z "$tmp" ] || rm -rf -- "$tmp"
	tmp=
}
trap 'unlock; cleanup' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

make_tmp() {
	[ -z "$tmp" ] || return 0
	tmp=$(mktemp -d "${TMPDIR:-/tmp}/pecks.XXXXXX") || die 'cannot create a temporary directory'
	tmp=$(CDPATH='' cd -- "$tmp" && pwd -P) || die 'cannot enter the temporary directory'
	# A temporary directory inside the repo would end up in the snapshot.
	case $tmp/ in
	"${root:-/nonexistent}"/*)
		rm -rf -- "$tmp"
		tmp=$(mktemp -d /tmp/pecks.XXXXXX) || die 'cannot create a temporary directory'
		;;
	esac
}

# git for the user's repo: no hooks, no fsmonitor, nothing that rewrites .git.
g() {
	git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.splitIndex=false \
		-c core.untrackedCache=false "$@"
}

# git for content that came back from a peck.
safe_git() {
	g -c transfer.fsckObjects=true -c fetch.fsckObjects=true -c core.useReplaceRefs=false \
		-c fetch.recurseSubmodules=false -c fetch.writeCommitGraph=false \
		-c gc.auto=0 -c maintenance.auto=false -c protocol.file.allow=always "$@"
}

valid_destination() {
	(
		LC_ALL=C
		case $1 in
		'' | -* | *@-* | *[!A-Za-z0-9._@:%+/\[\]-]*) exit 1 ;;
		esac
	)
}

config_file() {
	printf '%s' "${XDG_CONFIG_HOME:-$HOME/.config}/pelican/host"
}

# Text that came from a peck, made unable to drive a terminal: every control
# character but tab and newline becomes "?". The CR of a CRLF is dropped.
plain() {
	LC_ALL=C sed -e "s/$(printf '\r')\$//" \
		-e "s/$(printf '\302')[$(printf '\200')-$(printf '\237')]/?/g" |
		LC_ALL=C tr '\000-\010\013-\037\177' '[?*]'
}

# safe_git with its messages made harmless: they can quote names from a peck.
quiet_git() {
	safe_git "$@" 2>"$tmp/git.err"
	status=$?
	plain <"$tmp/git.err" >&2
	return "$status"
}

# Sets dest from the saved login; empty means "this machine is the server".
load_login() {
	dest=
	file=$(config_file)
	[ -e "$file" ] || return 0
	IFS= read -r dest <"$file" || die "cannot read the saved login $file; run: pelican login <destination>"
	lines=$(wc -l <"$file") || die "cannot read the saved login $file"
	if [ "$((lines))" -ne 1 ] || ! valid_destination "$dest"; then
		die "the saved login $file is not valid; run: pelican login <destination>"
	fi
}

# Prints $1 as one single-quoted shell word. Run it in $(...): the closing quote
# keeps trailing newlines from being stripped.
quote_arg() {
	LC_ALL=C
	rest=$1
	out=\'
	while :; do
		case $rest in
		*\'*)
			out=$out${rest%%\'*}"'\\''"
			rest=${rest#*\'}
			;;
		*) break ;;
		esac
	done
	printf '%s' "$out$rest'"
}

# Prints a short directory for ssh control sockets that only we can use. It is
# under /tmp because macOS limits socket paths to about 100 bytes.
control_dir() {
	uid=$(id -u) || return 1
	dir=/tmp/pelican-$uid
	mkdir -m 700 "$dir" 2>/dev/null
	[ -d "$dir" ] && [ ! -L "$dir" ] || return 1
	# shellcheck disable=SC2046
	set -- $(LC_ALL=C ls -ldn "$dir")
	case $1 in
	drwx------*) ;;
	*) return 1 ;;
	esac
	[ "$3" = "$uid" ] || return 1
	printf '%s' "$dir"
}

# OpenSSH prints what it has to ask, such as "Confirm user presence for key
# ...", only when its stderr is a terminal, and `remote` pipes ssh's stderr
# through `relay`. So on a terminal, with a control directory and no shared
# connection yet, one plain connect is made first with ssh's stderr left where
# it is; the call after it reuses that connection. Without a control directory
# nothing is shared, so a second connection would ask for a touch of its own:
# ssh's request stays unseen, and we say it for ssh.
# It is tried once per run: ssh's own error is on screen already when it fails,
# and that status is the call's, so it is not tried again. `put` holds the
# bundle on stdin, so the connect reads /dev/null; a prompt reads /dev/tty.
preconnect() {
	[ -z "$probed" ] || return 0
	probed=yes
	[ -t 2 ] || return 0
	if [ -z "$control" ]; then
		say 'if your ssh key needs a touch, touch it whenever this waits (ssh cannot ask: its folder in /tmp is not usable).'
		return 0
	fi
	ssh -O check -o "ControlPath=$control" -- "$dest" </dev/null >/dev/null 2>&1 && return 0
	# Nothing of it may reach the caller's stdout, which carries answers.
	ssh -T "$@" -- "$dest" true </dev/null >/dev/null
}

# remote <verb> [args]: run `pelican peck ...` on the server, or here.
remote() {
	if [ -z "$dest" ]; then
		bin=${PELICAN_BIN:-pelican}
		command -v "$bin" >/dev/null 2>&1 || die 'not logged in; run: pelican login <destination>'
		"$bin" peck "$@"
		return
	fi
	call=$1
	tty=-T
	[ "$call" != live ] || tty=-t
	line=pelican
	for arg in peck "$@"; do
		line="$line $(quote_arg "$arg")"
	done
	control=
	if sockets=$(control_dir); then
		control=$sockets/%C
		set -- -o ControlMaster=auto -o "ControlPath=$control" -o ControlPersist=60
	else
		set -- -o ControlMaster=no -o ControlPath=none
	fi
	preconnect "$@" || return $?
	# ssh's stderr is passed on as it comes, because it may be asking for a
	# touch. The reader stops at the end mark and not at end of file, which a
	# child ssh leaves behind could hold off for as long as it lives.
	make_tmp
	end=${tmp##*/}.end-of-ssh
	: >"$tmp/ssh.status" || die 'cannot write a temporary file'
	{
		{
			ssh "$tty" "$@" -- "$dest" "$line" 2>&1 1>&3 3>&- 4>&-
			echo $? >"$tmp/ssh.status"
			printf '\n%s\n' "$end"
		} | relay "$end" "$tty" "$call"
	} 3>&1
	IFS= read -r status <"$tmp/ssh.status" || status=255
	return "$status"
}

# relay <end mark> <-t or -T> <verb>: stdin to stderr line by line, up to the
# end mark. It can hold text the server took from the peck, so it is made
# harmless before it reaches a terminal.
relay() (
	LC_ALL=C
	export LC_ALL
	# The screen's terminal is raw while ssh runs: a bare newline would not
	# return to the left edge.
	eol=
	[ "$2" != -t ] || [ ! -t 2 ] || eol=$(printf '\r')
	# One empty line is held back: the end mark brings one of its own.
	blank=
	while IFS= read -r said; do
		[ "$said" != "$1" ] || break
		[ -z "$blank" ] || printf '%s\n' "$eol" >&2
		blank=
		[ -n "$said" ] || {
			blank=1
			continue
		}
		# A terminal session ends with "... to <host> closed." even when all is
		# well.
		if [ "$2" = -t ]; then
			case $said in
			'Shared connection to '*' closed.'* | 'Connection to '*' closed.'*) continue ;;
			esac
		fi
		said=$(printf '%s\n' "$said" | plain)$eol
		case $3:$said in
		# The server's verdict on a copy goes where cmd_run collects it; what
		# else is said goes to the user now, on the descriptor cmd_run kept.
		'put:pelican: '*) printf '%s\n' "$said" >&2 ;;
		put:*) printf '%s\n' "$said" >&4 ;;
		*) printf '%s\n' "$said" >&2 ;;
		esac
	done
)

# Exits with the contract's status (64 usage, 1 failure) after a failed remote.
remote_failed() {
	[ "$1" -ne 64 ] || exit 64
	if [ -n "$dest" ]; then
		case $1 in
		255) say "cannot reach $dest" ;;
		127) say "pelican is not installed on $dest, or is not on its PATH" ;;
		esac
	fi
	exit 1
}

# Sets machine to this machine's random id, made once. Host names change (a Mac
# renames itself between networks), which would orphan every peck.
machine_id() {
	file=$state_home/machine-id
	if [ ! -e "$file" ]; then
		new=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n') || die 'cannot make a machine id'
		[ "${#new}" -eq 32 ] || die 'cannot make a machine id'
		mkdir -p -- "$state_home" || die "cannot create $state_home"
		new_file=$(mktemp "$state_home/.new.XXXXXX") || die "cannot write $file"
		printf '%s\n' "$new" >"$new_file" || die "cannot write $file"
		# ln never replaces: of two first runs, one id wins and both read it.
		ln -- "$new_file" "$file" 2>/dev/null
		rm -f -- "$new_file"
	fi
	IFS= read -r machine <"$file" || die "cannot read $file"
	case $machine in
	'' | *[!0-9a-f]*) die "$file is damaged; remove it to make a new one" ;;
	esac
}

# Sets root (physical repo top), id, base_file and pending_file, and moves to root.
repo_id() {
	# The trailing x keeps a path that ends in a newline intact.
	root=$(g rev-parse --show-toplevel && echo x) || die 'run this inside a git repository'
	root=${root%??}
	[ -n "$root" ] || die 'run this inside a git repository'
	CDPATH='' cd -- "$root" || die "cannot enter $root"
	root=$(pwd -P && echo x) || die 'cannot resolve the repository path'
	root=${root%??}

	name=$(printf '%s' "${root##*/}" | LC_ALL=C tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz' |
		LC_ALL=C tr -c 'abcdefghijklmnopqrstuvwxyz0123456789' '[-*]') || die 'cannot name the peck'
	while :; do
		case $name in
		-*) name=${name#-} ;;
		*-) name=${name%-} ;;
		*) break ;;
		esac
	done
	[ -n "$name" ] || name=repo
	name=$(printf '%.21s' "$name")
	state_home=${XDG_STATE_HOME:-$HOME/.local/state}/pelican
	machine_id
	hash=$(printf '%s\n%s\n' "$machine" "$root" | g hash-object --stdin) || die 'cannot hash the repository path'
	id=$name-$(printf '%.10s' "$hash")

	# What was sent is remembered per server and peck, outside the repo.
	if [ -n "$dest" ]; then
		key=$(printf 'ssh\n%s\n' "$dest" | g hash-object --stdin) || die 'cannot hash the destination'
	else
		key=local
	fi
	state_dir=$state_home/pecks
	base_file=$state_dir/$key-$id.base
	pending_file=$state_dir/$key-$id.pending
	# Every tree the peck is known to have held, and what `apply` last made.
	trees_file=$state_dir/$key-$id.trees
	applied_file=$state_dir/$key-$id.applied
	lock_path=$state_dir/$key-$id.lock
}

# Runs overlap, so each step that reads a peck's records here and then writes or
# deletes them holds the peck's lock. It is never held across ssh, a fetch or
# Claude's screen. The lock is a file with its owner's pid, linked into place:
# a link fails if the name is taken, and is never seen without the pid.
lock() {
	mkdir -p -- "$state_dir" && claim_file=$(mktemp "$state_dir/.new.XXXXXX") &&
		printf '%s\n' "$$" >"$claim_file" || die "cannot write in $state_dir"
	# Named before it is taken, so that a signal between the two leaves nothing.
	lock_file=$lock_path
	tries=0
	until [ ! -d "$lock_file" ] && ln -- "$claim_file" "$lock_file" 2>/dev/null; do
		# Only one waiter at a time may remove a dead owner's lock, and it looks
		# again once it is that one: another may have taken the lock since.
		if owner_gone && mkdir -- "$lock_file.break" 2>/dev/null; then
			breaking=$lock_file.break
			! owner_gone || rm -f -- "$lock_file"
			rmdir -- "$breaking"
			breaking=
		fi
		tries=$((tries + 1))
		[ "$tries" -lt 300 ] ||
			die "another pelican command is still using this peck's records. If none is running, remove $lock_file and $lock_file.break"
		sleep 0.1 2>/dev/null || sleep 1
	done
	rm -f -- "$claim_file"
	claim_file=
}

# Succeeds when the lock names a process that has ended.
owner_gone() {
	{ IFS= read -r owner <"$lock_file"; } 2>/dev/null || return 1
	! kill -0 "$owner" 2>/dev/null || return 1
	# It may have let go just before it ended: the lock must still name it.
	{ IFS= read -r again <"$lock_file"; } 2>/dev/null && [ "$again" = "$owner" ]
}

# Removes the lock only if it is ours.
unlock() {
	[ -z "$breaking" ] || rmdir -- "$breaking" 2>/dev/null
	breaking=
	if [ -n "$lock_file" ]; then
		owner=
		{ IFS= read -r owner <"$lock_file"; } 2>/dev/null
		[ "$owner" != "$$" ] || rm -f -- "$lock_file"
		lock_file=
	fi
	[ -z "$claim_file" ] || rm -f -- "$claim_file"
	claim_file=
}

# Writes one line to a file atomically.
save_line() {
	mkdir -p -- "${1%/*}" || return 1
	[ ! -d "$1" ] || return 1
	new_file=$(mktemp "${1%/*}/.new.XXXXXX") || return 1
	if printf '%s\n' "$2" >"$new_file" && chmod 600 "$new_file" && mv -f -- "$new_file" "$1"; then
		return 0
	fi
	rm -f -- "$new_file"
	return 1
}

# Writes the content of file $2 as file $1, atomically.
save_text() {
	mkdir -p -- "${1%/*}" || return 1
	[ ! -d "$1" ] || return 1
	new_file=$(mktemp "${1%/*}/.new.XXXXXX") || return 1
	if cat -- "$2" >"$new_file" && chmod 600 "$new_file" && mv -f -- "$new_file" "$1"; then
		return 0
	fi
	rm -f -- "$new_file"
	return 1
}

# Refuses repos a peck cannot hold, once per command. Read-only. Sets format.
check_repo() {
	[ -z "$checked" ] || return 0
	make_tmp
	answer=$(g rev-parse --is-shallow-repository --show-object-format) || die 'cannot read the repository'
	shallow=${answer%%[!a-z]*}
	format=${answer##*[!a-z0-9]}
	[ "$shallow" != true ] || die 'shallow clones are not supported; run: git fetch --unshallow'

	g ls-files --stage >"$tmp/staged" || die 'cannot list the repository files'
	if LC_ALL=C grep '^160000 ' "$tmp/staged" >"$tmp/found"; then
		sed 's/^[^	]*	/  /' "$tmp/found" >&2
		die 'submodules are not supported yet'
	fi
	g ls-files --cached --others --exclude-standard >"$tmp/files" || die 'cannot list the repository files'
	# Only an untracked nested repository is listed with a trailing slash.
	if LC_ALL=C grep '/"\{0,1\}$' "$tmp/files" >"$tmp/found"; then
		sed 's/^/  /' "$tmp/found" >&2
		die 'nested git repositories are not supported; remove or ignore them'
	fi

	g check-attr --stdin filter <"$tmp/files" >"$tmp/attrs" || die 'cannot read the git attributes'
	if LC_ALL=C grep -q ': filter: lfs$' "$tmp/attrs"; then
		die 'Git LFS files are not supported yet'
	fi
	checked=true
}

# Stages every tracked and untracked file that is not ignored in a throwaway
# index and object store, and writes the tree's id to $tmp/tree. The real
# index, objects and refs are left alone. Sets bare.
work_tree() {
	format=${format:-$(g rev-parse --show-object-format)} || die 'cannot read the repository'
	objects=$(g rev-parse --git-path objects) || die 'cannot find the object store'
	objects=$(CDPATH='' cd -- "$objects" && pwd -P) || die 'cannot find the object store'
	bare=$tmp/snap.git
	# HEAD must name the branch we bundle: some git (2.43) reads attributes
	# from a bare HEAD, and one that does not resolve costs a lookup per object.
	git init -q --bare --template= --initial-branch=pelican "--object-format=$format" "$bare" || die 'cannot create the snapshot store'
	mkdir -p "$bare/objects/info" || die 'cannot create the snapshot store'
	printf '%s\n' "$objects" >"$bare/objects/info/alternates" || die 'cannot create the snapshot store'

	index=$(g rev-parse --git-path index) || die 'cannot find the index'
	sparse=
	[ "$(g config --bool core.sparseCheckout)" != true ] || sparse=--sparse
	(
		GIT_INDEX_FILE=$tmp/index
		GIT_OBJECT_DIRECTORY=$bare/objects
		export GIT_INDEX_FILE GIT_OBJECT_DIRECTORY
		# Start from the index, not HEAD: it says what is tracked, staged and
		# skip-marked. -p keeps its time, which git needs to see same-second edits.
		[ ! -e "$index" ] || cp -p -- "$index" "$GIT_INDEX_FILE" || exit 1
		# Without the setting, a sparse checkout unmarks a skipped file that is
		# present and would send the local version.
		# shellcheck disable=SC2086
		g -c sparse.expectFilesOutsideOfPatterns=true add $sparse -A -- . || exit 1
		g ls-files --stage >"$tmp/staged" || exit 1
		if LC_ALL=C grep -q '^160000 ' "$tmp/staged"; then
			exit 2
		fi
		g write-tree >"$tmp/tree" || exit 1
	)
	case $? in
	0) ;;
	2) die 'submodules and nested git repositories are not supported yet' ;;
	*) die 'could not snapshot the repository' ;;
	esac
	IFS= read -r tree <"$tmp/tree" || die 'could not snapshot the repository'
}

# Builds $tmp/send.bundle: HEAD plus the working tree, as refs/heads/pelican.
# Sets snap and tree.
snapshot() {
	check_repo
	work_tree
	parent=$(g rev-parse -q --verify 'HEAD^{commit}') || parent=
	who=$(g config user.name) || who=
	mail=$(g config user.email) || mail=
	if [ -z "$who" ] || [ -z "$mail" ]; then
		who=Pelican mail=pelican@localhost
	fi
	(
		GIT_OBJECT_DIRECTORY=$bare/objects
		export GIT_OBJECT_DIRECTORY
		# Each copy gets an ID of its own, also of the same files in the same
		# second: the records tell one copy from another by it.
		set -- "$tree" -m 'pelican: snapshot of the working tree' -m "copy ${tmp##*.}"
		[ -z "$parent" ] || set -- "$@" -p "$parent"
		# The peck takes its commit identity from this commit.
		GIT_AUTHOR_NAME=$who GIT_AUTHOR_EMAIL=$mail GIT_COMMITTER_NAME=$who GIT_COMMITTER_EMAIL=$mail
		export GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL
		if ! g commit-tree "$@" >"$tmp/snap" 2>/dev/null; then
			GIT_AUTHOR_NAME=Pelican GIT_AUTHOR_EMAIL=pelican@localhost
			GIT_COMMITTER_NAME=Pelican GIT_COMMITTER_EMAIL=pelican@localhost
			g commit-tree "$@" >"$tmp/snap" || exit 1
		fi
	) || die 'could not snapshot the repository'
	IFS= read -r snap <"$tmp/snap" || die 'could not snapshot the repository'
	g --git-dir="$bare" update-ref refs/heads/pelican "$snap" || die 'could not snapshot the repository'
	g --git-dir="$bare" bundle create -q "$tmp/send.bundle" refs/heads/pelican ||
		die 'could not bundle the repository'
}

# One line when the files here are neither what the peck was given nor a result
# since brought back from it. Says nothing if that cannot be worked out.
note_older_copy() {
	[ -s "$pending_file" ] || [ -s "$trees_file" ] || return 0
	(work_tree) >/dev/null 2>&1 || return 0
	IFS= read -r tree <"$tmp/tree" || return 0
	# Unless the recorded copy is the peck's, an unsettled one may be. Looked at
	# first: a copy settled meanwhile is in the trees before it leaves this file.
	{ [ -n "$peck_base" ] && is_base "$peck_base"; } ||
		! grep -q " $tree\$" "$pending_file" 2>/dev/null || return 0
	! grep -qxF "$tree" "$trees_file" 2>/dev/null || return 0
	say 'this peck still has the older copy of your files. For a fresh one: `pelican apply`, merge what you want, `pelican rm`, `pelican run`.'
}

# Adds tree $1 to those the peck is known to have held. The lock is held.
note_tree() {
	grep -qxF "$1" "$trees_file" 2>/dev/null || printf '%s\n' "$1" >>"$trees_file" ||
		die "cannot write $trees_file"
}

# The peck has the copy sent as commit $1 with tree $2. $tmp/pending.left holds
# every other noted copy. They stay, and so does the base this one replaces:
# answers come in any order, and after an `rm` whose answer was lost one of them
# may be what a new peck of this name holds. Only `rm` forgets. The lock is held.
note_copy() {
	sent=
	[ ! -e "$base_file" ] || IFS= read -r sent <"$base_file" || sent=
	if [ "$sent" != "$1" ]; then
		if [ -n "$sent" ]; then
			old_tree=
			[ ! -e "$trees_file" ] || IFS= read -r old_tree <"$trees_file" || old_tree=
			printf '%s %s\n' "$sent" "$old_tree" >>"$tmp/pending.left" || die 'cannot write a temporary file'
		fi
		save_line "$base_file" "$1" || die "cannot write $base_file"
		# An older script noted no tree beside the commit.
		[ -z "$2" ] || save_line "$trees_file" "$2" || die "cannot write $trees_file"
	else
		# The same copy: trees brought back from it since stay.
		[ -z "$2" ] || note_tree "$2"
	fi
	save_pending
}

# $tmp/pending.left becomes the pending file. The lock is held.
save_pending() {
	if [ -s "$tmp/pending.left" ]; then
		save_text "$pending_file" "$tmp/pending.left" || die "cannot write $pending_file"
	else
		rm -f -- "$pending_file" || die "cannot remove $pending_file"
	fi
}

# The peck's work builds on commit $1. If that is a copy noted as unanswered, it
# arrived. The lock is held.
settle_locked() {
	[ -n "$1" ] && [ -e "$pending_file" ] || return 0
	found=
	sent_tree=
	: >"$tmp/pending.left" || die 'cannot write a temporary file'
	while IFS=' ' read -r sent tree_sent; do
		if [ "$sent" = "$1" ]; then
			found=true sent_tree=$tree_sent
		else
			printf '%s %s\n' "$sent" "$tree_sent" >>"$tmp/pending.left" || die 'cannot write a temporary file'
		fi
	done <"$pending_file"
	[ -z "$found" ] || note_copy "$1" "$sent_tree"
}

# The server may have the copy just sent, commit $snap with tree $tree. Its note can
# be gone: an `rm` takes those it saw, and this copy can have reached the peck made
# after that one. It is noted again then; for a peck that is gone it does no harm.
# The lock is held.
note_sent() {
	is_base "$snap" || grep -q "^$snap " "$pending_file" 2>/dev/null ||
		printf '%s %s\n' "$snap" "$tree" >>"$pending_file" || die "cannot write $pending_file"
}

# The server has the copy just sent.
settle_sent() {
	lock
	note_sent
	settle_locked "$snap"
	unlock
}

settle() {
	[ -n "$1" ] || return 0
	lock
	settle_locked "$1"
	unlock
}

# The copy sent as commit $1 was refused: the peck holds the one sent as $2. The
# refused one's pending line goes, or it would pass for what the peck has. Only a
# recorded copy is believed, as the peck may name any commit.
drop_refused() {
	lock
	if [ -n "$2" ] && [ -e "$pending_file" ] && is_base "$2"; then
		found=0
		grep -v "^$1 " "$pending_file" >"$tmp/pending.left" || found=$?
		[ "$found" -le 1 ] || die "cannot read $pending_file"
		save_pending
	fi
	unlock
}

# Succeeds when commit $1 is still the recorded copy: `rm`, or another copy,
# may have changed that since it was read. The lock is held.
is_base() {
	sent=
	[ ! -e "$base_file" ] || IFS= read -r sent <"$base_file" || sent=
	[ "$sent" = "$1" ]
}

# `rm` deletes the peck on the server first and the records here after, with no
# lock across the ssh. A `run` that starts meanwhile makes another peck and
# writes records of its own, so only what this `rm` saw ages out.
forget_records() {
	make_tmp
	: >"$tmp/saw.base" && : >"$tmp/saw.pending" || die 'cannot write a temporary file'
	lock
	[ ! -e "$base_file" ] || cat -- "$base_file" >"$tmp/saw.base" || die "cannot read $base_file"
	[ ! -e "$pending_file" ] || cat -- "$pending_file" >"$tmp/saw.pending" ||
		die "cannot read $pending_file"
	unlock

	remote rm "$id" </dev/null || remote_failed $?

	lock
	forget_locked
	unlock
}

# What forget_records keeps once the peck is gone on the server: every copy noted
# since, as that is another peck's. The lock is held.
forget_locked() {
	added=
	if [ -e "$pending_file" ]; then
		: >"$tmp/pending.left" || die 'cannot write a temporary file'
		while IFS=' ' read -r sent tree_sent; do
			[ -n "$sent" ] || continue
			cat -- "$tmp/saw.base" "$tmp/saw.pending" | grep -q "^$sent" && continue
			added=yes
			printf '%s %s\n' "$sent" "$tree_sent" >>"$tmp/pending.left" || die 'cannot write a temporary file'
		done <"$pending_file"
		save_pending
	fi

	: >"$tmp/now.base" || die 'cannot write a temporary file'
	[ ! -e "$base_file" ] || cat -- "$base_file" >"$tmp/now.base" || die "cannot read $base_file"
	if ! cmp -s "$tmp/saw.base" "$tmp/now.base"; then
		# A newer run settled: its base, trees and applied are its own.
		return 0
	fi
	if [ -s "$tmp/saw.base" ]; then
		rm -f -- "$base_file" "$trees_file" "$applied_file" || die "cannot remove $base_file"
	elif [ -z "$added" ]; then
		# No base before or now, and no copy on its way.
		rm -f -- "$trees_file" "$applied_file" || die "cannot remove $trees_file"
	fi
}

# Sets is_new and peck_base from the one-line answer of `peck open`, or fails.
parse_open() {
	lines=$(wc -l <"$1") || return 1
	[ "$((lines))" -eq 1 ] || return 1
	IFS= read -r answer <"$1" || return 1
	size=$(wc -c <"$1") || return 1
	(
		LC_ALL=C
		[ "$((size))" -eq "$((${#answer} + 1))" ]
	) || return 1
	case $answer in
	'{"id":"'"$id"'","new":true,"state":"'*'"}')
		is_new=true
		state=${answer#'{"id":"'"$id"'","new":true,"state":"'}
		;;
	'{"id":"'"$id"'","new":false,"state":"'*'"}')
		is_new=false
		state=${answer#'{"id":"'"$id"'","new":false,"state":"'}
		;;
	*) return 1 ;;
	esac
	state=${state%'"}'}
	# A server from before receipts sends no base.
	peck_base=
	case $state in
	*'","base":"'*)
		peck_base=${state#*'","base":"'}
		state=${state%%'","base":"'*}
		;;
	esac
	case $peck_base in
	*[!0-9a-f]*) return 1 ;;
	esac
	case $state in
	'' | *[\"\\]* | *[[:cntrl:]]*) return 1 ;;
	esac
}

# Opens the peck. Sets is_new (it still needs a copy of the repo) and peck_base.
open_peck() {
	remote open "$id" </dev/null >"$tmp/open" || remote_failed $?
	parse_open "$tmp/open" || die 'unexpected answer from the server to peck open'
}

# run [prompt]
cmd_run() {
	repo_id
	make_tmp
	# Fail on an unsupported repo before a peck exists.
	[ -e "$base_file" ] || check_repo

	open_peck
	if [ "$is_new" = true ]; then
		snapshot
		# Every commit we try to send is noted with its tree, so that the record
		# survives a copy that arrives while the answer is lost.
		lock
		printf '%s %s\n' "$snap" "$tree" >>"$pending_file" || die "cannot write $pending_file"
		# A new peck holds none of what an earlier one of this name was given.
		rm -f -- "$applied_file" || die "cannot remove $applied_file"
		unlock
		# The server's verdict is shown only if the peck ends up empty. Anything
		# ssh itself says is shown at once, on the user's stderr kept as 4.
		exec 4>&2
		if remote put "$id" <"$tmp/send.bundle" >/dev/null 2>"$tmp/put.err"; then
			settle_sent
		else
			# The server keeps two copies from mixing. If the peck now has
			# work, another run (or this one, unanswered) finished the copy.
			# Noted first, as this look can be lost too.
			lock
			note_sent
			unlock
			open_peck
			if [ "$is_new" = true ]; then
				plain <"$tmp/put.err" >&2
				say 'copying the repo failed, so Claude was not started. Run `pelican run` to try again.'
				exit 1
			fi
			if [ "$peck_base" = "$snap" ]; then
				settle_sent
			else
				settle "$peck_base"
				drop_refused "$snap" "$peck_base"
			fi
		fi
	elif [ ! -e "$pending_file" ] && [ ! -e "$base_file" ]; then
		say "no record of what was sent to peck $id; diff and apply will not work from here."
	else
		settle "$peck_base"
		note_older_copy
	fi
	cleanup

	say "press Ctrl-] to leave Claude's screen. It keeps working; \`pelican run\` brings you back."

	if [ $# -eq 0 ]; then
		remote live "$id"
	else
		remote live "$id" -- "$1"
	fi
	status=$?
	if [ "$status" -eq 255 ] && [ -n "$dest" ]; then
		say 'connection lost. Claude keeps running; run `pelican run` to reconnect.'
		exit 1
	fi
	[ "$status" -eq 0 ] || remote_failed "$status"
}

# Gets the peck's work into refs/peck/<id>, a name `git merge pelican/<id>`
# cannot mean. Sets base and tip. It is unpacked and checked in a throwaway
# repo first; only then fetched into the user's.
fetch_result() {
	repo_id
	[ -e "$pending_file" ] || [ -e "$base_file" ] ||
		die 'nothing was sent from this repo to this server; run `pelican run` first'
	make_tmp
	got=$tmp/result.bundle
	remote get "$id" </dev/null >"$got" || remote_failed $?

	bad='the server returned a bad bundle'
	IFS= read -r magic <"$got" || die "$bad"
	case $magic in
	'# v2 git bundle' | '# v3 git bundle') ;;
	*) die "$bad" ;;
	esac
	LC_ALL=C sed -n -e '/^$/q' -e '/^-/p' "$got" >"$tmp/needs" || die "$bad"
	[ ! -s "$tmp/needs" ] || die "$bad: it is not self-contained"

	format=$(g rev-parse --show-object-format) || die 'cannot read the object format'
	quarantine=$tmp/quarantine.git
	git init -q --bare --template= "--object-format=$format" "$quarantine" || die 'cannot create a temporary repository'
	quiet_git --git-dir="$quarantine" bundle list-heads "$got" >"$tmp/heads" || die "$bad"
	lines=$(wc -l <"$tmp/heads") || die "$bad"
	[ "$((lines))" -eq 1 ] || die "$bad: unexpected refs"
	IFS=' ' read -r tip ref <"$tmp/heads" || die "$bad"
	[ "$ref" = refs/heads/pelican ] || die "$bad: unexpected refs"
	case $tip in
	'' | *[!0-9a-f]*) die "$bad" ;;
	esac
	quiet_git --git-dir="$quarantine" fetch -q --no-tags --no-recurse-submodules --no-write-fetch-head \
		--no-auto-maintenance "$got" refs/heads/pelican:refs/heads/pelican || die "$bad"
	kind=$(quiet_git --git-dir="$quarantine" cat-file -t "$tip") || die "$bad"
	[ "$kind" = commit ] || die "$bad: not a commit"
	# The recorded base, or else whichever unanswered copy the work builds on.
	lock
	cat -- "$base_file" "$pending_file" >"$tmp/bases" 2>/dev/null
	unlock
	base=
	while IFS=' ' read -r sent _; do
		case $sent in
		'' | *[!0-9a-f]*) die "the record of what was sent is damaged; see $base_file" ;;
		esac
		if safe_git --git-dir="$quarantine" merge-base --is-ancestor "$sent" "$tip" 2>/dev/null; then
			base=$sent
			break
		fi
	done <"$tmp/bases"
	[ -n "$base" ] || die 'the returned work does not build on what was sent'

	if g symbolic-ref -q "refs/peck/$id" >/dev/null; then
		die "refs/peck/$id is a symbolic ref; remove it first"
	fi
	quiet_git fetch -q --no-tags --no-prune --no-recurse-submodules --no-write-fetch-head \
		--no-auto-maintenance --refmap= "$quarantine" "+refs/heads/pelican:refs/peck/$id" ||
		die 'could not fetch the returned work'
	fetched=$(g rev-parse -q --verify "refs/peck/$id") || die 'could not fetch the returned work'
	[ "$fetched" = "$tip" ] || die 'could not fetch the returned work'
	returned=$(g rev-parse -q --verify "$tip^{tree}") || die 'could not fetch the returned work'
	lock
	settle_locked "$base"
	# The tree belongs to the records only while they are still of this copy.
	if [ -s "$trees_file" ] && is_base "$base"; then
		note_tree "$returned"
	fi
	unlock
}

# A terminal gets the diff with control characters replaced, in the user's
# pager. A pipe gets the exact bytes, so that it stays a patch.
show_diff() {
	fetch_result
	if [ ! -t 1 ]; then
		quiet_git diff --no-ext-diff --no-textconv --submodule=short "$base" "$tip" -- || exit 1
		cleanup
		return
	fi
	quiet_git diff --no-color --no-ext-diff --no-textconv --submodule=short "$base" "$tip" -- >"$tmp/diff" ||
		exit 1
	pager=$(g var GIT_PAGER) || pager=
	plain <"$tmp/diff" | LESS=${LESS-FRX} LV=${LV--c} sh -c "${pager:-cat}"
}

# Sets apply to the commit to put on the branch: the fetched work, or a join of
# it onto the last apply. Claude's work is usually uncommitted, so each apply
# wraps the whole work tree in one commit on top of the copy that was sent, and
# without joining, a second apply would be a sibling of the first and collide
# with the work the user already merged. Sets last to what the applied file
# holds, if it is still there.
work_to_apply() {
	apply=$tip
	last=
	[ ! -e "$applied_file" ] || IFS= read -r last <"$applied_file" || last=
	[ -z "$last" ] && return 0
	if ! g cat-file -e "$last^{commit}" 2>/dev/null; then
		last=
		return 0
	fi
	[ "$last" != "$tip" ] || return 0
	g merge-base --is-ancestor "$last" "$tip" 2>/dev/null && return 0
	tree=$(g rev-parse -q --verify "$tip^{tree}") || die 'could not read the returned work'
	# Nothing new: the last apply already holds the work the peck returns.
	# Only ancestry decides this. A commit that merely matches an earlier
	# snapshot in tree and parents is Claude's own commit, and dropping it
	# would drop work from the branch.
	if g merge-base --is-ancestor "$tip" "$last" 2>/dev/null &&
		[ "$(g rev-parse -q --verify "$last^{tree}")" = "$tree" ]; then
		apply=$last
		return 0
	fi
	# One commit with the fetched work's tree, on top of the last apply, so the
	# branch keeps moving forward. Both dates come from the fetched commit, so
	# the same inputs give the same id.
	when=$(quiet_git log -1 --format=%cd --date=raw "$tip") || die 'could not read the returned work'
	apply=$(GIT_AUTHOR_NAME=Pelican GIT_AUTHOR_EMAIL=pelican@localhost \
		GIT_COMMITTER_NAME=Pelican GIT_COMMITTER_EMAIL=pelican@localhost \
		GIT_AUTHOR_DATE=$when GIT_COMMITTER_DATE=$when \
		g commit-tree "$tree" -p "$tip" -p "$last" -m 'pelican: work since the last apply') ||
		die 'could not record the work on top of the last apply'
}

# Succeeds when a worktree is using branch $1: it has that branch checked out,
# or it is rebasing or bisecting it, which git records in the worktree's git
# directory and shows as a detached worktree. Those directories are read where
# the repository keeps them, so a worktree whose own directory is away still
# counts. Read-only, so it cannot undo a move someone made since the branch was
# read. Refuses the move when it cannot tell.
branch_in_use() {
	want=${1#refs/heads/}
	g worktree list --porcelain >"$tmp/worktrees" || die 'cannot list the worktrees'
	grep -qxF "branch refs/heads/$want" "$tmp/worktrees" && return 0
	common=$(g rev-parse --git-common-dir) || die 'cannot find the git directory'
	linked=$common/worktrees
	if [ -e "$linked" ]; then
		[ -d "$linked" ] && [ -r "$linked" ] && [ -x "$linked" ] || in_use_unknown "$linked"
	fi
	# The main worktree's git directory, then each linked worktree's.
	for dir in "$common" "$linked"/* "$linked"/.[!.]*; do
		# A pattern that matched nothing.
		[ -e "$dir" ] || continue
		[ -d "$dir" ] && [ -r "$dir" ] && [ -x "$dir" ] && [ -f "$dir/HEAD" ] || in_use_unknown "$dir"
		for name in HEAD rebase-merge/head-name rebase-apply/head-name BISECT_START; do
			state=${name%/*}
			[ "$state" = "$name" ] || [ ! -e "$dir/$state" ] || [ -x "$dir/$state" ] || in_use_unknown "$dir/$state"
			[ -e "$dir/$name" ] || continue
			held=
			[ -f "$dir/$name" ] || in_use_unknown "$dir/$name"
			{ IFS= read -r held <"$dir/$name"; } 2>/dev/null || [ -n "$held" ] || in_use_unknown "$dir/$name"
			case $held in
			"ref: refs/heads/$want" | "refs/heads/$want" | "$want") return 0 ;;
			esac
		done
	done
	return 1
}

in_use_unknown() {
	die "cannot tell whether a worktree is using the branch, so it was not moved: cannot read $1"
}

# Creates or moves forward branch pelican/<id> to the returned work, and changes
# nothing else. It moves only a branch that is where the last apply left it, or
# whose commits the new work already holds.
apply_result() {
	fetch_result
	branch=pelican/$id
	ref=refs/heads/$branch
	exists="branch $branch already exists; rename it (git branch -m $branch NEW-NAME) and run \`pelican apply\` again"
	if g symbolic-ref -q "$ref" >/dev/null; then
		die "$exists"
	fi
	# From reading what the last apply made to writing what this one did.
	lock
	is_base "$base" || die 'the peck was removed or copied anew while its work was fetched; run `pelican apply` again'
	work_to_apply
	if old=$(g rev-parse -q --verify "$ref"); then
		if [ "$old" != "$apply" ]; then
			[ "$old" = "$last" ] || g merge-base --is-ancestor "$old" "$apply" 2>/dev/null || die "$exists"
			# A worktree using the branch keeps its own branch. Asking costs
			# nothing; a write here would reset a move made since the read.
			branch_in_use "$ref" &&
				die "branch $branch is checked out; switch away from it, then run \`pelican apply\` again"
			# The compare-and-swap is the only branch write: if someone moved
			# the branch since the read, this fails and their commit stays.
			g update-ref --no-deref "$ref" "$apply" "$old" || die "could not move branch $branch"
		fi
	else
		# Creating a branch that is checked out but unborn would change that worktree.
		branch_in_use "$ref" && die "branch $branch is checked out; switch away from it first"
		if ! g update-ref --no-deref "$ref" "$apply" ''; then
			old=$(g rev-parse -q --verify "$ref") || die "could not create branch $branch"
			[ "$old" = "$apply" ] || die "$exists"
		fi
	fi
	save_line "$applied_file" "$apply" || die "cannot write $applied_file"
	unlock
	printf 'git switch %s\n' "$branch"
}

# Succeeds when $1 is a port: 1 to 65535.
is_port() {
	case $1 in
	'' | 0* | ??????* | *[!0123456789]*) return 1 ;;
	esac
	[ "$1" -le 65535 ]
}

# Checks that $url is one preview link for this peck and nothing else. Sets port
# to the one to forward for a localhost link, or to empty for an https link.
parse_preview() {
	(
		LC_ALL=C
		case $url in
		*[!A-Za-z0-9:/.#_-]*) exit 1 ;;
		esac
	) || return 1
	case $url in
	*'/.pelican/login#'*) ;;
	*) return 1 ;;
	esac
	case ${url#*'/.pelican/login#'} in
	'' | *[!0123456789abcdef]*) return 1 ;;
	esac
	origin=${url%%'/.pelican/login#'*}
	port=
	case $origin in
	"https://$id.preview."*)
		case ${origin#"https://$id.preview."} in
		'' | *[:/#_]*) return 1 ;;
		esac
		;;
	"http://$id-"*.localhost:*)
		random=${origin#"http://$id-"}
		port=${random#*.localhost:}
		case ${random%%.localhost:*} in
		'' | *[!0123456789abcdef]*) return 1 ;;
		esac
		is_port "$port" || return 1
		;;
	*) return 1 ;;
	esac
}

# preview [port]: a one-time link to the dev server in this repo's peck. The
# link holds a token. An https one is ready to open. A localhost one leads to the
# server's own loopback, so from a laptop the same port is forwarded over ssh.
cmd_preview() {
	repo_id
	make_tmp
	remote preview "$id" "$@" </dev/null >"$tmp/preview" || remote_failed $?
	bad='unexpected answer from the server to peck preview'
	url=
	IFS= read -r url <"$tmp/preview" || die "$bad"
	lines=$(wc -l <"$tmp/preview") || die "$bad"
	size=$(wc -c <"$tmp/preview") || die "$bad"
	(
		LC_ALL=C
		[ "$((lines))" -eq 1 ] && [ "$((size))" -eq "$((${#url} + 1))" ]
	) || die "$bad"
	parse_preview || die "$bad"
	cleanup
	printf '%s\n' "$url"
	[ -n "$dest" ] && [ -n "$port" ] || return 0
	say "leave this running while you look; Ctrl-C closes it."
	# This process becomes the tunnel, so nothing is left behind when it ends.
	# It shares no connection: closing it must close the forward.
	exec ssh -NT -o ExitOnForwardFailure=yes -o ControlMaster=no -o ControlPath=none \
		-L "127.0.0.1:$port:127.0.0.1:$port" -- "$dest"
}

login() {
	valid_destination "$1" || die 'invalid destination; use user@host or a name from your ssh config'
	dest=$1
	make_tmp
	remote list --json </dev/null >"$tmp/list" || remote_failed $?
	IFS= read -r answer <"$tmp/list" || answer=
	case $answer in
	'[]' | '[{"id":"'*'}]') ;;
	*) die "unexpected answer from pelican on $dest; login not saved" ;;
	esac
	file=$(config_file)
	save_line "$file" "$dest" || die "cannot write $file"
	printf 'logged in to %s\n' "$dest"
}

main() {
	[ $# -gt 0 ] || usage
	verb=$1
	shift
	case $verb in
	login)
		[ $# -eq 1 ] || usage
		login "$1"
		return
		;;
	logout)
		[ $# -eq 0 ] || usage
		file=$(config_file)
		rm -f -- "$file" || die "cannot remove $file"
		return
		;;
	run) [ $# -le 1 ] || usage ;;
	diff | apply | list | rm) [ $# -eq 0 ] || usage ;;
	allow) [ $# -le 1 ] || usage ;;
	preview) [ $# -eq 0 ] || { [ $# -eq 1 ] && is_port "$1"; } || usage ;;
	# A laptop with this script installed as `pelican` and no login lands here.
	peck) die 'not logged in; run: pelican login <destination>' ;;
	*) usage ;;
	esac

	load_login
	case $verb in
	run) cmd_run "$@" ;;
	diff) show_diff ;;
	apply) apply_result ;;
	preview) cmd_preview "$@" ;;
	list) remote list </dev/null || remote_failed $? ;;
	rm)
		repo_id
		forget_records
		;;
	allow)
		repo_id
		remote allow "$id" "$@" </dev/null || remote_failed $?
		;;
	esac
}

main "$@"
