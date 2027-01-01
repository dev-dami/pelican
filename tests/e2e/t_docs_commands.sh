#!/usr/bin/env bash
# Process hygiene: no kill by name on this shared host.
. "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/safe.sh"
# docs: every `pelican ...` command line in a code block of README.md,
# docs/INSTALL.md and docs/GUIDE.md names a command this binary has.
#
#   PELICAN=/path/to/pelican bash tests/e2e/t_docs_commands.sh
#
# Nothing here is handed to a shell and nothing is run against a daemon: the
# docs describe pecks, whose commands need a laptop login, a repo or a server,
# so what this checks is that each documented command exists. Every line of a
# code block (``` and ```sh alike) is read, with a leading "$ " prompt and a
# trailing "# comment" taken off. `pelican` must be a command there: the first
# word, or the word after an `ssh [opts] <destination>` (a line the laptop
# runs). A line that only uses the name -- `cd pelican`,
# `systemctl enable --now pelican`, `rm ~/.local/bin/pelican`,
# `git switch pelican/<peck>` -- is not a command and is skipped.
#
# A documented line's command path is its first word, plus the second when the
# first is a group (proc, session, port, config, image, checkpoint). The path
# is real when `pelican help <path>` prints a usage line, or when the group's
# own usage names the subcommand; a flag in command position must be a usage
# request. Two commands that do not exist are put through the same checker
# first: a checker that accepts everything fails the test.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PELICAN="${PELICAN:-$repo/zig-out/bin/pelican}"
[[ -x "$PELICAN" ]] || { echo "t_docs: no binary at $PELICAN" >&2; exit 2; }

# fail WHY: report the line and stop.
fail() { echo "FAIL: $*"; exit 1; }

# ---- the documented lines: FILE<TAB>LINE, from code blocks only ----
lines="$(awk '
  FNR == 1 { blk = 0 }
  /^[[:space:]]*```/ { blk = !blk; next }
  !blk { next }
  {
    line = $0
    sub(/[ \t]+#.*$/, "", line)
    sub(/^[ \t]+/, "", line)
    sub(/[ \t]+$/, "", line)
    if (line != "") print FILENAME ":" FNR "\t" line
  }' "$repo/README.md" "$repo/docs/INSTALL.md" "$repo/docs/GUIDE.md")"

groups=" proc session port config image checkpoint "

# real PATH...: this binary's help or usage names the command.
real() {
  local w1="$1" w2="${2:-}" out
  if [[ -n "$w2" && "$groups" == *" $w1 "* ]]; then
    if out="$("$PELICAN" help "$w1" "$w2" 2>&1)" && grep -q '^Usage: pelican' <<<"$out"; then return 0; fi
    out="$("$PELICAN" help "$w1" 2>&1)" || return 1
    grep -qE "(^|[^a-z0-9_-])$w2([^a-z0-9_-]|$)" <<<"$out"
    return
  fi
  out="$("$PELICAN" help "$w1" 2>&1)" && grep -q '^Usage: pelican' <<<"$out"
}

# The checker must reject what the binary does not have, and accept what it
# does: otherwise "every line is real" below would mean nothing.
real run || fail "the checker does not accept 'pelican run', which exists"
real frobnicate && fail "the checker accepts 'pelican frobnicate', which does not exist"
real image bogus && fail "the checker accepts 'pelican image bogus', which does not exist"
real proc bogus && fail "the checker accepts 'pelican proc bogus', which does not exist"

# cmdwords LINE: set CW to the argv after `pelican`, or return 1 when the line
# does not use pelican as a command.
CW=()
cmdwords() {
  local IFS=$' \t' i w
  local -a W
  read -r -a W <<<"$1"
  ((${#W[@]})) || return 1
  [[ ${W[0]} == '$' ]] && W=("${W[@]:1}")
  for ((i = 0; i < ${#W[@]}; i++)); do
    w="${W[i]##*/}"
    [[ "$w" == pelican ]] || continue
    if [[ $i -eq 0 ]]; then CW=("${W[@]:1}"); return 0; fi
    # A laptop line: `ssh [-t] root@vps pelican ...`, the host at W[i-1].
    if [[ "${W[0]##*/}" == ssh && $i -ge 2 && "${W[i - 1]}" != -* ]]; then CW=("${W[@]:i+1}"); return 0; fi
    return 1
  done
  return 1
}

# ---- every documented command line names a real command ----
total=0
for doc in README.md docs/INSTALL.md docs/GUIDE.md; do
  n=0
  while IFS= read -r entry; do
    [[ -n "$entry" ]] || continue
    where="${entry%%$'\t'*}"
    text="${entry#*$'\t'}"
    [[ "$where" == "$repo/$doc:"* ]] || continue
    cmdwords "$text" || continue
    ((${#CW[@]})) || fail "$where: 'pelican' with no command after it: $text"
    w1="${CW[0]}" w2="${CW[1]:-}"
    w2="${w2%%[=]*}"   # `--model=x` and `--model x` are the same flag
    if [[ "$w1" == -* ]]; then
      # A flag in command position asks for usage, and nothing else.
      out="$("$PELICAN" "$w1" 2>&1)" || fail "$where: 'pelican $w1' exits non-zero: $out"
      grep -q '^Usage: pelican' <<<"$out" || fail "$where: 'pelican $w1' prints no usage: $out"
    else
      [[ "$w2" == -* ]] && w2=""
      real "$w1" "$w2" || fail "$where: 'pelican $w1${w2:+ $w2}' is not a command of this binary: $text"
    fi
    n=$((n + 1))
  done <<<"$lines"
  case "$doc" in
  README.md) min=5 ;;
  docs/INSTALL.md) min=20 ;;
  docs/GUIDE.md) min=1 ;;
  esac
  [[ $n -ge $min ]] || fail "$doc: found $n pelican command lines, expected at least $min"
  echo "ok - $doc: $n documented pelican command lines, all real"
  total=$((total + n))
done
echo "docs commands: ok ($total lines)"
