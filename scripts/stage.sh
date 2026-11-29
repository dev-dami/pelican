#!/usr/bin/env bash
# Lay out one release tree: the contents of pelican-<ver>-<arch>-linux.tar.gz.
# Usage: scripts/stage.sh <pelican-binary> <out-dir>
#        scripts/stage.sh <pelican-binary> --out <out-dir>
# Used by scripts/release.sh and tests/e2e/t_c10_install.sh, so the tested
# layout is the shipped layout.
#
# The tree is always built in a fresh mktemp dir next to <out-dir> and renamed
# into place. An existing <out-dir> is replaced only if all of these hold:
#   - it was named with --out, or it is below the repo's dist/;
#   - every directory from / down to it is a real directory owned by root or
#     you, not group/other-writable unless root-owned and sticky (like /tmp);
#   - it is owned by you and holds the .pelican-stage marker this script
#     writes (release.sh drops the marker from tarballs).
# A symlink (with or without a trailing slash) is never replaced, and an
# out-dir that appears after these checks is never moved or deleted: both the
# promotion and the rollback are no-replace renames (mv -T -n, which is
# renameat2 RENAME_NOREPLACE), so they fail if anything is at the name.
# The old tree waits in a backup dir until the new one is in place; if the
# promotion fails it goes back, or, if the name was taken meanwhile, stays in
# the backup dir named in the error.
# No environment variable changes what this script does.
set -euo pipefail
umask 022
usage() { echo "usage: $0 <pelican-binary> [--out] <out-dir>" >&2; exit 64; }
explicit=0
case $# in
  2) bin="$1" out="$2" ;;
  3) [[ "$2" == --out ]] || usage; bin="$1" out="$3" explicit=1 ;;
  *) usage ;;
esac
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pkg="$repo/packaging"
marker=.pelican-stage
me="$(id -u)"
die() { echo "stage.sh: $*" >&2; exit 1; }
[[ -f "$bin" ]] || die "no binary at $bin"
[[ -n "$out" ]] || usage
nl=$'\n'

# Normalise: absolute, no trailing slashes, no . or .. components.
[[ "$out" == /* ]] || out="$PWD/$out"
# Checked after the $PWD join, so a newline in the current directory counts
# too: a newline would cut the chain walk below short (read stops at it).
[[ "$out" != *"$nl"* ]] || die "refusing out-dir with a newline in it"
[[ "$out" == /* ]] || die "refusing out-dir $out: not an absolute path"
while [[ "$out" == */ && "$out" != / ]]; do out="${out%/}"; done
case "$out/" in
  / | */../* | */./*) die "refusing out-dir $out" ;;
esac
case "$out" in
  "$repo" | "$HOME" | "$repo/dist") die "refusing to replace $out" ;;
esac

trusted_dir() {
  local d="$1" u m
  [[ ! -L "$d" ]] || die "refusing $d: it is a symbolic link"
  [[ -d "$d" ]] || die "refusing $d: not a directory"
  read -r u m < <(stat -c '%u %a' "$d")
  [[ "$u" == 0 || "$u" == "$me" ]] || die "refusing $d: owned by uid $u, not root or $me"
  if (( 8#$m & 8#022 )) && { ! (( 8#$m & 8#1000 )) || [[ "$u" != 0 ]]; }; then
    die "refusing $d: group- or other-writable (mode $m) and not a root-owned sticky dir"
  fi
}
# ours DIR: DIR is a stage.sh tree owned by us (sets why on failure).
ours() {
  why=""
  if [[ -L "$1" || ! -d "$1" ]]; then why="not a real directory"
  elif ! (trusted_chain "$1") 2>/dev/null; then why="untrusted path chain"
  elif [[ "$(stat -c %u "$1")" != "$me" ]]; then why="not owned by uid $me"
  elif [[ ! -f "$1/$marker" || -L "$1/$marker" ]]; then why="not made by stage.sh (no $marker)"
  fi
  [[ -z "$why" ]]
}
# trusted_chain DIR: every existing directory from / down to DIR, included.
trusted_chain() {
  local cur="" comp
  trusted_dir /
  IFS=/ read -r -a comps <<<"${1#/}"
  for comp in "${comps[@]}"; do
    [[ -n "$comp" ]] || continue
    cur="$cur/$comp"
    if [[ -e "$cur" || -L "$cur" ]]; then trusted_dir "$cur"; else return 0; fi
  done
}

parent="$(dirname "$out")"
trusted_chain "$parent"
mkdir -p "$parent"
trusted_chain "$parent"

existed=0
if [[ -L "$out" ]]; then
  die "refusing $out: it is a symbolic link"
elif [[ -e "$out" ]]; then
  if (( ! explicit )); then
    case "$out/" in
      "$repo/dist/"*) ;;
      *) die "refusing to replace existing $out: pass it with --out, or use a path below $repo/dist/" ;;
    esac
  fi
  ours "$out" || die "refusing to replace $out: $why"
  existed=1
fi

# nr_rename SRC DST: rename SRC to DST only if nothing is at DST, in one
# syscall. Older mv -n exits 0 when it skips, so success also needs SRC gone.
nr_rename() { mv -T -n "$1" "$2" 2>/dev/null && [[ ! -e "$1" && ! -L "$1" ]]; }

tmp="$(mktemp -d "$parent/.pelican-stage.XXXXXX")"
backup="" promoted=0
cleanup() {
  rm -rf "$tmp"
  [[ -n "$backup" ]] || return 0
  if [[ ! -e "$backup/tree" ]]; then
    rmdir "$backup" 2>/dev/null || true
  elif (( promoted )); then
    rm -rf "$backup"
  elif nr_rename "$backup/tree" "$out"; then
    rmdir "$backup" 2>/dev/null || true
    echo "stage.sh: put the old tree back at $out" >&2
  else
    echo "stage.sh: the old tree is kept at $backup/tree" >&2
  fi
}
trap cleanup EXIT
mkdir "$tmp/bin"
: >"$tmp/$marker"
install -m 0755 "$bin" "$tmp/bin/pelican"
install -m 0755 "$pkg/install.sh" "$tmp/install.sh"
for f in pelican.toml pelican.service pelican-user.service LICENSE README; do
  install -m 0644 "$pkg/$f" "$tmp/$f"
done
chmod 0755 "$tmp" "$tmp/bin"

if (( existed )); then
  # Move the old tree aside, then check that what moved is still the tree
  # validated above; if not, cleanup puts it back.
  backup="$(mktemp -d "$parent/.pelican-old.XXXXXX")"
  mv -T "$out" "$backup/tree" || die "cannot move $out aside"
  ours "$backup/tree" || die "refusing to replace $out: it changed during staging ($why)"
fi
if [[ -e "$out" || -L "$out" ]]; then
  die "refusing $out: something appeared there during staging; left it alone"
fi
nr_rename "$tmp" "$out" || die "could not move the new tree into $out (something there now is left alone)"
promoted=1
echo "$out"
