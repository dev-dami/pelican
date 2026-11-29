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
# A symlink (with or without a trailing slash) is never replaced.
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

# Normalise: absolute, no trailing slashes, no . or .. components.
[[ "$out" == /* ]] || out="$PWD/$out"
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

if [[ -L "$out" ]]; then
  die "refusing $out: it is a symbolic link"
elif [[ -e "$out" ]]; then
  if (( ! explicit )); then
    case "$out/" in
      "$repo/dist/"*) ;;
      *) die "refusing to replace existing $out: pass it with --out, or use a path below $repo/dist/" ;;
    esac
  fi
  trusted_chain "$out"
  [[ "$(stat -c %u "$out")" == "$me" ]] || die "refusing to replace $out: not owned by uid $me"
  [[ -f "$out/$marker" && ! -L "$out/$marker" ]] \
    || die "refusing to replace $out: not made by stage.sh (no $marker)"
fi

tmp="$(mktemp -d "$parent/.pelican-stage.XXXXXX")"
old=""
trap 'rm -rf "$tmp"; if [[ -n "$old" ]]; then rm -rf "$old"; fi' EXIT
mkdir "$tmp/bin"
: >"$tmp/$marker"
install -m 0755 "$bin" "$tmp/bin/pelican"
install -m 0755 "$pkg/install.sh" "$tmp/install.sh"
for f in pelican.toml pelican.service pelican-user.service LICENSE README; do
  install -m 0644 "$pkg/$f" "$tmp/$f"
done
chmod 0755 "$tmp" "$tmp/bin"

if [[ -e "$out" ]]; then
  old="$(mktemp -d "$parent/.pelican-old.XXXXXX")"
  mv -T "$out" "$old/tree"
fi
mv -T "$tmp" "$out"
echo "$out"
