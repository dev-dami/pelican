#!/usr/bin/env bash
# Lay out one release tree: the contents of pelican-<ver>-<arch>-linux.tar.gz.
# Usage: scripts/stage.sh <pelican-binary> <out-dir>
# Used by scripts/release.sh and tests/e2e/t_c10_install.sh, so the tested
# layout is the shipped layout.
#
# <out-dir> is replaced only if it is missing, empty, or a tree this script
# made before (it holds the .pelican-stage marker); never a symlink or a
# directory someone else filled. release.sh drops the marker from tarballs.
set -euo pipefail
umask 022
if [[ $# -ne 2 ]]; then
  echo "usage: $0 <pelican-binary> <out-dir>" >&2
  exit 64
fi
bin="$1" out="$2"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pkg="$repo/packaging"
marker=.pelican-stage
[[ -f "$bin" ]] || { echo "stage.sh: no binary at $bin" >&2; exit 1; }
[[ -n "$out" ]] || { echo "stage.sh: empty out-dir" >&2; exit 64; }

if [[ -L "$out" ]]; then
  echo "stage.sh: refusing $out: it is a symbolic link" >&2
  exit 1
elif [[ -e "$out" ]]; then
  real="$(realpath "$out")"
  case "$real" in
    / | "$repo" | "$HOME") echo "stage.sh: refusing to replace $real" >&2; exit 1 ;;
  esac
  if [[ -f "$out/$marker" && ! -L "$out/$marker" ]]; then
    rm -rf "$out"
  elif [[ -d "$out" && -z "$(ls -A "$out")" ]]; then
    rmdir "$out"
  else
    echo "stage.sh: refusing to replace $out: not empty and not made by stage.sh (no $marker)" >&2
    exit 1
  fi
fi
mkdir -p "$out/bin"
: >"$out/$marker"
install -m 0755 "$bin" "$out/bin/pelican"
install -m 0755 "$pkg/install.sh" "$out/install.sh"
for f in pelican.toml pelican.service pelican-user.service LICENSE README; do
  install -m 0644 "$pkg/$f" "$out/$f"
done
chmod 0755 "$out" "$out/bin"
echo "$out"
