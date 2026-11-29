#!/usr/bin/env bash
# Lay out one release tree: the contents of pelican-<ver>-<arch>-linux.tar.gz.
# Usage: scripts/stage.sh <pelican-binary> <out-dir>
# Used by scripts/release.sh and tests/e2e/t_c10_install.sh, so the tested
# layout is the shipped layout.
set -euo pipefail
if [[ $# -ne 2 ]]; then
  echo "usage: $0 <pelican-binary> <out-dir>" >&2
  exit 64
fi
bin="$1" out="$2"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pkg="$repo/packaging"
[[ -f "$bin" ]] || { echo "stage.sh: no binary at $bin" >&2; exit 1; }

rm -rf "$out"
mkdir -p "$out/bin"
install -m 0755 "$bin" "$out/bin/pelican"
install -m 0755 "$pkg/install.sh" "$out/install.sh"
for f in pelican.toml pelican.service pelican-user.service LICENSE README; do
  install -m 0644 "$pkg/$f" "$out/$f"
done
echo "$out"
