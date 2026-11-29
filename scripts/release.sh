#!/usr/bin/env bash
# Build release tarballs: static musl ReleaseSmall for x86_64 and aarch64.
#
#   scripts/release.sh [--out DIR] [--arch "x86_64 aarch64"]
#
# Produces <out>/current/pelican-<ver>-<arch>-linux.tar.gz and
# <out>/current/sha256sums. Default out dir: dist/ in the repo. Fails if any
# unpacked tree is over the 300 MB size gate (the app is about 1 MB).
# Each run writes a new, never-rewritten generation dir
# <out>/generations/<ver>-<commit>-<utc time>-<id>/ and then switches the
# <out>/current symlink to it in one rename, so tarballs and sha256sums seen
# through current always come from the same build.
set -euo pipefail
umask 022
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$repo/dist"
arches="x86_64 aarch64"
# bytes, the "under 300MB" goal; PELICAN_SIZE_LIMIT overrides (for testing the gate)
limit="${PELICAN_SIZE_LIMIT:-$((300 * 1000 * 1000))}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --arch) arches="$2"; shift 2 ;;
    -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "release.sh: unknown option $1" >&2; exit 64 ;;
  esac
done

command -v zig >/dev/null || { echo "release.sh: zig not found" >&2; exit 1; }
ver="$(sed -n 's/^ *\.version *= *"\(.*\)",.*/\1/p' "$repo/build.zig.zon" | head -n 1)"
[[ -n "$ver" ]] || { echo "release.sh: no .version in build.zig.zon" >&2; exit 1; }
commit="$(git -C "$repo" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
dirty=""
git -C "$repo" diff --quiet HEAD 2>/dev/null || dirty="-dirty"

work="$(mktemp -d "${TMPDIR:-/tmp}/pelican-release-XXXXXX")"
trap 'rm -rf "$work"' EXIT
stage_out="$work/out"
mkdir "$stage_out"
mtime="${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct 2>/dev/null || date +%s)}"

human() { B="$1" awk 'BEGIN { b = ENVIRON["B"] + 0; split("B KiB MiB GiB", u); i = 1; while (b >= 1024 && i < 4) { b /= 1024; i++ } printf "%.1f %s", b, u[i] }'; }

echo "pelican $ver ($commit$dirty)"
printf '%-8s %12s %12s %12s\n' arch binary unpacked tarball
fail=0
tarballs=()
for arch in $arches; do
  case "$arch" in
    x86_64|aarch64) ;;
    *) echo "release.sh: unsupported arch $arch" >&2; exit 64 ;;
  esac
  bin="$work/build-$arch/bin/pelican"
  if [[ -n "${PELICAN_RELEASE_TEST_BIN:-}" && "$arch" == "$(uname -m)" ]]; then
    # Test hook: use this prebuilt binary instead of building; every gate
    # below still runs on it.
    mkdir -p "$work/build-$arch/bin"
    cp "$PELICAN_RELEASE_TEST_BIN" "$bin"
  else
    (cd "$repo" && zig build -Doptimize=ReleaseSmall -Dtarget="$arch-linux-musl" --prefix "$work/build-$arch")
  fi

  # The binary must be a static ELF for the right machine.
  if command -v file >/dev/null; then
    desc="$(file -b "$bin")"
    want="x86-64"; [[ "$arch" == aarch64 ]] && want="aarch64"
    [[ "$desc" == *"$want"* && "$desc" == *"statically linked"* ]] \
      || { echo "release.sh: $arch binary is not a static $want ELF: $desc" >&2; exit 1; }
  fi
  # Where the binary runs (matching host, or qemu binfmt), it must report the
  # version being released. A matching host must be able to run it.
  if [[ "$(uname -m)" == "$arch" ]] || "$bin" version >/dev/null 2>&1; then
    got="$("$bin" version)"
    [[ "$got" == "pelican $ver" ]] \
      || { echo "release.sh: binary says '$got', build.zig.zon says $ver (fix src/cli version)" >&2; exit 1; }
  fi

  name="pelican-$ver-$arch-linux"
  tree="$work/$name"
  bash "$repo/scripts/stage.sh" "$bin" "$tree" >/dev/null
  rm -f "$tree/.pelican-stage"
  printf 'version %s\ncommit %s%s\narch %s\n' "$ver" "$commit" "$dirty" "$arch" >"$tree/BUILD-INFO"
  chmod 0644 "$tree/BUILD-INFO"

  tarball="$stage_out/$name.tar.gz"
  tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner \
    --mode='u+rwX,go+rX,go-w' --mtime="@$mtime" \
    -cf "$work/$name.tar" "$name"
  gzip -n -9 -c "$work/$name.tar" >"$tarball"
  tarballs+=("$(basename "$tarball")")

  # Size gate on the unpacked tree, measured from the tarball itself.
  check="$work/check-$arch"
  mkdir -p "$check"
  tar -C "$check" -xzf "$tarball"
  unpacked="$(du -sb "$check/$name" | cut -f1)"
  binsize="$(stat -c %s "$bin")"
  tarsize="$(stat -c %s "$tarball")"
  printf '%-8s %12s %12s %12s\n' "$arch" "$(human "$binsize")" "$(human "$unpacked")" "$(human "$tarsize")"
  if (( unpacked > limit )); then
    echo "release.sh: SIZE GATE FAILED: $name unpacks to $unpacked bytes (limit $limit)" >&2
    fail=1
  fi
done

echo "size gate: limit $(human "$limit"); $([[ $fail == 0 ]] && echo pass || echo FAIL)"
if [[ $fail != 0 ]]; then
  echo "release.sh: nothing written to $out" >&2
  exit 1
fi

# All gates passed: publish one new generation, then switch the pointer.
# The generation is filled under a temp name, renamed to its final name
# (claimed first with mkdir, so it never replaces anything), and only then
# does "current" move, by renaming a fresh symlink over it. A lock on the out
# dir serialises concurrent releases. Every step checks its own status: no &&
# chains, which set -e does not stop on.
(cd "$stage_out" && sha256sum "${tarballs[@]}" >"$work/sha256sums") || exit 1
mkdir -p "$out/generations" || exit 1
out="$(cd "$out" && pwd)" || exit 1
exec 9<"$out" || { echo "release.sh: cannot open $out to lock it" >&2; exit 1; }
flock -w 300 9 || { echo "release.sh: another release holds the lock on $out" >&2; exit 1; }
[[ ! -e "$out/current" || -L "$out/current" ]] \
  || { echo "release.sh: $out/current exists and is not a symlink; move it away" >&2; exit 1; }
newgen="$(mktemp -d "$out/generations/.new.XXXXXX")" || exit 1
lnk=""
trap 'rm -rf "$work" "$newgen"; if [[ -n "$lnk" ]]; then rm -f "$lnk"; fi' EXIT
for f in "${tarballs[@]}"; do cp "$stage_out/$f" "$newgen/$f" || exit 1; done
cp "$work/sha256sums" "$newgen/sha256sums" || exit 1
chmod 0644 "$newgen"/* || exit 1
chmod 0755 "$newgen" || exit 1
gen="$ver-$commit$dirty-$(date -u +%Y%m%dT%H%M%SZ)-${newgen##*.}"
mkdir "$out/generations/$gen" || { echo "release.sh: generation $gen already exists" >&2; exit 1; }
mv -T "$newgen" "$out/generations/$gen" || { rmdir "$out/generations/$gen"; exit 1; }
newgen=""
lnk="$out/.current.${gen##*-}"
ln -s "generations/$gen" "$lnk" || exit 1
mv -T "$lnk" "$out/current" || exit 1
lnk=""
echo "wrote generation $out/generations/$gen; $out/current points to it:"
for t in "${tarballs[@]}" sha256sums; do echo "  $out/current/$t"; done
