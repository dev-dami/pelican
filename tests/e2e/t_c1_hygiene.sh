#!/usr/bin/env bash
# c1 test hygiene: t_c1_config.sh must never delete a temp user it did not
# create. Pre-create ptc1 (only if absent), run the config e2e, and check the
# account survives. Root only; removes only what this run created.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
user=ptc1
created=0
cleanup() { if [[ $created -eq 1 ]]; then userdel "$user" >/dev/null 2>&1 || true; fi; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
if [[ "$(id -u)" -ne 0 ]] || ! command -v useradd >/dev/null; then echo "skip: needs root"; exit 0; fi
if id "$user" >/dev/null 2>&1; then echo "skip: $user exists and is not ours"; exit 0; fi
useradd --no-create-home --shell /usr/sbin/nologin "$user"
created=1
bash "$here/t_c1_config.sh" >/dev/null 2>&1 || true # expected to refuse; must not delete
id "$user" >/dev/null 2>&1 || fail "t_c1_config.sh deleted a pre-existing user $user"
echo ok
