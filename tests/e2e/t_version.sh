#!/usr/bin/env bash
# Smoke: `pelican version` prints "pelican <semver>" and exits 0.
set -euo pipefail
out="$("$PELICAN" version)"
[[ "$out" =~ ^pelican\ [0-9]+\.[0-9]+\.[0-9]+ ]] || { echo "unexpected: $out"; exit 1; }
