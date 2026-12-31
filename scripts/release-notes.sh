#!/usr/bin/env bash
# Prints what CHANGELOG.md says about a version: scripts/release-notes.sh VERSION
# For the next version, use the word Unreleased.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[ $# = 1 ] || { echo "usage: $0 VERSION" >&2; exit 2; }

notes=$(awk -v version="$1" '/^## / { found = $2 == version; next } found' CHANGELOG.md)
if ! grep --quiet '^[^#]' <<<"$notes"; then
  echo "error: CHANGELOG.md says nothing about $1" >&2
  exit 1
fi
# Without the empty lines at the start.
sed '/./,$!d' <<<"$notes"
