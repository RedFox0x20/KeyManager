# Shared by the scripts that use the program. Source this file.
# shellcheck shell=bash
set -euo pipefail

# The program to test: the installed one, unless KEYMANAGER names another.
keymanager=${KEYMANAGER:-keymanager}

fail() {
  echo "error: $*" >&2
  exit 1
}

command -v "$keymanager" >/dev/null ||
  fail "$keymanager was not found; install it, or set KEYMANAGER to the path of a build"
keymanager=$(command -v "$keymanager")

require_display() {
  [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ] || fail "this test opens windows and needs a desktop"
}
