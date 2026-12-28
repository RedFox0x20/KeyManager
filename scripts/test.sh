#!/usr/bin/env bash
# Runs the tests exactly as CI does. Use it inside `nix develop`.
#
#   scripts/test.sh [all-features|default|command-line|platform]...
#
# Without arguments it runs all suites. The first three cover every set of
# features the program can have; a new feature needs a suite here and a line in
# lint.sh. The last is what CI runs on each operating system.
#
# The suites share target/debug/keymanager, so do not run two at the same time
# unless each has its own CARGO_TARGET_DIR.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# As in CI, there is no desktop, no agent and no terminal that could ask.
unset DISPLAY WAYLAND_DISPLAY WAYLAND_SOCKET SSH_AUTH_SOCK

failed=()
child=
# The tests are in a session of their own, which Ctrl+C does not reach.
trap '[ -z "$child" ] || kill -- "-$child" 2>/dev/null; exit 130' INT TERM

run() {
  echo "==> $suite: cargo test $*"
  if [ "$(uname)" = Linux ]; then
    setsid cargo test --locked --no-fail-fast "$@" </dev/null &
    child=$!
    wait "$child" || failed+=("$suite")
    child=
  else
    cargo test --locked --no-fail-fast "$@" </dev/null || failed+=("$suite")
  fi
}

[ $# -gt 0 ] || set -- all-features default command-line platform
for suite in "$@"; do
  case $suite in
    all-features) run --workspace --all-features ;;
    default) run --package keymanager ;;
    command-line) run --package keymanager --no-default-features ;;
    platform)
      # Reference tools vary between systems, and many are too old for
      # post-quantum keys, so the checks that need them are left out.
      previous=${KM_REQUIRE_INTEROP-}
      export KM_REQUIRE_INTEROP=0
      run --workspace --lib --bins
      run --package keymanager --test '*'
      if [ -n "$previous" ]; then KM_REQUIRE_INTEROP=$previous; else unset KM_REQUIRE_INTEROP; fi
      ;;
    *)
      echo "error: unknown suite: $suite" >&2
      exit 2
      ;;
  esac
done

if [ ${#failed[@]} -gt 0 ]; then
  echo "error: failed: ${failed[*]}" >&2
  exit 1
fi
