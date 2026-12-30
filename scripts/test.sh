#!/usr/bin/env bash
# Runs the tests exactly as CI does. Use it inside `nix develop`.
#
#   scripts/test.sh [all-features|default|command-line|platform]...
#
# The first suite runs every test. The next two are for the other sets of
# features that the program can have, and leave out the tests for which these
# make no difference; a new feature needs a suite here and a line in lint.sh.
# Without arguments these three run. The last is what CI runs on each operating
# system, and has nothing that the first one lacks.
#
# The suites share target/debug/keymanager, so do not run two at the same time
# unless each has its own CARGO_TARGET_DIR.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# As in CI, there is no desktop, no agent and no terminal that could ask.
unset DISPLAY WAYLAND_DISPLAY WAYLAND_SOCKET SSH_AUTH_SOCK

# Tests add a line for each check that they skip, usually because a reference
# tool is missing or too old.
KM_SKIPPED=$(mktemp)
export KM_SKIPPED

failed=()
child=
# The tests are in a session of their own, which Ctrl+C does not reach.
trap 'rm -f "$KM_SKIPPED"' EXIT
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

# The features change the window and how the program asks questions.
by_features=(--bins --test cli --test cli_agent --test cli_agent_start --test cli_git --test cli_gpg)

[ $# -gt 0 ] || set -- all-features default command-line
for suite in "$@"; do
  case $suite in
    all-features) run --workspace --all-features ;;
    default) run --package keymanager "${by_features[@]}" ;;
    command-line) run --package keymanager --no-default-features "${by_features[@]}" ;;
    platform)
      # Most tools of Git for Windows expect other paths than our programs do.
      [ "${OS-}" != Windows_NT ] || export KM_REQUIRE_INTEROP=0
      run --workspace --lib --bins
      run --package keymanager --test '*'
      ;;
    *)
      echo "error: unknown suite: $suite" >&2
      exit 2
      ;;
  esac
done

if [ -s "$KM_SKIPPED" ]; then
  echo "warning: these tests passed without their checks:"
  sort "$KM_SKIPPED" | uniq -c
  echo "warning: $(wc -l <"$KM_SKIPPED") checks were skipped"
fi
if [ ${#failed[@]} -gt 0 ]; then
  echo "error: failed: ${failed[*]}" >&2
  exit 1
fi
