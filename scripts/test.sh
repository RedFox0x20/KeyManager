#!/usr/bin/env bash
# Runs the tests exactly as CI does. Use it inside `nix develop`.
#
#   scripts/test.sh [all-features|gnupg-2.4|default|command-line|platform]...
#   scripts/test.sh [all-features-app|all-features-crates]...
#
# The first suite runs every test. The second repeats those with GnuPG with
# version 2.4, which many people still have. The next two are for the other sets of
# features that the program can have, and leave out the tests for which these
# make no difference; a new feature needs a suite here and a line in lint.sh.
# Without arguments these four run. The last is what CI runs on each operating
# system, and has nothing that the first one lacks. CI runs the two halves of the
# first one at the same time: the program, and the crates that it consists of.
#
# The suites share target/debug/keymanager, so do not run two at the same time
# unless each has its own CARGO_TARGET_DIR.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# As in CI, there is no desktop, no agent and no terminal that could ask.
unset DISPLAY WAYLAND_DISPLAY WAYLAND_SOCKET SSH_AUTH_SOCK
# macOS and Windows have no such variables, and would open windows.
export KEYMANAGER_NO_WINDOW=1

# Tests add a line for each check that they skip, usually because a reference
# tool is missing or too old.
KM_SKIPPED=$(mktemp)
export KM_SKIPPED

# Most surprises in CI come from another version of one of these.
show_tools() {
  echo "==> reference tools"
  local tool
  for tool in ssh gpg openssl git; do
    echo "$tool: $(command -v "$tool" || echo missing)"
  done
  {
    ssh -V
    echo "keys of OpenSSH: $(ssh -Q key | tr -d '\r' | tr '\n' ' ')"
    gpg --version | sed -n 1p
    openssl version
    git --version
  } 2>&1 || true
}

# GnuPG makes a folder for the sockets of each home that a test has, and leaves it
# there. Those of the last minute can belong to tests that still run elsewhere.
started=$(date +%s)
remove_socket_folders() {
  local place=/run/user/$UID/gnupg
  [ -d "$place" ] || return 0
  find "$place" -mindepth 1 -maxdepth 1 -type d -name 'd.*' -empty \
    -newermt "@$started" ! -mmin -1 -delete || true
}

failed=()
child=
# The tests are in a session of their own, which Ctrl+C does not reach.
trap 'rm -f "$KM_SKIPPED"; remove_socket_folders' EXIT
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

# Whatever calls `gpg`. A new file with such tests needs a place here.
with_gnupg=(--test agent --test gnupg --test card
  --test interop --test interop_lifecycle --test interop_login --test interop_raw
  --test messages --test through_gnupg
  --test cli --test cli_agent_start --test cli_git --test cli_gpg --test cli_message
  --test cli_pgp --test cli_through_gnupg --test offscreen_keys)

gnupg_2_4() {
  if [ -z "${KM_GNUPG_2_4-}" ]; then
    echo "warning: skipped $suite, because KM_GNUPG_2_4 does not name its directory"
    [ "${KM_REQUIRE_INTEROP-}" != 1 ] || failed+=("$suite")
    return
  fi
  local usual=$PATH
  export PATH=$KM_GNUPG_2_4:$PATH
  if [[ $(gpg --version) == "gpg (GnuPG) 2.4."* ]]; then
    run --workspace --all-features "${with_gnupg[@]}"
  else
    echo "error: $KM_GNUPG_2_4 has another version of GnuPG" >&2
    failed+=("$suite")
  fi
  PATH=$usual
}

[ $# -gt 0 ] || set -- all-features gnupg-2.4 default command-line
show_tools
for suite in "$@"; do
  case $suite in
    all-features) run --workspace --all-features ;;
    all-features-app) run --package keymanager --all-features ;;
    all-features-crates) run --workspace --exclude keymanager --all-features ;;
    gnupg-2.4) gnupg_2_4 ;;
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
