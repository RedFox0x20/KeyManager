#!/usr/bin/env bash
# Signs a commit that is not kept, with the key and program that git is set up
# to use, and lets git check it. A passphrase is asked for in a window.
#
#   scripts/test-git-signing.sh
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_display

"$keymanager" git status
echo
KEYMANAGER_PROMPT=window "$keymanager" git test
