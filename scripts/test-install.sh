#!/usr/bin/env bash
# Shows which copy of Key Manager is in use, and which one git signs with.
# Changes nothing.
#
#   scripts/test-install.sh
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

used=$(readlink -f "$keymanager")
echo "Key Manager: $used"
"$keymanager" health
echo

signer=$(git config --global --get gpg.program || true)
[ -n "$signer" ] || fail "gpg.program is not set, so git does not sign with Key Manager"
found=$(command -v "$signer") || fail "git signs with $signer, which does not exist"
found=$(readlink -f "$found")
echo "Git signs with: $found"
[ "$(dirname "$found")" = "$(dirname "$used")" ] ||
  fail "git uses another copy; see \`keymanager git setup --help\`"
echo "Git uses the same copy."
