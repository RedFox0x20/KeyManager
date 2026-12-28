#!/usr/bin/env bash
# Opens each window that asks a question, one after the other, with sample
# text. Uses no keys. What you type is thrown away.
#
#   scripts/test-prompts.sh [approve|passphrase|pin|touch]...
#
# Each window should be small, in the centre, and show all of its text.
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_display

[ $# -gt 0 ] || set -- approve passphrase pin touch
for name in "$@"; do
  case $name in
    approve)
      question='{"Approve":{"key":"somebody@example.org","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","purpose":{"signature":"git"},"program":"test-prompts","forwarded":false,"remember":null}}'
      ;;
    passphrase) question='{"Passphrase":"somebody@example.org"}' ;;
    pin) question='{"Pin":"Enter PIN for ED25519-SK key /home/somebody/.ssh/id_ed25519_sk:"}' ;;
    touch) question='{"Touch":"Confirm user presence for key ED25519-SK"}' ;;
    *) fail "unknown window: $name" ;;
  esac
  echo -n "$name: "
  if "$keymanager" agent ask <<<"$question" >/dev/null; then
    echo "answered"
  else
    echo "refused or closed"
  fi
done
