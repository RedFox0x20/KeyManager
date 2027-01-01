#!/usr/bin/env bash
# Opens each window that asks a question, one after the other, with sample
# text. Uses no keys. What you type is thrown away.
#
#   scripts/test-prompts.sh [NAME]...
#
# Without a name, it opens all of them. The names are below.
#
# Each window should be small, in the centre, and show all of its text.
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_display

[ $# -gt 0 ] || set -- approve login sha1 passphrase card-pin unlock unlock-card login-test server-key server commands pin touch touch-card
for name in "$@"; do
  case $name in
    approve)
      question='{"Approve":{"key":"somebody@example.org","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","purpose":{"signature":"git"},"host":null,"program":"test-prompts","forwarded":false,"remember":null,"card":null,"kind":"ssh","file":"/home/somebody/.ssh/id_work","sha1":false}}'
      ;;
    login)
      question='{"Approve":{"key":"somebody@example.org","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","purpose":{"login":"somebody"},"host":"server.example.org","program":"ssh","forwarded":true,"remember":{"secs":3600,"nanos":0},"card":null,"kind":"ssh","file":"/home/somebody/.ssh/id_work","sha1":false}}'
      ;;
    sha1)
      question='{"Approve":{"key":"somebody@example.org","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","purpose":{"login":"somebody"},"host":null,"program":"ssh","forwarded":false,"remember":null,"card":null,"kind":"ssh","file":"/home/somebody/.ssh/id_rsa","sha1":true}}'
      ;;
    passphrase)
      question='{"Passphrase":{"subject":"OpenPgp","name":"Somebody <somebody@example.org>","fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567","purpose":"open-pgp-decrypt"}}'
      ;;
    card-pin)
      question='{"CardPin":{"key":{"subject":"Card","name":"Somebody <somebody@example.org>","fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567","purpose":"open-pgp"},"card":{"name":"0006:12345678","tries":3}}}'
      ;;
    unlock)
      question='{"Unlock":{"request":{"key":"somebody@example.org","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","purpose":"unknown","host":null,"program":null,"forwarded":false,"remember":null,"card":null,"kind":"ssh","file":"/home/somebody/.ssh/id_work","sha1":false},"wrong":true}}'
      ;;
    unlock-card)
      question='{"Unlock":{"request":{"key":"Somebody <somebody@example.org>","fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567","purpose":"open-pgp-decrypt","host":null,"program":"gpg","forwarded":false,"remember":null,"card":{"name":"0006:12345678","tries":1},"kind":"open-pgp","file":null,"sha1":false},"wrong":false}}'
      ;;
    login-test) question='{"LoginTest":{"host":"github.com","file":"/home/somebody/.ssh/id_work","wrong":true,"sets_up":false}}' ;;
    server-key)
      question='{"ServerKey":{"host":"server.example.org (2001:db8::1)","fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","more":""}}'
      ;;
    server) question='{"Server":{"question":"somebody@server.example.org password:","again":true}}' ;;
    commands) question='{"Commands":"server.example.org"}' ;;
    pin) question='{"Pin":"Enter PIN for ED25519-SK key /home/somebody/.ssh/id_ed25519_sk:"}' ;;
    touch) question='{"Touch":"Confirm user presence for key ED25519-SK"}' ;;
    touch-card) question='{"TouchCard":"Somebody <somebody@example.org>"}' ;;
    *) fail "unknown window: $name" ;;
  esac
  echo -n "$name: "
  if "$keymanager" agent ask <<<"$question" >/dev/null; then
    echo "answered"
  else
    echo "refused or closed"
  fi
done
