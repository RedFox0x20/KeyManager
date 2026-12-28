#!/usr/bin/env bash
# Signs a file through an agent that asks for approval in a window. Choose
# "Allow this time" for the test to pass.
#
#   scripts/test-ssh-agent.sh
#
# Uses a new key and an agent of its own in a temporary directory, so it does
# not touch your keys or a running agent.
# shellcheck source=scripts/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_display

# A short path, since the names of sockets have a limited length.
home=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/km-test.XXXXXX")
agent=
cleanup() {
  if [ -n "$agent" ]; then
    kill "$agent" 2>/dev/null || true
    wait "$agent" 2>/dev/null || true
  fi
  rm -rf "$home"
}
trap cleanup EXIT
export KEYMANAGER_HOME=$home

"$keymanager" ssh generate test --algorithm ed25519 --no-passphrase

# With a terminal as its input, the agent would ask there.
"$keymanager" agent run </dev/null >"$home/agent.log" 2>&1 &
agent=$!
for _ in {1..50}; do
  "$keymanager" agent status >/dev/null 2>&1 && break
  sleep 0.1
done
if ! "$keymanager" agent add test --approval ask; then
  cat "$home/agent.log" >&2
  fail "the agent does not work"
fi
eval "$("$keymanager" agent env)"

echo "Allow the signature in the window."
echo test >"$home/message"
# With only the public key, ssh-keygen has to ask the agent.
cp "$home/ssh/test.pub" "$home/public.pub"
ssh-keygen -q -Y sign -f "$home/public.pub" -n file "$home/message" ||
  fail "nothing was signed; was the request refused?"
echo "test $(cat "$home/public.pub")" >"$home/signers"
ssh-keygen -Y verify -f "$home/signers" -I test -n file -s "$home/message.sig" <"$home/message"
