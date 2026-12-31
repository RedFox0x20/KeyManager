# Test with real devices

The automatic tests use simulated devices only. This list shows what to try with real ones. It is a
part of the [test plan](test-plan.md), which covers everything else.

Use a device without keys that you still need: some steps delete everything on it. Work in a
separate place, so that your own keys and settings stay as they are:

    export KEYMANAGER_HOME=$(mktemp -d)
    eval "$(keymanager agent start)"

The programs of OpenSSH still use `~/.ssh`: a login to a new server adds it to your `known_hosts`.
`keymanager ssh host forget-key SERVER` removes it again.

Note the model of the device, its firmware, the system, and the output of the first step that
fails. At the end, run `keymanager agent stop`.

## Security key (FIDO2)

1. `keymanager hardware fido generate id_test` asks for a touch.
2. `keymanager agent add id_test` works, and `keymanager agent status` says that the key is on
   a security key.
3. `ssh-keygen -Y sign -n file -f "$KEYMANAGER_HOME/ssh/id_test.pub" FILE` asks whether to allow
   it, and shows a window that asks for a touch. The window closes after the touch. A second
   time, it asks only for the touch.
4. The same with a key made with `--verify-required` asks for the PIN at each use.
5. Without the device, signing fails within a few seconds.
6. `keymanager agent add id_test --approval ask`: after a refusal, the device does not blink.
7. Log in to a server with the key.

## OpenPGP card

`keymanager hardware pgp reset --serial SERIAL` deletes all keys on the card. Try to unblock the PIN
before you need that, see step 12.

1. `keymanager hardware show` prints the name and the tries that are left.
2. `keymanager hardware pgp generate "Test <test@example.org>"` creates the keys.
3. `keymanager agent add --pgp test@example.org` asks for nothing.
4. `echo text | km-gpg --batch --clearsign -u test@example.org` opens a window for the PIN. A
   second time, it asks for nothing.
5. Type a wrong PIN once: the window opens again and names the tries that are left.
6. `keymanager encrypt FILE -r test@example.org` and `keymanager decrypt` work without the PIN.
   The agent asks once whether to allow it, since this is another use.
7. `ssh-add -L` lists the authentication key. Log in to a server with it, after the same question.
8. With a touch policy on the card, a window says when to touch it, and closes afterwards.
9. `gpg --card-status` works right after a signature, so the agent let go of the card.
10. Pull the card out and sign: the message says that the card is missing. Plug it in again:
    signing works.
11. [Lock the screen](test-plan.md#locked-screen-and-sleep): the next use asks for the PIN again.
12. Type a wrong PIN with `keymanager hardware pgp pin` until it is blocked. `keymanager hardware pgp
    pin --unblock` asks for the admin PIN and sets a new one. Signing works again.
13. Now delete everything with `keymanager hardware pgp reset --serial SERIAL`. `keymanager hardware
    show` lists no keys any more.

## PKCS#11 token

1. `ssh-add -s LIBRARY` asks for the PIN and `ssh-add -L` lists the keys of the token.
2. Log in to a server with one of them.
3. `ssh-add -e LIBRARY` removes them.
4. After the screen was locked, `ssh-add -L` no longer lists them.

## Results

Copy the table, and add a line for each run. An empty table means that nobody has tested this yet.

| Version | System | Device and firmware | Date | Failed steps |
|---|---|---|---|---|
| | | | | |
