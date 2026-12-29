# Contacts

The section *Contacts* keeps the keys of other people, and whom you trust.

    keymanager contacts add "Anna Berg" --address anna@example.org
    keymanager contacts import "Anna Berg" anna.pub
    keymanager contacts list

If a person already has another key of the same kind, or you rejected the key before, the
program warns you and asks before it stores anything. In a script, it refuses unless you give
`--yes`.

## Find keys

    keymanager contacts find anna@example.org           # asks the server of example.org
    keymanager contacts find --github USER --import --name "Anna Berg"

The program names the server first. That server learns whom you are looking for.

A key that was found is not proof of a person. Compare its fingerprint with the owner over
another channel, for example by telephone, then say so:

    keymanager contacts trust "Anna Berg" --fingerprint SHA256:... --allow-signing

`--allow-signing` also lets git and `ssh-keygen` accept signatures by that SSH key.
`keymanager contacts reject` warns about everything that a key signed, and nothing is encrypted
for that key any more.

When you encrypt with OpenPGP or age for a stored key that you have not verified, a note says so
and tells what to do. It does not stop you, also not in scripts, where it goes to standard error.
Your own keys and verified ones cause no note.

## Give out your own key

    keymanager contacts publish me@example.org --server keys.openpgp.org

This cannot be undone, and not every server accepts post-quantum keys. You can also simply
send the output of `keymanager pgp export` or `keymanager ssh public`.
