# OpenPGP

Key Manager keeps its OpenPGP keys in its own folder, apart from GnuPG.

    keymanager pgp generate "Me <me@example.org>"
    keymanager pgp list
    keymanager pgp export me@example.org > me.asc       # give this to others
    keymanager pgp import alice.asc

A new key expires after three years; you can extend it at any time. A revocation is stored
with every new key. With it you can declare the key invalid, even after you lost the
passphrase. Whoever has that file can revoke your key, so keep it private.

A secret key whose parts are only partly protected by a passphrase cannot be imported. Set one
passphrase for the whole key in the program that it comes from, then export it again. If such a
key is already here, the list says `partly-encrypted`, and `keymanager pgp passwd KEY` protects
all of it.

## Sign and verify

    keymanager sign report.pdf                 # writes report.pdf.asc
    keymanager verify report.pdf.asc

The result says more than right or wrong: a signature can be valid but made with a key
that you do not know. Scripts see the difference in the exit code: 0 for a known key,
3 for a wrong signature, 4 for an unknown key.

## Encrypt and decrypt

    keymanager encrypt report.pdf -r Alice --sign Me
    keymanager encrypt report.pdf --password
    keymanager decrypt report.pdf.pgp

You can always choose several recipients. Add yourself if you want to read the file later.
The result is post-quantum if the keys of all recipients are; otherwise the program warns.

Decrypted contents appear only after the whole message was checked, so a damaged or forged
file never leaves a half-written result.

## Care

    keymanager pgp expire me@example.org 2y
    keymanager pgp add-name me@example.org "Me <me@work.example>"
    keymanager pgp rotate-encryption me@example.org     # new subkey; old messages still open
    keymanager pgp revoke me@example.org --reason superseded

## GnuPG

    keymanager pgp gnupg list
    keymanager pgp gnupg import FINGERPRINT --secret
    keymanager encrypt report.pdf --password --for-gnupg

GnuPG 2.4 can neither read post-quantum messages nor use post-quantum keys. For people who
use it, create a second key with the GnuPG-compatible profile.

## Keys of other people

See [Contacts](contacts.md).
