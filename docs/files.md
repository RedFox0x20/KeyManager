# Files and releases

For OpenPGP, see [OpenPGP](openpgp.md); for certificates, [Certificates](certificates.md).
In the window, age is on the page *Encrypt & decrypt*, where you choose between it and OpenPGP.
The page *Signed releases* has minisign and the signed lists.

## age

A simple format for files and whole folders. New keys are hybrid.

    keymanager age generate laptop
    keymanager age export laptop                       # give this to others
    keymanager age import anna anna.txt                # the key of someone else
    keymanager age encrypt photos -r laptop -r anna    # writes photos.tar.age
    keymanager age decrypt photos.tar.age --unpack -o restored  # an existing folder
    keymanager age encrypt report.pdf --password

If you have not verified the key of a recipient, a note says so. Add the key to
[Contacts](contacts.md) and confirm it there. An `age1…` key that you type causes no note.

The program `age` before version 1.3 cannot use the post-quantum keys. For it, create a key
with `--algorithm x25519`.

`keymanager age passwd laptop` changes the password of a key. Old copies of the file keep the old
one.

## minisign

Small signatures for single files.

    keymanager minisign generate releases
    keymanager minisign export releases                # publish this
    keymanager minisign sign app.tar.gz --key releases
    keymanager minisign verify app.tar.gz.minisig
    keymanager minisign passwd releases                # changes the password

## Releases

One signed list, `SHA256SUMS`, covers all files of a folder:

    keymanager release sign app-1.0 --minisign-key releases --ssh-key id_work
    keymanager release verify app-1.0

`verify` complains about files that are missing, changed or not in the list. For the releases of Key
Manager itself, see [Check a download](updates.md#check-a-download).

People without
Key Manager can use `sha256sum -c SHA256SUMS` and check the signature with `minisign`, `gpg`
or `ssh-keygen`. The `sha256sum` of macOS cannot check files with a backslash or a line break in
their name.
