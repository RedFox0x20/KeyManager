# Backup and recovery

A backup is one encrypted file with the folder `~/.ssh` and everything that Key Manager keeps:
OpenPGP keys, certificates, keys for age and minisign, contacts and settings. Use the section
*Backup*, or the command line:

    keymanager backup create -o keys.tar.pgp --recovery   # creates a passphrase and shows it once
    keymanager backup inspect keys.tar.pgp                # lists the contents
    keymanager backup test keys.tar.pgp                   # opens everything, writes nothing

A good routine:

1. Make a backup after you create or change keys.
2. Copy it to a place that does not burn down or get stolen together with your computer.
3. Test it. A backup that nobody ever opened is only a hope.
4. Keep the passphrase somewhere else than the backup.

**Keys that only GnuPG has are not in it**, nor is the rest of `~/.gnupg`. Copy such a key to Key
Manager with `keymanager pgp gnupg import FINGERPRINT --secret`, or back GnuPG up by itself. Keys on
a security key or card are not in it either, because nobody can copy them. The list of
[activity](key-care.md#activity) stays on this computer.

## Shares

You can split the passphrase among several people or places. Here any three of five shares
open the backup; fewer reveal nothing:

    keymanager backup create -o shared.tar.pgp --split 3/5 --paper shares.html

Print the pages, give them away, and delete `shares.html`. `--shares` lets you type shares
instead of the passphrase.

## Paper

    keymanager backup paper --ssh id_ed25519 -o key.html
    keymanager backup from-paper typed.txt -o id_ed25519

The page has a QR code and lines with check characters, so typing mistakes are found. Keep
it like the key to your house. Post-quantum SSH and OpenPGP keys are too long for paper;
print the shares of a backup instead.

If you typed an SSH key in an older format (`BEGIN RSA PRIVATE KEY` and similar), convert it
with `keymanager ssh convert NAME`.

## Restore

    keymanager backup restore keys.tar.pgp --to restored
    keymanager backup restore keys.tar.pgp --in-place --item ssh/id_work
    keymanager backup restore keys.tar.pgp --in-place --all

The first puts everything into a new folder. The second returns single items to their place, named
as `inspect` lists them, and the third returns everything. If other files are in the way, nothing is
restored unless you add `--force`. A private key that is replaced is kept as a copy, and the program
says where.

A restore in place **does not undo what you withdrew since the backup**. This is what stays:

- revoked OpenPGP keys and certificates, also OpenPGP keys that you revoked and then deleted
- contacts whose keys you rejected
- authorities that you stopped trusting

One thing it cannot know: if you withdrew only a name of an OpenPGP key and then deleted the key,
the name is back afterwards. The program also says if keys may log in to your account again because
the backup allows them. Read these notes, and check them.

Restoring skips links to files that cannot be written, such as settings that home-manager
manages, and tells you which. Default settings that someone provides for you
(`defaults.toml`) are not part of a backup and are never restored.

Either all chosen files are restored or none: if one cannot be written, the others stay as
they were. If the computer stops in the middle, restore once more to finish.

You do not depend on this program: `keymanager backup explain` tells how to open a backup
with other OpenPGP software.

## After a loss

[Loss and theft](loss.md) says what to do after you lost a computer, a passphrase or a key.
