# Backup and recovery

A backup is one file with your SSH keys, OpenPGP keys, certificates and settings. It is
itself encrypted. Use the section *Backup*, or the command line:

    keymanager backup create -o keys.tar.pgp --recovery   # creates a passphrase and shows it once
    keymanager backup inspect keys.tar.pgp                # lists the contents
    keymanager backup test keys.tar.pgp                   # opens everything, writes nothing

A good routine:

1. Make a backup after you create or change keys.
2. Copy it to a place that does not burn down or get stolen together with your computer.
3. Test it. A backup that nobody ever opened is only a hope.
4. Keep the passphrase somewhere else than the backup.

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

An SSH key in an older format (`BEGIN RSA PRIVATE KEY` and similar) is not written into
`~/.ssh` directly. Write it elsewhere, run `ssh-keygen -p -f FILE`, which converts it, and
then use `keymanager ssh import`.

## Restore

    keymanager backup restore keys.tar.pgp --to restored
    keymanager backup restore keys.tar.pgp --in-place --item ssh/id_work

The first puts everything into a new folder. The second returns single items, named as
`inspect` lists them; without `--force` it replaces nothing.

Restoring skips links to files that cannot be written, such as settings that home-manager
manages, and tells you which. Default settings that someone provides for you
(`defaults.toml`) are not part of a backup and are never restored.

Either all chosen files are restored or none: if one cannot be written, the others stay as
they were. If the computer stops in the middle, restore once more to finish.

You do not depend on this program: `keymanager backup explain` tells how to open a backup
with other OpenPGP software.

## After a loss

- **Computer lost or stolen:** install Key Manager on another one, restore the backup, and
  replace the keys. Remove the old public keys from your servers.
- **Passphrase forgotten:** nobody can recover it. Create a new key, and revoke the old
  OpenPGP key with its stored revocation.
- **Key may have been copied:** replace it at once; see [Key care](key-care.md).
