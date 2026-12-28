# Hardware keys

A security key or smart card keeps the secret inside of the device, where nobody can copy it.

**These devices know only classical algorithms today.** Signatures and encryption with them
are not post-quantum. For encryption that has to last, use a key on the computer.

## SSH keys on a security key (FIDO2)

    keymanager hardware fido create id_token
    keymanager hardware fido create id_token --resident --verify-required
    keymanager hardware fido load

You touch the device at each use. `--resident` also stores the key on the device, and `load`
brings it to another computer. `--verify-required` asks for the PIN, too. This needs
`ssh-keygen` with support for security keys.

## OpenPGP cards

    keymanager hardware list
    keymanager hardware show
    keymanager hardware pgp pin                        # change the PIN first
    keymanager hardware pgp generate "Me <me@example.org>"
    keymanager hardware pgp move KEY --keep
    keymanager hardware pgp link                       # use the card on this computer

`move` deletes the secret from this computer unless you add `--keep`. Make a backup before:
a card cannot give a key back. A few wrong PINs block the card, and `hardware pgp reset`
deletes everything on it.

On Linux, cards need the service `pcscd`. On NixOS, set `programs.keymanager.smartCards`.

This was tested with simulated devices only.
