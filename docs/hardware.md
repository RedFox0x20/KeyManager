# Hardware keys

A security key or smart card keeps the secret inside of the device, where nobody can copy it.

**The devices that Key Manager supports use classical algorithms.** Signatures and encryption with
them are not post-quantum, see [the sources](#why-these-keys-are-not-post-quantum). For encryption
that has to last, use a key on the computer.

## SSH keys on a security key (FIDO2)

    keymanager hardware fido generate id_token
    keymanager hardware fido generate id_token --resident --verify-required
    keymanager hardware fido import

You touch the device at each use. `--resident` also stores the key on the device, and `import`
brings it to another computer. With `--verify-required`, you also type the PIN of the device at
each use, so that a stolen device is not enough. Set the PIN with the program of its manufacturer
first. This works as with `ssh-keygen`, which has to support security keys.

## OpenPGP cards

    keymanager hardware list
    keymanager hardware show
    keymanager hardware pgp pin                        # change the PIN first
    keymanager hardware pgp generate "Me <me@example.org>"
    keymanager hardware pgp move KEY --keep
    keymanager hardware pgp link                       # use the card on this computer

`move` deletes the secret from this computer unless you add `--keep`. Make a backup before:
a card cannot give a key back. If an [import replaced](openpgp.md#when-an-import-replaces-your-secret-key)
the secret key before, the previous one stays in a file, and `move` says where.

After you change the PIN, the agent asks for the new one at the next use.

**If the PIN is blocked** after a few wrong tries, set a new one with the admin PIN:

    keymanager hardware pgp pin --unblock

Only if the admin PIN is blocked too, or you do not know it, is there nothing left but to delete
everything on the card:

    keymanager hardware pgp reset --serial SERIAL      # `hardware list` prints the serial number

On Linux, cards need the service `pcscd`. On NixOS, set `programs.keymanager.smartCards`.

## Use them through the agent

The agent of Key Manager also uses the keys on your devices, with the same approval, purposes
and time limits as other keys. A limit is checked before the device is asked.

    keymanager agent add id_token                      # an SSH key on a security key
    keymanager agent add --pgp me@example.org          # an OpenPGP key on a card
    ssh-add -s /usr/lib/opensc-pkcs11.so               # all keys of a PKCS#11 token
    ssh-add -e /usr/lib/opensc-pkcs11.so               # remove them again

- **OpenPGP cards:** the agent asks for the PIN at the first use, and keeps it as long as it
  would keep an unlocked key. It then signs, opens messages, and logs in over SSH with the
  authentication key, also [for `gpg`](openpgp.md#use-your-keys-in-programs-that-need-gpg).
  It never uses the last try of a PIN. After each use it lets go of the card, so that other
  programs can have it.
- **Security keys and PKCS#11 tokens:** a separate `ssh-agent` of OpenSSH, which only the agent
  can reach, talks to the device. So the library of a manufacturer never gets to your other
  keys. It must be in one of the usual directories for libraries. Questions for a PIN or a
  touch appear where the agent asks everything else.
- The agent does not remember the PIN of a security key, like that of OpenSSH. If you made the key
  with `--verify-required`, you type it at each use.
- A token has to be added again after the screen was locked. A card is only asked for its PIN.
- On Windows, the agent uses OpenPGP cards only. For the others,
  [join](ssh.md#together-with-other-agents) the agent of OpenSSH.

This was tested with simulated devices only.

## Why these keys are not post-quantum

Checked in January 2027:

| Source | What it says |
|---|---|
| [`ssh-keygen(1)`](https://man.openbsd.org/ssh-keygen.1) | Security keys can have the types `ecdsa-sk` and `ed25519-sk`, in the newest version also `ecdsa384-sk`. `ssh -Q key` of OpenSSH 10.7 lists no post-quantum type for them. |
| [OpenPGP card specification 3.4.1](https://gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.1.pdf) | Cards use RSA, ECDSA and ECDH. It does not mention ML-DSA or ML-KEM. |
| [Nitrokey opcard](https://github.com/Nitrokey/opcard-rs) | RSA, the NIST and Brainpool curves, secp256k1 and Curve25519 |
| [YubiKey, OpenPGP](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-openpgp.html) | RSA and elliptic curves |
| [Yubico's beta programme](https://www.yubico.com/pqc-beta-program/) | There are YubiKeys with ML-DSA and ML-KEM since November 2026, but only for testing and evaluation. Key Manager does not support them. |
