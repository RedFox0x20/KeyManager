# Loss and theft

## A new computer after a loss

Your computer is broken or gone, and you have a [backup](backup.md). If someone may have it now, read
[A stolen laptop](#a-stolen-laptop) as well.

1. Install Key Manager on the new computer, before you create any keys there.
2. Copy the backup to it, and see whether it opens:

       keymanager backup test keys.tar.pgp

3. Put everything in its place. With shares instead of the passphrase, add `--shares`:

       keymanager backup restore keys.tar.pgp --in-place --all

4. Set up what is not in the backup:
   - the [agent](git-signing.md#the-agent), and starting it when you log in
   - signing in git, with `keymanager git setup`
   - keys that only GnuPG had, from your backup of GnuPG
5. Run `keymanager keys health`, and log in to a server with `keymanager ssh host test server`.
6. If your home folder has another name than before, correct full paths in `~/.ssh/config` and
   `~/.ssh/keymanager.conf`. Relative ones and those with `~` are right.
7. Make a new backup.

If files are in the way, nothing is restored, and the program names them. `--force` replaces them.
Private keys that it replaces are kept as copies.

Without a backup, nobody can bring your keys back. Create new ones, and ask the administrators of
your servers to install them. If you still have the [prepared revocation](openpgp.md#revoke-a-key) of
your OpenPGP key, for example on paper, import it and publish the key, so that nobody encrypts for the
lost key any more.

## A stolen laptop

Your passphrases protect the keys in the files, and an encrypted disk protects all files. But a
thief has time to guess, and if the laptop was running, the agent may have held unlocked keys. So
replace the keys, the most important ones first. The names below are examples.

1. **Restore your backup on another computer**, [as above](#a-new-computer-after-a-loss). You need
   the old keys once more, to replace and revoke them.
2. **SSH keys.** Replace each one on your servers. This also removes the old key there:

       keymanager keys rotate id_work

   Remove it from other places by hand, such as GitHub, GitLab and the file `authorized_keys` of
   computers that are not in your SSH configuration. If the laptop had a key that may log in to
   another computer of yours, because of [Both ways](ssh.md#both-ways) or a server's own key,
   remove that one too.
3. **OpenPGP keys.** Revoke the key, publish that, and create a new one. Keep the old key: it still
   opens your old messages.

       keymanager pgp revoke me@example.org --reason compromised
       keymanager contacts publish me@example.org --server keys.openpgp.org
       keymanager pgp generate "Me <me@example.org>"

   Send the revoked key to people who have a copy of it, with `keymanager pgp export`.
4. **Certificates of your own authority.** Revoke them, and give the new list to everyone who
   checks them. Then issue new ones:

       keymanager cert revoke web --reason key-compromise
       keymanager cert crl home --output home.crl
       keymanager cert issue web --replace

   If the key of the authority itself was on the laptop, create a new authority. Every device that
   trusts the old one must stop doing so.
5. **Certificates of a public authority.** Order new ones with `keymanager cert acme renew --early`.
   Key Manager cannot revoke the old ones; the authority explains how to do that.
6. **SSH certificates.** Revoke all that were issued for the key, and copy the new list to the
   servers. After step 2, the old key is in the folder `retired`:

       keymanager ssh-ca revoke staff --key ~/.ssh/retired/id_work.pub
       keymanager ssh-ca revocation-list staff

   If the key of the authority was on the laptop, replace the authority on all servers.
7. **age and minisign keys.** There is no revocation for them. Create new ones, give them to the
   people who use the old ones, and tell them why. Whoever gets the old age key can read all files
   that were encrypted for it.
8. **Security keys and cards** that were stolen too: remove their keys from your servers. A card
   blocks after a few wrong PINs. A security key without a PIN works for everyone who touches it.
9. **Signing in git.** Choose the new key with `keymanager git setup`, and remove the line with the
   old one from `~/.ssh/allowed_signers`, or old commits and forged ones look the same.
10. **Make a new backup with a new passphrase.** If the old passphrase was on the laptop, old
    backups are open to whoever finds them, so delete them.

## A passphrase that you forgot

Nobody can recover it. Look first whether an older [backup](backup.md) has the key with a passphrase
that you still know. Otherwise create a new key:

- **OpenPGP:** [revoke the old one](openpgp.md#revoke-a-key) with the prepared revocation, which needs
  no passphrase.
- **SSH:** log in to the server in another way, and replace the public key there.
- **Certificates:** revoke the certificate, and issue a new one. This needs only the key of the authority.

## A key that someone may have copied

Replace it at once, as after a theft. A new passphrase does not help, because the copy still
has the old one.
