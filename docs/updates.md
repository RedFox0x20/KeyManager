# Check, update and remove

## Check a download

There are two ways to check that a file comes from this project and was not changed on the way. The
releases are at [GitHub](https://github.com/RedFox0x20/KeyManager/releases).

**With the program `gh` of GitHub.** It proves that GitHub built the file from the source code of
this project:

    gh attestation verify FILE --repo RedFox0x20/KeyManager

**With Key Manager**, for example before an update. Download the file, `SHA256SUMS` and the signature
of that list into one folder. The first time, get the public key of the author and
[compare its fingerprint](contacts.md#find-keys). Then:

    keymanager release verify FOLDER --ignore-missing

`--ignore-missing` accepts that you did not download all files of the release. The result names the
signer. "Cannot be checked" means that the key of the signer is not here, so nothing is proven, and
the command ends with 4. If a file was changed, it ends with 3: do not use the file.

`sha256sum --check --ignore-missing SHA256SUMS` finds damaged files, but not forged ones, since a forger
can write a list too.

## Update

1. Make a [backup](backup.md).
2. Install the new version over the old one, in the same way.
3. Start the agent again. Until then, the old version goes on running:

       keymanager agent stop && keymanager agent start

   If systemd starts it, use `systemctl --user restart keymanager-agent.service`.
   On Windows, enter the two commands one after the other, and stop the agent before you install.
4. Close the window and open it again.

The agent then asks for your passphrases once more.

### Which files later versions read

- **Newer versions read what older ones wrote.** All versions 1.x read the keys, settings, lists
  and backups of 1.0.
- **Older versions do not read everything from newer ones.** If a file has a newer form, the
  program says that it comes from a newer version, and leaves it as it is. So do not go back to an older
  version without a backup from before the update.
- **Settings** that a version does not know stay in the file.
- Your keys are in usual formats, which other programs read too: OpenSSH, OpenPGP, PEM, age and
  minisign. A backup [opens without Key Manager](backup.md#restore).

## Remove the program

Your SSH keys and `~/.ssh/config` stay, and work without Key Manager. OpenPGP keys, certificates, and keys
for age and minisign are only in the data folder of the program, so take care of them first.

1. Make a [backup](backup.md), and copy OpenPGP keys that you still need to GnuPG. It cannot use
   post-quantum ones:

       keymanager pgp gnupg export me@example.org --secret

2. Give git and GnuPG their own programs back:

       keymanager git setup --undo --save
       keymanager agent gnupg undo

   The first command is for all repositories. For one that you set up by itself, add
   `--repository FOLDER`. The second one shows what to do to turn the agent of GnuPG on again.
3. Stop the agent, and whatever starts it:

       systemctl --user disable --now keymanager-agent.service keymanager-agent.socket
       keymanager agent stop

   Remove the line with `keymanager agent` from the start file of your shell. In `~/.ssh/config`, remove
   `IdentityAgent` if it names the agent, and `Include ~/.ssh/keymanager.conf` if you no longer need
   these hosts. Remove links and aliases for `km-gpg`.
4. Remove the program:

   | System | How |
   |---|---|
   | Debian, Ubuntu | `sudo apt remove keymanager` |
   | Fedora | `sudo dnf remove keymanager` |
   | openSUSE | `sudo zypper remove keymanager` |
   | Arch | `sudo pacman -R keymanager` |
   | NixOS, home-manager | take `programs.keymanager` out of the configuration |
   | AppImage, archive | delete the files |
   | macOS | turn off the [file that starts the agent](git-signing.md#start-it-when-you-log-in), then move the application to the bin |
   | Windows | *Settings*, *Apps*, *Key Manager*; also delete the shortcut to `start-agent.vbs` in the startup folder |

5. What is left are your keys and settings. **Deleting the data folder deletes the keys in it for
   good**, so test your backup first:

   | System | Data | Settings |
   |---|---|---|
   | Linux | `~/.local/share/keymanager` | `~/.config/keymanager` |
   | macOS | `~/Library/Application Support/keymanager` | the same folder |
   | Windows | `%APPDATA%\keymanager\data` | `%APPDATA%\keymanager\config` |

   With `KEYMANAGER_HOME`, everything is in that folder, also the SSH keys. Copies of changed SSH
   files are in `~/.ssh/backups`, and replaced SSH keys in `~/.ssh/retired`.
