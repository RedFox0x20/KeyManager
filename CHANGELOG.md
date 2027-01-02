# Changelog

All changes that users can notice. The format is that of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- Window: the page *Advisories* lists what authorities say about algorithms that are unsafe or may
  soon be. The first entries are the statement of US agencies and the new dates of NIST, both of
  30 December 2026. Wherever you choose such an algorithm, the badge *Advisory* leads to its entry.
- The activity log also has every program that Key Manager starts, with its arguments but without
  secrets. `keymanager log show --type` chooses what you see, and so do the switches on the page
  *Activity*.
- `keymanager pgp revoke KEY --prepared` revokes an OpenPGP key without its password,
  with the revocation that was made together with the key.
- Setting up both ways lets you choose the file name and the password of the key on the host.
- Window: *Add host* sets up one direction or both, with the same fields for each beside each other.
  For the key of the host, you can also choose the algorithm, or one that exists there. To let only
  the host log in here, a login with a password is enough.
  The keys are named after the other computer, and you see which lines both computers get. The host
  also gets an entry for this computer in its SSH configuration.
- Window: where you choose an algorithm, its most important property is in a few words beside its
  strength.
- Hosts that you add are kept in `~/.ssh/keymanager.conf`, here and on a host that you set up for both
  directions. `~/.ssh/config` only gets a line that includes this file, once. If it is read-only, you
  see the line to add.
- Window: keys are installed on a host without a terminal. The window itself asks for the password
  of the server. On Windows, questions appear in small windows.
- Window: *Encrypt & decrypt* has OpenPGP and age on one page, with the tabs *Encrypt*, *Decrypt* and
  *age keys*. Decrypting recognises the format. *Files & releases* is now *Signed releases*.
- Window: lists show everything about each entry in its place, and no panel beside them. Facts can be
  selected, and a right click on a card copies its texts.
- Window: *SSH config* sets how long the agent keeps the key of a host (`AddKeysToAgent`).
- Window: the dashboard has your hosts, each with *Connect*.
- Window: the line at the bottom names the version and the licence, and leads to the project on GitHub.
  The dashboard and the settings have the same as a card.
- Window: the groups of the sidebar can be folded. The sections are sorted by name, and *Agent*,
  *Hardware keys* and *Hosts* have the group *Devices*. *Certificates*, *S/MIME* and *TLS check* are
  in the group *Web*.
- Window: every field for a file or folder of this computer has a button to look for it.
- Window: *Connect* asks for the user name, and for a password if you want to log in with one.
  `keymanager ssh host connect` has the option `--user`.
- A note if somebody whom the owner allowed seems to have revoked an OpenPGP key.
- Packages contain the licences of all libraries and fonts.
- `keymanager git setup --undo` ends signing in git.
- The window and the command line tell what runs in the background, and for how long already.
- If you sign with SSH, git also checks commits that others signed with OpenPGP.
- `keymanager agent gnupg setup` brings changed keys to GnuPG, for example with a new end date.
- `keymanager keys rotate` warns if git signs with the old key, and names the command to change it.
- `keymanager backup restore --in-place --all` restores everything to its place.
- When you remove a contact, the program says if git still accepts their keys.
- `keymanager cert passwd` changes the password of a certificate key.
- `keymanager cert issue --replace` renews a certificate with your own authority.
- `keymanager settings list`, `get`, `set`, `unset` and `path` show and change the settings.
- `keymanager ssh host test` and `keys rotate` tell a new server key from a changed or revoked
  one. `ssh host known-keys` lists what OpenSSH remembers, and `ssh host forget-key` removes it
  and keeps a copy.
- `keymanager age passwd` and `keymanager minisign passwd` change the password of a key.
- `ssh-ca user` and `ssh-ca host` also take a date for `--expires`.
- `keymanager keys health` also checks keys on cards, mentions files that a stopped program left
  behind, and names a command for most problems.
- `keymanager ssh delete` says if git signs with the key.
- Window: Enter confirms a dialog, except for deletions, and the first field has the focus.
- Window: closing it asks first if work is running or the secrets of a new backup are shown.
- Window: screen readers announce results, and no longer read icons.
- Window: git signing can be set up for one repository, and ended.
- Window: the page Hosts tells a new, a changed and a revoked server key apart, shows the
  fingerprint, and can forget the old key.
- *Manage keys* on the page Hosts, `keymanager ssh host keys` and `ssh host remove-key` show
  which keys can log in to a host, and remove them, also keys from other computers. They can also
  stop the host from logging in to this computer, and delete its key there if you want that.
- Hosts whose key file no longer exists are marked on the page Hosts and in
  `keymanager ssh host list`. Deleting a key tells where the SSH configuration still names it.
- Window: the page Hosts can remove a host from the SSH configuration.
- Window: contacts can be refreshed, and verifying a key asks for an address if git needs one.
- Window: Browse when you import an SSH key or an OpenPGP key.
- Window: an OpenPGP key can be revoked without its password, with the prepared revocation.
- Window: certificates of your own authorities can be renewed, and an inspected one revoked.
- Window: the passwords of certificates, age keys and minisign keys can be changed.
- Window: an order at a public authority and a check with minisign can be cancelled.
- Window: the contents of an S/MIME message can be saved or cleared. Certificates, messages and
  timestamps can be checked with another authority or a revocation list.
- `smime decrypt --ca` and `--crl` check the signer inside the message with these files.
- Documentation: how to check a download, update and remove the program, what to do after a loss or
  theft, and how to check a commit of a colleague. `SECURITY.md` says how to report a weakness.
- `ssh export`, `pgp export`, `cert export` and `cert crl` write into a file with `--output`.
- Plans for [testing by hand](docs/test-plan.md) on Linux, macOS and Windows.

### Changed

- *Key health* and `keymanager keys health` warn about keys on elliptic curves below 384 bits, such as
  Ed25519 and P-256. Before, those that only sign or log in were just mentioned.
- Certificates from a public authority get a P-384 key, no longer P-256, unless you choose otherwise.
- The program says "password" everywhere, no longer also "passphrase". Options such as
  `--passphrase-file`, the command `backup passphrase` and the names in JSON stay the same.
- Building the program needs Rust 1.100 or newer.
- **Breaking:** commands and options have the same form everywhere:

  | Before | Now |
  |---|---|
  | `ssh public` | `ssh export` |
  | `ssh import FILE --name NAME`, `smime import FILE --name NAME` | `… import NAME FILE` |
  | `cert sign-request FILE --name NAME` | `cert sign-request NAME FILE` |
  | `cert authority create`, `ssh-ca create`, `hardware fido create` | `… generate` |
  | `hardware fido load` | `hardware fido import` |
  | `cert export --key` | `cert export --secret` |
  | `pgp expire KEY DATE` | `pgp expire KEY --expires DATE` |
  | `ssh-ca … --valid` | `ssh-ca … --expires` |
  | `tls check --ca` | `tls check --trust-only` |
  | `contacts remove NAME --key KEY` | `contacts remove NAME KEY` |
  | `smime trust`, `trusted` and `distrust` | `cert trust`, `trusted` and `distrust` |
  | `settings`, `settings --path` | `settings list`, `settings path` |

- **Breaking:** JSON output has the same names everywhere. Every field is always there, and `null`
  if there is nothing to say. Times are seconds since 1970. With `--json`, messages and errors
  are JSON too, on standard error.
- **Breaking:** a wrong password always ends with exit code 5, and a server, agent, card or key
  that cannot be reached with 6. `keymanager --help` lists all codes.
- macOS: the program has a new identifier. If you use the agent file
  `io.keymanager.agent.plist`, turn it off and delete it before you use the new one.
- `verify` says "Cannot be checked" about signatures with a condition that the program does
  not know.
- If the agent cannot show a question, programs are told so, not that you refused.
- After an update, an agent that still runs can ask its questions as before.
- The Nix flake no longer supports Intel Macs. The `.dmg` still does.
- The rpm recommends `libglvnd-egl`.
- `km-gpg -r ADDRESS` accepts only the addresses of a contact. If a second one is refused, add it
  with `keymanager contacts add NAME --address ADDRESS`.
- Signatures made with an SSH certificate are called not supported instead of wrong.
- The SLH-DSA profile for OpenPGP keys is shown as hybrid, because its encryption is.
- `tls check` also trusts the authorities that you trust, not only those of the system.
- Messages with more than 32 signatures are refused.
- Window: dialogs stay open until their work has succeeded, and keep your input if it fails.
- Window: long lists are faster.
- Window: it asks before it stops the agent or deletes a theme.
- Window: trusting the key of a contact, or stating that a key is yours, needs a click. Enter is
  not enough.

### Fixed

- Window: cards no longer cover each other or leave the window, for example on the pages TLS check
  and S/MIME. In narrow windows, fields and buttons go below each other.
- Window: TLS check shows the first names of a server, and all on request.
- Window: copying and pasting works with other programs, also pasting into password fields.
- The agent forgets a key once its file in `~/.ssh` is deleted, also if `ssh` or `ssh-add` added
  the key. Before, you could still log in with it. `ssh delete` and *Delete* also remove the key
  from another agent that SSH uses.
- *Test* and `ssh host test` ask for the password of a key that is still locked. Before, they said
  that the server accepts none of your keys.
- *Add host* adds a host to your SSH configuration only after its key was installed. Before, it was
  added even if that failed.
- After a key was installed on a host, the program checks that the server accepts it.
- Window: if a key and a password open a message, it says so, and lets you use the password.
- For keys that are not post-quantum, `keymanager keys health` names commands that create a
  post-quantum key, also if new keys are usually classical here.
- Messages for several people open with a key in GnuPG, also if it is not the first one.
- Archives made by `git archive` unpack.
- An OpenPGP primary key that only certifies no longer counts as a signing key.
- `keymanager encrypt - --password` asks for the password although the data comes from a pipe.
- Commands go on if nobody reads their messages any more.
- Installing a key on a server that does not answer says so, instead of waiting in silence.
- Error messages name the option that helps.
- `keymanager agent run &` no longer stops at a question.
- `--passphrase-fd` works with sockets.
- Encrypted swap below LVM is recognised, and so are swap files on most encrypted file systems.
- Windows: `agent start` and `agent env` print a command for PowerShell, and a copy of the program
  with its own `KEYMANAGER_HOME` has an agent of its own.
- A folder with a very long path is named as the reason why the agent does not start there.
- Window: it no longer offers to take dropped files on Wayland, where that does not work.
- `git setup` works in an AppImage, or says what is missing.
- "Allow for git" uses the list of signers that git reads.
- `km-gpg` and `km-gpgsm` accept pipes as files, and sockets for `--status-fd`.
- `km-gpgsm` leaves certificates that are not here to `gpgsm`.
- `keymanager agent gnupg undo` also names the commands for the sockets of systemd.
- A new password for an OpenPGP key is tried before the old file is replaced.
- SSH configuration: commands may contain quotes. Values with `=`, an apostrophe or a comment
  beside them are written correctly. Changes that another program makes during the check stay.
- Certificates of an authority with several certificates are checked against all of them.
- Certificates with a mail address are accepted if their authority may vouch for that address,
  also after it has changed its key.
- An outdated revocation list is reported even if another authority has the same name.
- Backups made on macOS restore the settings on other systems, and the other way round.
- A private key that a restore replaces is kept as a copy.
- The warning about a different key looks at all names on the key.
- The activity log no longer loses an entry after one that was interrupted.
- `tls check --crl` works for authorities of the system.
- An outdated revocation list about other certificates no longer makes a certificate invalid.
- `tls check` says in plain words why the system refuses a certificate.
- `release verify --ignore-missing` no longer calls a release complete if files are missing.
- `pgp gnupg import --secret` says if GnuPG does not have the key, before it asks for a password.
- A renewed key and its certificate are saved together.
- Certificates from public authorities: orders survive a lost connection, servers and hooks that
  hang no longer block the program, an account that the server has lost is replaced, and
  `cert acme renew` reports damaged orders instead of skipping them.
- Window: the lists of keys show changes made elsewhere when you open their page.
- Window: added lines in comparisons are easier to read, and the field with the cursor stands out.
- Window: the page SSH config notices changes by other programs, and the page Agent shows the
  current state when you come back to the window.
- Window: dialogs no longer disappear while a list is read again.
- Window: the dashboard counts OpenPGP keys that only GnuPG has.
- Window: a new SSH key no longer gets a suggested name that is taken.
- Window: work that ends while another page is open reports its result, and old results say so.
- Window: the page Backup keeps the chosen key when the list changes, instead of printing another.
- Window: a restore tells about combined files and copies of replaced ones.
- Window: a damaged list of trusted authorities, or a damaged order, is shown.

### Security

- `keymanager release verify --json` no longer calls changed files verified.
- A locked agent no longer lets `gpg` use keys, neither its own nor those of GnuPG. The socket
  for other computers no longer lists keys.
- Limits of `ssh-add` also apply to certificates.
- After you change the PIN of a card, the agent asks for the new one and never
  tries the old one. The PIN of a token goes to one other agent only.
- Very long names can no longer push a question of the agent out of sight.
- While the settings cannot be read, a running agent keeps the last ones.
- The agent refuses keys with limits that it does not know.
- Decrypted and signed contents can no longer control the terminal. Binary data is not shown
  there.
- For signatures that GnuPG checked, only a name that GnuPG holds for valid is shown.
- Archives with sparse files are refused, and files are private while they are unpacked.
- Key files that demand too much work for the check of the password are refused.
- Temporary folders are private, whatever your defaults are, and Ctrl+C removes them.
- `git setup --repository` no longer changes files that only the configuration of the repository
  names, and replaces all programs for making and checking signatures that it names.
- `km-gpg` no longer trusts a name on a verified key that is not one of the contact.
- Windows: private folders are restricted reliably, and programs talk only to an agent that
  belongs to you, the administrators or the system.
- `keymanager keys rotate` is done with a server only once it no longer accepts the old key. The
  key is looked for in all lists of the server, and offered once more.
- An SSH authority reports unknown files among the revoked certificates instead of skipping them.
- `cert verify`, `smime verify` and `tls check` follow the same rules. Rare certificates, such as
  those of version 1, are refused, and so are unusual names below an authority with limits.
- A revoked authority is noticed even if it has another certificate that was not revoked.
- `tls check` believes Windows and macOS that a certificate was revoked, also if you trust its
  authority yourself.
- `tls check` never shows a server as trusted if it relies on an authority that you do not trust.
- A revocation list that covers only some certificates no longer counts as a complete one.
- An empty list of the authorities that you do not trust is reported as damaged.
- Messages with very many or very long certificates no longer keep the program busy.
- Restoring an older backup no longer undoes what you revoked, distrusted or rejected since. This
  also applies to OpenPGP keys that you revoked and then deleted, and to importing them again.
- After a restore, a new revocation list gets a higher number than all earlier ones.
- `smime verify x.p7s` notices if the file `x` is something else than what was signed.
- Imported authorities no longer issue certificates that their limits forbid.
- Window: passwords that you typed are erased when you open another page.
- Window: a password typed for one key or message is never tried on another.
- Window: trusting an authority, or calling a key your own, needs a click. Enter is not enough.
- Window: what you confirmed for one key does not count after you choose another.
- Window: the page S/MIME notices if the file next to a signature is not what was signed.
- Window: copied secrets stay out of the clipboard history, and are removed after 60 seconds.
- The library that tells the agent about the locked screen has no known vulnerabilities any more.
