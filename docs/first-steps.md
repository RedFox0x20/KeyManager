# First steps

Start Key Manager from your application menu, or with `keymanager`. The dashboard
lists what to do first. If you already have keys, read
[Coming from OpenSSH, GnuPG or OpenSSL](migration.md) as well.

1. **Create an SSH key.** Keep the suggested algorithm, choose a password, and
   save. The key goes into the folder `.ssh`, where every SSH program finds it.
2. **Install it on a server.** Choose the server under *Hosts*, then *Install key*.
   *Test* shows whether you can log in. *Add host* sets up a new server, and can create
   the key as well.
3. **Create an OpenPGP key**, if you want to sign or encrypt files and messages.
4. **Set up git**, if you want others to see that your commits are yours.
5. **Back up your keys.** A lost key cannot be made again. [Backup and recovery](backup.md) has a
   good routine.

You can hide a card of the dashboard. *Show hidden cards* brings it back.

## Find your way

- `Ctrl+K` searches all sections and actions. Type a few letters, such as `new key`,
  choose with the arrow keys and press Enter.
- `F1` or `?` lists the shortcuts. Enter confirms a dialog, unless it deletes something, and Escape
  closes it.
- Drop a file on the window to see what can be done with it. The program recognises
  keys, signatures, certificates and encrypted files by their contents. On Linux, this works only
  with X11, not with Wayland.

## Which algorithm?

New keys use a post-quantum algorithm if your OpenSSH and GnuPG support that, in most cases
together with a classical one (*Hybrid*). An attacker must break both. If your programs are too
old, new keys are classical, and the program says so.

Choose a classical algorithm when the other side cannot handle the new ones yet. Some of them have to
be replaced soon; the badge *Advisory* says [why](key-care.md#advisories).

| Situation | Choice |
|---|---|
| The server has an OpenSSH older than 10.6 | Ed25519, or *Also create an Ed25519 key for older servers* |
| Someone uses GnuPG, up to version 2.5 | the OpenPGP algorithm `gnupg-compatible` |

## On the command line

    keymanager ssh generate id_work
    keymanager ssh host deploy-key --help
    keymanager pgp generate "Me <me@example.org>"

[All commands](commands.md) lists the rest. In scripts, add `--batch` so that a missing value is an error instead
of a question, and `--json` for output that programs can read.
