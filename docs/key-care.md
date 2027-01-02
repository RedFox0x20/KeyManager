# Key care

## Health

    keymanager keys health
    keymanager keys health --fix

This finds keys that are weak, in an outdated format, unprotected, readable by others, damaged, or
about to expire. It looks at your SSH keys and authorities, OpenPGP keys, also those on cards,
certificates, and keys for age and minisign. For most problems, it names the command that solves
them. `--fix` corrects file permissions and missing public key files, nothing else.

If a key is not post-quantum, the command creates one that is. Older programs cannot use the new
key, so read what it needs before you replace the old one.

It also mentions files that were left behind when a program was stopped. Such a file can be the
only copy of a key, so it is never deleted by itself. Delete it if all your keys are here and work.

The section *Key health* shows the same. `keymanager health` is something else: it checks which
programs, such as OpenSSH, are installed.

In scripts, `keys health` ends with 3 if it finds something serious. Lesser findings end with 0.

## Advisories

In the window, the page *Advisories* lists what authorities say about algorithms that are unsafe or
may soon be: the date, the algorithms, how soon to replace them, and a link to the source. *Check my
keys* leads to *Key health*, which has a warning for each key that should be replaced soon.

Wherever you choose an algorithm that is on the list, and on the page *Algorithms*, the badge
*Advisory* leads to the entry. If a form is open, the program asks first, because the form closes.

The list is part of the program, which does not look for news by itself. New entries come with new
versions.

## Replace an SSH key

    keymanager keys rotate id_old
    keymanager keys rotations                          # what is not finished
    keymanager keys rotate id_old --finish

In a terminal, the first command does everything, and asks before each step. If you say no, or if a
server cannot be reached, run it again later:

1. It creates a new key, installs it on the hosts of your configuration, and tests the login.
2. It removes the old key from each server, but only after a login with the new one alone. Then it
   looks through the lists of keys there, and offers the old key once more. The server is done if it
   refuses the old key.
3. It moves the old key to `~/.ssh/retired`. Delete it there when you are sure that nothing needs it.

With `--yes`, nobody is asked, so steps 2 and 3 need `--finish` as well.

`--host` adds a server, and `--skip` leaves one out, for example because you changed it yourself. If a
server does not let the program look everywhere, or its answer is incomplete, the program does not
claim that the old key is gone. Remove it there yourself, and then use `--skip`.

If git signs with the old key, a warning names the command that chooses the new one.
[Replacing a key](ssh.md#replacing-a-key) has the special cases.

`keymanager keys cancel-rotation id_old` stops; both keys stay.

For other keys: `keymanager pgp rotate-encryption KEY` adds a new subkey for encryption, and
`keymanager pgp revoke KEY` withdraws a key for good. `keymanager cert issue NAME --replace` renews a
certificate.

## Change a password

| Key | Command |
|---|---|
| SSH | `keymanager ssh passwd NAME` |
| OpenPGP | `keymanager pgp passwd KEY` |
| Certificate, also of an authority | `keymanager cert passwd NAME` |
| SSH authority | `keymanager ssh-ca passwd NAME` |
| age | `keymanager age passwd NAME` |
| minisign | `keymanager minisign passwd NAME` |

In the window, each of these keys has *Change password*. For a certificate, it is in the details.

Each asks for the old and the new one. With `--no-passphrase`, the key has none afterwards. Older copies of
the file, such as those in a backup, still open with the old password.

## Activity

    keymanager log show --last 20
    keymanager log show --filter backup

The program notes what you did, and every program that it started for that, such as `ssh`, `gpg`
or `git`. Each entry has a type:

| Type | What it is |
|---|---|
| `user-action` | what you did, such as creating a key |
| `command` | a program that carried something out, with all its arguments |
| `discovery` | a program that only looked something up, such as `ssh -G` |

Without `--type`, lookups are left out:

    keymanager log show --type discovery
    keymanager log show --type command --filter ssh

In the window, the page *Activity* has a switch for each type, and remembers your choice.

You can paste a command into a shell. Passwords, and arguments that could contain one, are replaced by
`[hidden]`. If the program got data as its input, a comment at the end says so, but not what it was.
[Security](security.md#what-the-activity-log-contains) has the details.

The list stays on this computer. When it is full, old lookups are deleted first, then old commands, and
what you did last. The settings turn this off, also with `keymanager settings set activity.enabled false`, and
`keymanager log clear` deletes the entries.
